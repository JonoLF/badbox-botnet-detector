import io
import itertools
import runpy
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest

from videostrong_botnet_detector.capture import (
    DEFAULT_PERIOD_HOURS,
    MINIMUM_PERIOD_HOURS,
    CaptureError,
    CaptureResult,
    ReaderState,
    build_capture_path,
    build_tcpdump_command,
    capture_traffic,
    copy_lines,
    open_new_capture_file,
    validate_bar_position,
    validate_interface_name,
    validate_period_hours,
)

# Every test that reaches capture_traffic patches subprocess.Popen, tqdm, time and the clock, so that the real sudo,
# the real tcpdump and the real clock are never used and nothing sleeps.
POPEN_TARGET = "videostrong_botnet_detector.capture.subprocess.Popen"
TQDM_TARGET = "videostrong_botnet_detector.capture.tqdm"
MONOTONIC_TARGET = "videostrong_botnet_detector.capture.time.monotonic"
CLOCK_TARGET = "videostrong_botnet_detector.capture.current_time"
INTERFACE = "eno1"
START_TIME = datetime(2026, 11, 15, 9, 30, 5, tzinfo=timezone(timedelta(hours=2)))
END_TIME = START_TIME + timedelta(hours=2)
EXPECTED_FILE_NAME = "capture-2026-11-15T09-30-05.log"
SAMPLE_LINES = ["2026-11-15 09:30:06.000001 IP 192.168.77.14.5000 > 8.8.8.8.53: UDP\n", "second line\n"]
WRONG_TYPE_PERIODS: tuple[Any, ...] = (None, "2", 2.0, b"2", [2], True, False)
WRONG_TYPE_INTERFACES: tuple[Any, ...] = (None, 1, b"eno1", ["eno1"])
WRONG_SHAPE_INTERFACES = (
    "",
    "-i",
    "-eno1",
    ".",
    "..",
    "eno 1",
    "eno1 ",
    "eno1\n",
    "eno1;reboot",
    "eno1'",
    "eno$1",
    "eno1/../x",
    "a" * 16,
    "éno1",
)
EXPECTED_COMMAND = [
    "sudo",
    "timeout",
    "--foreground",
    "--signal=INT",
    "7200",
    "tcpdump",
    "-i",
    INTERFACE,
    "-n",
    "-l",
    "-tttt",
    "-Q",
    "in",
    "ip and (udp or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn))",
]


class FakeProcess:
    def __init__(self, stdout_text: str = "", stderr_text: str = "", return_status: int = 124) -> None:
        self.stdout = io.StringIO(stdout_text)
        self.stderr = io.StringIO(stderr_text)
        self.return_status = return_status
        self.wait_calls = 0

    def wait(self) -> int:
        self.wait_calls += 1
        return self.return_status


class BlockingStream:
    """Output that gives no line until tcpdump has ended, like a quiet capture."""

    def __init__(self, tcpdump_ended: threading.Event) -> None:
        self.tcpdump_ended = tcpdump_ended

    def __iter__(self) -> BlockingStream:
        return self

    def __next__(self) -> str:
        if not self.tcpdump_ended.wait(timeout=10):
            raise AssertionError("tcpdump was never waited for")
        raise StopIteration

    def close(self) -> None:
        return None


class QuietProcess(FakeProcess):
    def __init__(self) -> None:
        super().__init__("", "", 0)
        self.tcpdump_ended = threading.Event()
        self.stdout = BlockingStream(self.tcpdump_ended)

    def wait(self) -> int:
        self.tcpdump_ended.set()
        return super().wait()


class FakeBar:
    def __init__(self, **keywords: Any) -> None:
        self.keywords = keywords
        self.n = 0.0
        self.postfixes: list[dict[str, Any]] = []
        self.closed = False

    def update(self, amount: float) -> None:
        self.n += amount

    def set_postfix(self, **keywords: Any) -> None:
        self.postfixes.append(keywords)

    def close(self) -> None:
        self.closed = True


class InterruptedStream:
    def read(self) -> str:
        raise KeyboardInterrupt


class FailingFile:
    def __init__(self) -> None:
        self.closed = False

    def write(self, text: str) -> int:
        raise OSError(28, "No space left on device")

    def flush(self) -> None:
        return None

    def close(self) -> None:
        self.closed = True


class TestValidatePeriodHours:
    @pytest.mark.parametrize("period_hours", WRONG_TYPE_PERIODS, ids=repr)
    def test_rejects_period_of_wrong_type(self, period_hours: Any) -> None:
        with pytest.raises(TypeError, match="period_hours.*int.*received"):
            validate_period_hours(period_hours)

    @pytest.mark.parametrize("period_hours", (MINIMUM_PERIOD_HOURS - 1, 0, -2), ids=repr)
    def test_rejects_period_below_the_minimum(self, period_hours: int) -> None:
        with pytest.raises(ValueError, match="period_hours.*at least 2.*received"):
            validate_period_hours(period_hours)

    @pytest.mark.parametrize("period_hours", (2, 3, 24), ids=repr)
    def test_accepts_whole_hours_from_the_minimum(self, period_hours: int) -> None:
        assert validate_period_hours(period_hours) is None


class TestValidateInterfaceName:
    @pytest.mark.parametrize("interface_name", WRONG_TYPE_INTERFACES, ids=repr)
    def test_rejects_name_of_wrong_type(self, interface_name: Any) -> None:
        with pytest.raises(TypeError, match="interface_name.*str.*received"):
            validate_interface_name(interface_name)

    @pytest.mark.parametrize("interface_name", WRONG_SHAPE_INTERFACES, ids=repr)
    def test_rejects_name_of_wrong_shape(self, interface_name: str) -> None:
        with pytest.raises(ValueError, match="interface_name.*plain interface name.*received"):
            validate_interface_name(interface_name)

    @pytest.mark.parametrize("interface_name", ("eno1", "eth0.10", "enp3s0", "br-lan", "wlan_0", "a" * 15), ids=repr)
    def test_accepts_plain_names(self, interface_name: str) -> None:
        assert validate_interface_name(interface_name) is None


class TestValidateBarPosition:
    @pytest.mark.parametrize("bar_position", (None, "1", 1.0, True, False, [1]), ids=repr)
    def test_rejects_position_of_wrong_type(self, bar_position: object) -> None:
        with pytest.raises(TypeError, match="bar_position.*int.*received"):
            validate_bar_position(bar_position)  # ty: ignore[invalid-argument-type]

    def test_rejects_negative_position(self) -> None:
        with pytest.raises(ValueError, match="bar_position.*negative.*received"):
            validate_bar_position(-1)

    @pytest.mark.parametrize("bar_position", (0, 1, 5), ids=repr)
    def test_accepts_zero_and_positive_positions(self, bar_position: int) -> None:
        assert validate_bar_position(bar_position) is None


class TestBuildTcpdumpCommand:
    @pytest.mark.parametrize("interface_name", WRONG_TYPE_INTERFACES, ids=repr)
    def test_rejects_interface_name_of_wrong_type(self, interface_name: Any) -> None:
        with pytest.raises(TypeError):
            build_tcpdump_command(interface_name, 2)

    @pytest.mark.parametrize("interface_name", WRONG_SHAPE_INTERFACES, ids=repr)
    def test_rejects_interface_name_of_wrong_shape(self, interface_name: str) -> None:
        with pytest.raises(ValueError):
            build_tcpdump_command(interface_name, 2)

    @pytest.mark.parametrize("period_hours", WRONG_TYPE_PERIODS, ids=repr)
    def test_rejects_period_of_wrong_type(self, period_hours: Any) -> None:
        with pytest.raises(TypeError):
            build_tcpdump_command(INTERFACE, period_hours)

    def test_rejects_period_below_the_minimum(self) -> None:
        with pytest.raises(ValueError):
            build_tcpdump_command(INTERFACE, 1)

    def test_returns_the_exact_command_for_the_default_period(self) -> None:
        assert build_tcpdump_command(INTERFACE, DEFAULT_PERIOD_HOURS) == EXPECTED_COMMAND

    def test_converts_hours_to_seconds(self) -> None:
        assert "18000" in build_tcpdump_command(INTERFACE, 5)


class TestBuildCapturePath:
    @pytest.mark.parametrize("capture_directory", (None, "captures", b"captures", 5), ids=repr)
    def test_rejects_directory_of_wrong_type(self, capture_directory: object) -> None:
        with pytest.raises(TypeError, match="capture_directory.*Path.*received"):
            build_capture_path(capture_directory, START_TIME)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("start_time", (None, "2026-11-15", 1.5, b"x"), ids=repr)
    def test_rejects_start_time_of_wrong_type(self, start_time: object) -> None:
        with pytest.raises(TypeError, match="start_time.*datetime.*received"):
            build_capture_path(Path("captures"), start_time)  # ty: ignore[invalid-argument-type]

    def test_returns_sortable_file_name_under_the_directory(self) -> None:
        assert build_capture_path(Path("captures"), START_TIME) == Path("captures") / EXPECTED_FILE_NAME

    def test_names_sort_in_time_order(self) -> None:
        earlier = build_capture_path(Path("captures"), START_TIME)
        later = build_capture_path(Path("captures"), START_TIME + timedelta(days=40))
        assert earlier.name < later.name


class TestOpenNewCaptureFile:
    @pytest.mark.parametrize("capture_path", (None, "capture.log", b"capture.log", 5), ids=repr)
    def test_rejects_path_of_wrong_type(self, capture_path: object) -> None:
        with pytest.raises(TypeError, match="capture_path.*Path.*received"):
            open_new_capture_file(capture_path)  # ty: ignore[invalid-argument-type]

    def test_refuses_to_overwrite_an_existing_file(self, tmp_path: Path) -> None:
        capture_path = tmp_path / "capture.log"
        capture_path.write_text("kept\n")
        with pytest.raises(CaptureError, match="Refusing to overwrite.*capture.log") as context:
            open_new_capture_file(capture_path)
        assert isinstance(context.value.__cause__, FileExistsError)
        assert capture_path.read_text() == "kept\n"

    def test_raises_capture_error_when_the_directory_cannot_be_created(self, tmp_path: Path) -> None:
        blocking_file = tmp_path / "blocking"
        blocking_file.write_text("")
        with pytest.raises(CaptureError, match="Could not create the capture file") as context:
            open_new_capture_file(blocking_file / "captures" / "capture.log")
        assert isinstance(context.value.__cause__, OSError)

    def test_creates_missing_directories_and_an_empty_file(self, tmp_path: Path) -> None:
        capture_path = tmp_path / "captures" / "capture.log"
        with open_new_capture_file(capture_path) as capture_file:
            capture_file.write("line\n")
        assert capture_path.read_text() == "line\n"


class TestCopyLines:
    def test_keeps_a_write_failure_in_the_state_and_closes_the_source(self) -> None:
        source = io.StringIO("one\ntwo\n")
        state = ReaderState()
        destination = FailingFile()
        copy_lines(source, destination, state)  # ty: ignore[invalid-argument-type]
        assert isinstance(state.failure, OSError)
        assert state.line_count == 0
        assert source.closed

    def test_keeps_a_read_failure_in_the_state(self) -> None:
        class BrokenSource(io.StringIO):
            def __iter__(self):
                raise ValueError("broken pipe")

        state = ReaderState()
        copy_lines(BrokenSource(), io.StringIO(), state)
        assert isinstance(state.failure, ValueError)

    def test_writes_flushes_and_counts_every_line(self) -> None:
        destination = io.StringIO()
        flushes: list[str] = []
        original_flush = destination.flush
        destination.flush = lambda: flushes.append(destination.getvalue()) or original_flush()
        source = io.StringIO("one\ntwo\n")
        state = ReaderState()
        copy_lines(source, destination, state)
        assert destination.getvalue() == "one\ntwo\n"
        assert flushes == ["one\n", "one\ntwo\n"]
        assert state.line_count == 2
        assert state.failure is None
        assert source.closed


@pytest.fixture
def clock_mock() -> Any:
    with patch(CLOCK_TARGET, side_effect=[START_TIME, END_TIME]) as mock:
        yield mock


@pytest.fixture
def monotonic_mock() -> Any:
    with patch(MONOTONIC_TARGET, side_effect=itertools.count(0, 10)) as mock:
        yield mock


@pytest.fixture
def tqdm_mock() -> Any:
    with patch(TQDM_TARGET, side_effect=lambda **keywords: FakeBar(**keywords)) as mock:
        yield mock


@pytest.fixture
def popen_mock() -> Any:
    with patch(POPEN_TARGET) as mock:
        yield mock


@pytest.fixture
def capture_directory(tmp_path: Path) -> Path:
    return tmp_path / "captures"


@pytest.fixture
def capture_path(capture_directory: Path) -> Path:
    return capture_directory / EXPECTED_FILE_NAME


def record_bars(tqdm_mock: MagicMock) -> list[FakeBar]:
    bars: list[FakeBar] = []

    def make_bar(**keywords: Any) -> FakeBar:
        bars.append(FakeBar(**keywords))
        return bars[-1]

    tqdm_mock.side_effect = make_bar
    return bars


# The directory of the test is not known when the cases are listed, so this marker stands in for it.
DIRECTORY = object()
BAD_CAPTURE_CALLS: tuple[tuple[Any, ...], ...] = (
    (None, DIRECTORY, 1),
    ("eno1;reboot", DIRECTORY, 1),
    (INTERFACE, "captures", 1),
    (INTERFACE, DIRECTORY, True),
    (INTERFACE, DIRECTORY, -1),
    (INTERFACE, DIRECTORY, 1, 1),
    (INTERFACE, DIRECTORY, 1, True),
    (INTERFACE, DIRECTORY, 1, 2, "callback"),
)


@pytest.mark.usefixtures("clock_mock", "monotonic_mock")
class TestCaptureTraffic:
    @pytest.mark.parametrize(
        "arguments", BAD_CAPTURE_CALLS, ids=lambda arguments: repr(arguments).replace(repr(DIRECTORY), "DIRECTORY")
    )
    def test_rejects_arguments_before_anything_runs(
        self, arguments: tuple[Any, ...], popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        resolved_arguments: list[Any] = [
            capture_directory if argument is DIRECTORY else argument for argument in arguments
        ]
        with pytest.raises((TypeError, ValueError)):
            capture_traffic(*resolved_arguments)
        popen_mock.assert_not_called()
        tqdm_mock.assert_not_called()
        assert not capture_directory.exists()

    def test_refuses_to_overwrite_an_existing_capture_file(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path, capture_path: Path
    ) -> None:
        capture_directory.mkdir()
        capture_path.write_text("kept\n")
        with pytest.raises(CaptureError, match="Refusing to overwrite"):
            capture_traffic(INTERFACE, capture_directory, 1)
        popen_mock.assert_not_called()
        assert capture_path.read_text() == "kept\n"

    def test_raises_capture_error_when_sudo_cannot_be_run(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path, capture_path: Path
    ) -> None:
        original_error = FileNotFoundError(2, "No such file or directory: 'sudo'")
        popen_mock.side_effect = original_error
        with pytest.raises(CaptureError, match="Could not run 'sudo timeout.*FileNotFoundError") as context:
            capture_traffic(INTERFACE, capture_directory, 1)
        assert context.value.__cause__ is original_error
        assert capture_path.exists()

    @pytest.mark.parametrize("return_status", (1, 2, -9), ids=repr)
    def test_raises_capture_error_with_stderr_for_a_failing_command(
        self,
        return_status: int,
        popen_mock: MagicMock,
        tqdm_mock: MagicMock,
        capture_directory: Path,
        capture_path: Path,
    ) -> None:
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "tcpdump: no permission\n", return_status)
        with pytest.raises(CaptureError, match=f"exit status {return_status}.*tcpdump: no permission.*1 lines"):
            capture_traffic(INTERFACE, capture_directory, 1)
        assert capture_path.read_text() == SAMPLE_LINES[0]

    def test_raises_capture_error_when_the_file_cannot_be_written(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        failing_file = FailingFile()
        process = FakeProcess("one\n", "", 0)
        popen_mock.return_value = process
        with patch("videostrong_botnet_detector.capture.open_new_capture_file", return_value=failing_file):
            with pytest.raises(CaptureError, match="Could not write the capture file.*No space") as context:
                capture_traffic(INTERFACE, capture_directory, 1)
        assert isinstance(context.value.__cause__, OSError)
        assert failing_file.closed
        assert process.wait_calls >= 1

    def test_collects_the_process_and_closes_everything_on_keyboard_interrupt(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path, capture_path: Path
    ) -> None:
        process = FakeProcess(SAMPLE_LINES[0], "", 130)
        process.stderr = InterruptedStream()  # ty: ignore[invalid-assignment]
        popen_mock.return_value = process
        bars = record_bars(tqdm_mock)
        with pytest.raises(KeyboardInterrupt):
            capture_traffic(INTERFACE, capture_directory, 1)
        assert process.wait_calls == 1
        assert bars[0].closed
        assert capture_path.read_text() == SAMPLE_LINES[0]

    def test_interrupt_while_the_reader_is_alive_waits_for_tcpdump_and_joins_the_reader(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        process = QuietProcess()
        popen_mock.return_value = process
        bars = record_bars(tqdm_mock)
        with (
            patch("videostrong_botnet_detector.capture.show_progress", side_effect=KeyboardInterrupt),
            pytest.raises(KeyboardInterrupt),
        ):
            capture_traffic(INTERFACE, capture_directory, 1)
        assert process.wait_calls == 1
        assert bars[0].closed

    def test_returns_the_result_when_the_period_ended(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path, capture_path: Path
    ) -> None:
        process = FakeProcess("".join(SAMPLE_LINES), "tcpdump: listening on eno1\n", 124)
        popen_mock.return_value = process
        result = capture_traffic(INTERFACE, capture_directory, 3)
        assert result == CaptureResult(
            capture_path=capture_path,
            start_time=START_TIME,
            end_time=END_TIME,
            line_count=2,
            completed_full_period=True,
        )
        assert capture_path.read_text() == "".join(SAMPLE_LINES)

    def test_starts_the_exact_command_without_a_shell(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        popen_mock.return_value = FakeProcess()
        capture_traffic(INTERFACE, capture_directory, 1)
        arguments, keywords = popen_mock.call_args
        assert arguments == (EXPECTED_COMMAND,)
        assert keywords["shell"] is False

    def test_keeps_stderr_out_of_the_file(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path, capture_path: Path
    ) -> None:
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "tcpdump: verbose output\n", 124)
        capture_traffic(INTERFACE, capture_directory, 1)
        assert "verbose" not in capture_path.read_text()

    def test_reports_an_early_clean_exit_as_not_the_full_period(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "", 0)
        result = capture_traffic(INTERFACE, capture_directory, 1)
        assert not result.completed_full_period
        assert result.line_count == 1

    def test_creates_the_bar_at_the_requested_position_and_fills_it(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "", 124)
        capture_traffic(INTERFACE, capture_directory, 4, period_hours=3)
        keywords = tqdm_mock.call_args.kwargs
        assert keywords["total"] == 3 * 3600
        assert keywords["position"] == 4

    def test_closes_the_bar(self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path) -> None:
        bars = record_bars(tqdm_mock)
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "", 124)
        capture_traffic(INTERFACE, capture_directory, 1)
        assert bars[0].closed
        assert bars[0].n == 7200

    def test_calls_on_started_once_after_tcpdump_has_started(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        events: list[str] = []
        popen_mock.side_effect = lambda *args, **keywords: (
            events.append("popen") or FakeProcess(SAMPLE_LINES[0], "", 124)
        )
        capture_traffic(INTERFACE, capture_directory, 1, on_started=lambda: events.append("started"))
        assert events == ["popen", "started"]

    def test_does_not_call_on_started_when_tcpdump_cannot_start(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        popen_mock.side_effect = FileNotFoundError("sudo")
        calls: list[str] = []
        with pytest.raises(CaptureError):
            capture_traffic(INTERFACE, capture_directory, 1, on_started=lambda: calls.append("started"))
        assert calls == []

    def test_on_started_that_cannot_be_called_is_a_type_error_before_anything_starts(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        with pytest.raises(TypeError):
            capture_traffic(INTERFACE, capture_directory, 1, on_started=5)  # ty: ignore[invalid-argument-type]
        popen_mock.assert_not_called()

    def test_an_exception_of_on_started_collects_the_process_and_closes_everything(
        self, popen_mock: MagicMock, tqdm_mock: MagicMock, capture_directory: Path
    ) -> None:
        process = FakeProcess(SAMPLE_LINES[0], "", 130)
        popen_mock.return_value = process
        bars = record_bars(tqdm_mock)

        def failing_callback() -> None:
            raise RuntimeError("callback failed")

        opened_files: list[Any] = []

        def open_and_record(capture_path: Path) -> Any:
            opened_files.append(open_new_capture_file(capture_path))
            return opened_files[-1]

        with (
            patch("videostrong_botnet_detector.capture.open_new_capture_file", side_effect=open_and_record),
            pytest.raises(RuntimeError, match="callback failed"),
        ):
            capture_traffic(INTERFACE, capture_directory, 1, on_started=failing_callback)
        assert process.wait_calls == 1
        assert bars[0].closed
        assert opened_files[0].closed


class TestMainModule:
    def test_python_dash_m_starts_the_one_command(self) -> None:
        with patch("videostrong_botnet_detector.run.main") as main_mock:
            runpy.run_module("videostrong_botnet_detector", run_name="__main__")
        main_mock.assert_called_once_with()
