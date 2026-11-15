import io
import itertools
import runpy
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest.mock import patch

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


class ValidatePeriodHoursTest(unittest.TestCase):
    def test_rejects_period_of_wrong_type(self) -> None:
        for period_hours in WRONG_TYPE_PERIODS:
            with (
                self.subTest(period_hours=period_hours),
                self.assertRaisesRegex(TypeError, "period_hours.*int.*received"),
            ):
                validate_period_hours(period_hours)

    def test_rejects_period_below_the_minimum(self) -> None:
        for period_hours in (MINIMUM_PERIOD_HOURS - 1, 0, -2):
            with (
                self.subTest(period_hours=period_hours),
                self.assertRaisesRegex(ValueError, "period_hours.*at least 2.*received"),
            ):
                validate_period_hours(period_hours)

    def test_accepts_whole_hours_from_the_minimum(self) -> None:
        for period_hours in (2, 3, 24):
            with self.subTest(period_hours=period_hours):
                self.assertIsNone(validate_period_hours(period_hours))


class ValidateInterfaceNameTest(unittest.TestCase):
    def test_rejects_name_of_wrong_type(self) -> None:
        for interface_name in WRONG_TYPE_INTERFACES:
            with (
                self.subTest(interface_name=interface_name),
                self.assertRaisesRegex(TypeError, "interface_name.*str.*received"),
            ):
                validate_interface_name(interface_name)

    def test_rejects_name_of_wrong_shape(self) -> None:
        for interface_name in WRONG_SHAPE_INTERFACES:
            with (
                self.subTest(interface_name=interface_name),
                self.assertRaisesRegex(ValueError, "interface_name.*plain interface name.*received"),
            ):
                validate_interface_name(interface_name)

    def test_accepts_plain_names(self) -> None:
        for interface_name in ("eno1", "eth0.10", "enp3s0", "br-lan", "wlan_0", "a" * 15):
            with self.subTest(interface_name=interface_name):
                self.assertIsNone(validate_interface_name(interface_name))


class ValidateBarPositionTest(unittest.TestCase):
    def test_rejects_position_of_wrong_type(self) -> None:
        for bar_position in (None, "1", 1.0, True, False, [1]):
            with (
                self.subTest(bar_position=bar_position),
                self.assertRaisesRegex(TypeError, "bar_position.*int.*received"),
            ):
                validate_bar_position(bar_position)  # ty: ignore[invalid-argument-type]

    def test_rejects_negative_position(self) -> None:
        with self.assertRaisesRegex(ValueError, "bar_position.*negative.*received"):
            validate_bar_position(-1)

    def test_accepts_zero_and_positive_positions(self) -> None:
        for bar_position in (0, 1, 5):
            with self.subTest(bar_position=bar_position):
                self.assertIsNone(validate_bar_position(bar_position))


class BuildTcpdumpCommandTest(unittest.TestCase):
    def test_rejects_interface_name_of_wrong_type_and_shape(self) -> None:
        for interface_name in WRONG_TYPE_INTERFACES:
            with self.subTest(interface_name=interface_name), self.assertRaises(TypeError):
                build_tcpdump_command(interface_name, 2)
        for interface_name in WRONG_SHAPE_INTERFACES:
            with self.subTest(interface_name=interface_name), self.assertRaises(ValueError):
                build_tcpdump_command(interface_name, 2)

    def test_rejects_period_of_wrong_type_and_value(self) -> None:
        for period_hours in WRONG_TYPE_PERIODS:
            with self.subTest(period_hours=period_hours), self.assertRaises(TypeError):
                build_tcpdump_command(INTERFACE, period_hours)
        with self.assertRaises(ValueError):
            build_tcpdump_command(INTERFACE, 1)

    def test_returns_the_exact_command_for_the_default_period(self) -> None:
        self.assertEqual(build_tcpdump_command(INTERFACE, DEFAULT_PERIOD_HOURS), EXPECTED_COMMAND)

    def test_converts_hours_to_seconds(self) -> None:
        self.assertIn("18000", build_tcpdump_command(INTERFACE, 5))


class BuildCapturePathTest(unittest.TestCase):
    def test_rejects_directory_of_wrong_type(self) -> None:
        for capture_directory in (None, "captures", b"captures", 5):
            with (
                self.subTest(capture_directory=capture_directory),
                self.assertRaisesRegex(TypeError, "capture_directory.*Path.*received"),
            ):
                build_capture_path(capture_directory, START_TIME)  # ty: ignore[invalid-argument-type]

    def test_rejects_start_time_of_wrong_type(self) -> None:
        for start_time in (None, "2026-11-15", 1.5, b"x"):
            with (
                self.subTest(start_time=start_time),
                self.assertRaisesRegex(TypeError, "start_time.*datetime.*received"),
            ):
                build_capture_path(Path("captures"), start_time)  # ty: ignore[invalid-argument-type]

    def test_returns_sortable_file_name_under_the_directory(self) -> None:
        self.assertEqual(build_capture_path(Path("captures"), START_TIME), Path("captures") / EXPECTED_FILE_NAME)

    def test_names_sort_in_time_order(self) -> None:
        earlier = build_capture_path(Path("captures"), START_TIME)
        later = build_capture_path(Path("captures"), START_TIME + timedelta(days=40))
        self.assertLess(earlier.name, later.name)


class OpenNewCaptureFileTest(unittest.TestCase):
    def test_rejects_path_of_wrong_type(self) -> None:
        for capture_path in (None, "capture.log", b"capture.log", 5):
            with (
                self.subTest(capture_path=capture_path),
                self.assertRaisesRegex(TypeError, "capture_path.*Path.*received"),
            ):
                open_new_capture_file(capture_path)  # ty: ignore[invalid-argument-type]

    def test_refuses_to_overwrite_an_existing_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capture_path = Path(directory) / "capture.log"
            capture_path.write_text("kept\n")
            with self.assertRaisesRegex(CaptureError, "Refusing to overwrite.*capture.log") as context:
                open_new_capture_file(capture_path)
            self.assertIsInstance(context.exception.__cause__, FileExistsError)
            self.assertEqual(capture_path.read_text(), "kept\n")

    def test_raises_capture_error_when_the_directory_cannot_be_created(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            blocking_file = Path(directory) / "blocking"
            blocking_file.write_text("")
            with self.assertRaisesRegex(CaptureError, "Could not create the capture file") as context:
                open_new_capture_file(blocking_file / "captures" / "capture.log")
            self.assertIsInstance(context.exception.__cause__, OSError)

    def test_creates_missing_directories_and_an_empty_file(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            capture_path = Path(directory) / "captures" / "capture.log"
            with open_new_capture_file(capture_path) as capture_file:
                capture_file.write("line\n")
            self.assertEqual(capture_path.read_text(), "line\n")


class CopyLinesTest(unittest.TestCase):
    def test_keeps_a_write_failure_in_the_state_and_closes_the_source(self) -> None:
        source = io.StringIO("one\ntwo\n")
        state = ReaderState()
        destination = FailingFile()
        copy_lines(source, destination, state)  # ty: ignore[invalid-argument-type]
        self.assertIsInstance(state.failure, OSError)
        self.assertEqual(state.line_count, 0)
        self.assertTrue(source.closed)

    def test_keeps_a_read_failure_in_the_state(self) -> None:
        class BrokenSource(io.StringIO):
            def __iter__(self):
                raise ValueError("broken pipe")

        state = ReaderState()
        copy_lines(BrokenSource(), io.StringIO(), state)
        self.assertIsInstance(state.failure, ValueError)

    def test_writes_flushes_and_counts_every_line(self) -> None:
        destination = io.StringIO()
        flushes: list[str] = []
        original_flush = destination.flush
        destination.flush = lambda: flushes.append(destination.getvalue()) or original_flush()
        source = io.StringIO("one\ntwo\n")
        state = ReaderState()
        copy_lines(source, destination, state)
        self.assertEqual(destination.getvalue(), "one\ntwo\n")
        self.assertEqual(flushes, ["one\n", "one\ntwo\n"])
        self.assertEqual(state.line_count, 2)
        self.assertIsNone(state.failure)
        self.assertTrue(source.closed)


@patch(CLOCK_TARGET, side_effect=[START_TIME, END_TIME])
@patch(MONOTONIC_TARGET, side_effect=itertools.count(0, 10))
@patch(TQDM_TARGET, side_effect=lambda **keywords: FakeBar(**keywords))
@patch(POPEN_TARGET)
class CaptureTrafficTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory_context = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory_context.cleanup)
        self.capture_directory = Path(self.directory_context.name) / "captures"
        self.capture_path = self.capture_directory / EXPECTED_FILE_NAME

    def test_rejects_arguments_before_anything_runs(self, popen_mock, tqdm_mock, monotonic_mock, clock_mock) -> None:
        bad_calls: list[tuple[Any, ...]] = [
            (None, self.capture_directory, 1),
            ("eno1;reboot", self.capture_directory, 1),
            (INTERFACE, "captures", 1),
            (INTERFACE, self.capture_directory, True),
            (INTERFACE, self.capture_directory, -1),
            (INTERFACE, self.capture_directory, 1, 1),
            (INTERFACE, self.capture_directory, 1, True),
            (INTERFACE, self.capture_directory, 1, 2, "callback"),
        ]
        for arguments in bad_calls:
            with self.subTest(arguments=arguments), self.assertRaises((TypeError, ValueError)):
                capture_traffic(*arguments)
        popen_mock.assert_not_called()
        tqdm_mock.assert_not_called()
        self.assertFalse(self.capture_directory.exists())

    def test_refuses_to_overwrite_an_existing_capture_file(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        self.capture_directory.mkdir()
        self.capture_path.write_text("kept\n")
        with self.assertRaisesRegex(CaptureError, "Refusing to overwrite"):
            capture_traffic(INTERFACE, self.capture_directory, 1)
        popen_mock.assert_not_called()
        self.assertEqual(self.capture_path.read_text(), "kept\n")

    def test_raises_capture_error_when_sudo_cannot_be_run(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        original_error = FileNotFoundError(2, "No such file or directory: 'sudo'")
        popen_mock.side_effect = original_error
        with self.assertRaisesRegex(CaptureError, "Could not run 'sudo timeout.*FileNotFoundError") as context:
            capture_traffic(INTERFACE, self.capture_directory, 1)
        self.assertIs(context.exception.__cause__, original_error)
        self.assertTrue(self.capture_path.exists())

    def test_raises_capture_error_with_stderr_for_a_failing_command(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        for return_status in (1, 2, -9):
            clock_mock.side_effect = [START_TIME, END_TIME]
            self.capture_path.unlink(missing_ok=True)
            popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "tcpdump: no permission\n", return_status)
            with (
                self.subTest(return_status=return_status),
                self.assertRaisesRegex(CaptureError, f"exit status {return_status}.*tcpdump: no permission.*1 lines"),
            ):
                capture_traffic(INTERFACE, self.capture_directory, 1)
            self.assertEqual(self.capture_path.read_text(), SAMPLE_LINES[0])

    def test_raises_capture_error_when_the_file_cannot_be_written(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        failing_file = FailingFile()
        process = FakeProcess("one\n", "", 0)
        popen_mock.return_value = process
        with patch("videostrong_botnet_detector.capture.open_new_capture_file", return_value=failing_file):
            with self.assertRaisesRegex(CaptureError, "Could not write the capture file.*No space") as context:
                capture_traffic(INTERFACE, self.capture_directory, 1)
        self.assertIsInstance(context.exception.__cause__, OSError)
        self.assertTrue(failing_file.closed)
        self.assertGreaterEqual(process.wait_calls, 1)

    def test_collects_the_process_and_closes_everything_on_keyboard_interrupt(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        process = FakeProcess(SAMPLE_LINES[0], "", 130)
        process.stderr = InterruptedStream()  # ty: ignore[invalid-assignment]
        popen_mock.return_value = process
        bars: list[FakeBar] = []

        def make_bar(**keywords: Any) -> FakeBar:
            bars.append(FakeBar(**keywords))
            return bars[-1]

        tqdm_mock.side_effect = make_bar
        with self.assertRaises(KeyboardInterrupt):
            capture_traffic(INTERFACE, self.capture_directory, 1)
        self.assertEqual(process.wait_calls, 1)
        self.assertTrue(bars[0].closed)
        self.assertEqual(self.capture_path.read_text(), SAMPLE_LINES[0])

    def test_interrupt_while_the_reader_is_alive_waits_for_tcpdump_and_joins_the_reader(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        process = QuietProcess()
        popen_mock.return_value = process
        bars: list[FakeBar] = []

        def make_bar(**keywords: Any) -> FakeBar:
            bars.append(FakeBar(**keywords))
            return bars[-1]

        tqdm_mock.side_effect = make_bar
        with (
            patch("videostrong_botnet_detector.capture.show_progress", side_effect=KeyboardInterrupt),
            self.assertRaises(KeyboardInterrupt),
        ):
            capture_traffic(INTERFACE, self.capture_directory, 1)
        self.assertEqual(process.wait_calls, 1)
        self.assertTrue(bars[0].closed)

    def test_returns_the_result_when_the_period_ended(self, popen_mock, tqdm_mock, monotonic_mock, clock_mock) -> None:
        process = FakeProcess("".join(SAMPLE_LINES), "tcpdump: listening on eno1\n", 124)
        popen_mock.return_value = process
        result = capture_traffic(INTERFACE, self.capture_directory, 3)
        self.assertEqual(
            result,
            CaptureResult(
                capture_path=self.capture_path,
                start_time=START_TIME,
                end_time=END_TIME,
                line_count=2,
                completed_full_period=True,
            ),
        )
        self.assertEqual(self.capture_path.read_text(), "".join(SAMPLE_LINES))

    def test_starts_the_exact_command_without_a_shell(self, popen_mock, tqdm_mock, monotonic_mock, clock_mock) -> None:
        popen_mock.return_value = FakeProcess()
        capture_traffic(INTERFACE, self.capture_directory, 1)
        arguments, keywords = popen_mock.call_args
        self.assertEqual(arguments, (EXPECTED_COMMAND,))
        self.assertIs(keywords["shell"], False)

    def test_keeps_stderr_out_of_the_file(self, popen_mock, tqdm_mock, monotonic_mock, clock_mock) -> None:
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "tcpdump: verbose output\n", 124)
        capture_traffic(INTERFACE, self.capture_directory, 1)
        self.assertNotIn("verbose", self.capture_path.read_text())

    def test_reports_an_early_clean_exit_as_not_the_full_period(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "", 0)
        result = capture_traffic(INTERFACE, self.capture_directory, 1)
        self.assertFalse(result.completed_full_period)
        self.assertEqual(result.line_count, 1)

    def test_creates_the_bar_at_the_requested_position_and_fills_it(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "", 124)
        capture_traffic(INTERFACE, self.capture_directory, 4, period_hours=3)
        keywords = tqdm_mock.call_args.kwargs
        self.assertEqual(keywords["total"], 3 * 3600)
        self.assertEqual(keywords["position"], 4)

    def test_closes_the_bar(self, popen_mock, tqdm_mock, monotonic_mock, clock_mock) -> None:
        bars: list[FakeBar] = []

        def make_bar(**keywords: Any) -> FakeBar:
            bars.append(FakeBar(**keywords))
            return bars[-1]

        tqdm_mock.side_effect = make_bar
        popen_mock.return_value = FakeProcess(SAMPLE_LINES[0], "", 124)
        capture_traffic(INTERFACE, self.capture_directory, 1)
        self.assertTrue(bars[0].closed)
        self.assertEqual(bars[0].n, 7200)

    def test_calls_on_started_once_after_tcpdump_has_started(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        events: list[str] = []
        popen_mock.side_effect = lambda *args, **keywords: (
            events.append("popen") or FakeProcess(SAMPLE_LINES[0], "", 124)
        )
        capture_traffic(INTERFACE, self.capture_directory, 1, on_started=lambda: events.append("started"))
        self.assertEqual(events, ["popen", "started"])

    def test_does_not_call_on_started_when_tcpdump_cannot_start(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        popen_mock.side_effect = FileNotFoundError("sudo")
        calls: list[str] = []
        with self.assertRaises(CaptureError):
            capture_traffic(INTERFACE, self.capture_directory, 1, on_started=lambda: calls.append("started"))
        self.assertEqual(calls, [])

    def test_on_started_that_cannot_be_called_is_a_type_error_before_anything_starts(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        with self.assertRaises(TypeError):
            capture_traffic(INTERFACE, self.capture_directory, 1, on_started=5)  # ty: ignore[invalid-argument-type]
        popen_mock.assert_not_called()

    def test_an_exception_of_on_started_collects_the_process_and_closes_everything(
        self, popen_mock, tqdm_mock, monotonic_mock, clock_mock
    ) -> None:
        process = FakeProcess(SAMPLE_LINES[0], "", 130)
        popen_mock.return_value = process
        bars: list[FakeBar] = []

        def make_bar(**keywords: Any) -> FakeBar:
            bars.append(FakeBar(**keywords))
            return bars[-1]

        def failing_callback() -> None:
            raise RuntimeError("callback failed")

        opened_files: list[Any] = []

        def open_and_record(capture_path: Path) -> Any:
            opened_files.append(open_new_capture_file(capture_path))
            return opened_files[-1]

        tqdm_mock.side_effect = make_bar
        with (
            patch("videostrong_botnet_detector.capture.open_new_capture_file", side_effect=open_and_record),
            self.assertRaisesRegex(RuntimeError, "callback failed"),
        ):
            capture_traffic(INTERFACE, self.capture_directory, 1, on_started=failing_callback)
        self.assertEqual(process.wait_calls, 1)
        self.assertTrue(bars[0].closed)
        self.assertTrue(opened_files[0].closed)


class MainModuleTests(unittest.TestCase):
    def test_python_dash_m_starts_the_one_command(self) -> None:
        with patch("videostrong_botnet_detector.run.main") as main_mock:
            runpy.run_module("videostrong_botnet_detector", run_name="__main__")
        main_mock.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
