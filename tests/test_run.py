import dataclasses
import errno
import json
import re
import runpy
import subprocess
import sys
import threading
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
import typer

from badbox_botnet_detector import run, scan
from badbox_botnet_detector.adb import AdbError
from badbox_botnet_detector.capture import CaptureError, CaptureResult
from badbox_botnet_detector.indicators import Indicators
from badbox_botnet_detector.network import NetworkMatch, NetworkObservation, ObservationKind
from badbox_botnet_detector.scan import Finding, FindingKind, ScanAbortedError, ScanResult, UncheckedItem
from tests.test_scan import make_result

# No test starts a process, sleeps for real, or touches a device: subprocess, time, the capture and the scan are
# replaced in every test that could reach them.
MODULE = "badbox_botnet_detector.run"
START_TIME = datetime(2026, 11, 15, 9, 30, 5, tzinfo=timezone(timedelta(hours=2)))
INDICATORS = MagicMock(spec=Indicators)
DEVICE_RESULT = MagicMock(spec=ScanResult)
INTERFACE = "eno1"
BOX_ADDRESS = "192.168.77.14"
LEASE_LINE = f"1763200000 aa:bb:cc:dd:ee:ff {BOX_ADDRESS} box 01:aa:bb:cc:dd:ee:ff\n"
DEVICE_ADDRESS = f"{BOX_ADDRESS}:5555"
UNREADABLE_PROBLEMS = ("find: '/vendor/a': Permission denied",)
DEVICE_RESULT = make_result(unreadable_sweep_problems=UNREADABLE_PROBLEMS)
FINAL_RESULT = make_result(dns_query_count=7)
NOT_A_PATH: tuple[Any, ...] = (None, 1, "text", b"bytes")
NOT_A_STRING: tuple[Any, ...] = (None, 1, b"eno1", ["eno1"])


def make_process(poll_result: int | None = None, wait_result: int = 0) -> MagicMock:
    process = MagicMock(spec=subprocess.Popen)
    process.poll.return_value = poll_result
    process.wait.return_value = wait_result
    process.stdin = MagicMock()
    process.pid = 4242
    return process


def make_capture_result(directory: Path, completed_full_period: bool = True) -> CaptureResult:
    end_time = START_TIME + timedelta(hours=2)
    return CaptureResult(directory / "capture.log", START_TIME, end_time, 5, completed_full_period)


def make_port(root: Path, name: str, has_device: bool = True, is_wireless: bool = False, kind: str = "1") -> None:
    port = root / name
    port.mkdir()
    (port / "type").write_text(f"{kind}\n")
    if has_device:
        (port / "device").mkdir()
    if is_wireless:
        (port / "wireless").mkdir()


@pytest.fixture(autouse=True)
def stop_all_patches() -> Iterator[None]:
    # Several tests start patches with patch(...).start(). They end here, so no patch leaks into the next test.
    yield
    patch.stopall()


class TestListEthernetPorts:
    @pytest.mark.parametrize("value", NOT_A_PATH, ids=repr)
    def test_incorrect_inputs(self, value: Any) -> None:
        with pytest.raises(TypeError):
            run.list_ethernet_ports(value)

    def test_internal_errors(self, tmp_path: Path) -> None:
        with pytest.raises(run.RunError, match="cannot list"):
            run.list_ethernet_ports(tmp_path / "missing")
        make_port(tmp_path, "eno1")
        (tmp_path / "eno1" / "type").unlink()
        (tmp_path / "eno1" / "type").mkdir()
        with pytest.raises(run.RunError, match="eno1"):
            run.list_ethernet_ports(tmp_path)

    def test_correct_output(self, tmp_path: Path) -> None:
        make_port(tmp_path, "enp3s0")
        make_port(tmp_path, "eno1")
        make_port(tmp_path, "wlan0", is_wireless=True)
        make_port(tmp_path, "veth0", has_device=False)
        make_port(tmp_path, "lo", kind="772")
        make_port(tmp_path, "wwan0", kind="519")
        make_port(tmp_path, "wlp2s0")
        (tmp_path / "wlp2s0" / "phy80211").mkdir()
        assert run.list_ethernet_ports(tmp_path) == ["eno1", "enp3s0"]

    def test_no_port_gives_an_empty_list(self, tmp_path: Path) -> None:
        assert run.list_ethernet_ports(tmp_path) == []


def choose(ports: Any, requested: Any, answers: list[str] | None = None, interactive: bool = True) -> str:
    answer_iterator = iter(answers or [])

    def ask(prompt: str) -> str:
        try:
            return next(answer_iterator)
        except StopIteration:
            raise EOFError from None

    return run.choose_port(ports, requested, ask, interactive)


class TestChoosePort:
    @pytest.mark.parametrize("ports", (None, "eno1", ("eno1",), [1]), ids=repr)
    def test_incorrect_inputs_ports(self, ports: Any) -> None:
        with pytest.raises(TypeError):
            choose(ports, None)

    @pytest.mark.parametrize("requested", (1, b"eno1", ["eno1"]), ids=repr)
    def test_incorrect_inputs_requested_type(self, requested: Any) -> None:
        with pytest.raises(TypeError):
            choose(["eno1"], requested)

    @pytest.mark.parametrize("requested", ("", "-eno1", "eno1;reboot", "a" * 16), ids=repr)
    def test_incorrect_inputs_requested_value(self, requested: Any) -> None:
        with pytest.raises(ValueError):
            choose(["eno1"], requested)

    def test_incorrect_inputs_ask_and_interactive(self) -> None:
        with pytest.raises(TypeError):
            run.choose_port(["eno1"], None, "not callable", True)  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            run.choose_port(["eno1"], None, input, "yes")  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with pytest.raises(run.RunError, match="No wired Ethernet port"):
            choose([], None)
        with pytest.raises(run.RunError, match="not a wired Ethernet port"):
            choose(["eno1", "enp3s0"], "eth9")
        with pytest.raises(run.RunError, match="--interface"):
            choose(["eno1", "enp3s0"], None, interactive=False)
        with pytest.raises(run.RunError, match="No answer"):
            choose(["eno1", "enp3s0"], None, [])

    def test_correct_output(self) -> None:
        assert choose(["eno1"], None, interactive=False) == "eno1"
        assert choose(["eno1", "enp3s0"], "enp3s0", interactive=False) == "enp3s0"
        assert choose(["eno1", "enp3s0"], None, ["2"]) == "enp3s0"
        assert choose(["eno1", "enp3s0"], None, [" 1 "]) == "eno1"

    def test_a_bad_answer_is_refused_and_asked_again(self, capsys: pytest.CaptureFixture[str]) -> None:
        answers = iter(["0", "3", "x", "", "1 2", "٢", "-1", "2"])
        chosen = run.choose_port(["eno1", "enp3s0"], None, lambda prompt: next(answers), True)
        output = capsys.readouterr().out
        assert chosen == "enp3s0"
        assert output.count("is not a valid choice") == 7
        assert "1) eno1" in output
        assert "2) enp3s0" in output


class TestParseDeviceAddress:
    @pytest.mark.parametrize("value", (None, 5555, b"a:1", ["a:1"]), ids=repr)
    def test_incorrect_inputs(self, value: object) -> None:
        with pytest.raises(TypeError):
            run.parse_device_address(value)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize(
        "value", ("", "host", "host:", ":5555", "host:0", "host:65536", "host:55x5", "-h:1", "a b:5", "a:1\n"), ids=repr
    )
    def test_internal_errors(self, value: str) -> None:
        with pytest.raises(typer.BadParameter, match="host:port"):
            run.parse_device_address(value)

    @pytest.mark.parametrize("value", (DEVICE_ADDRESS, "box.local:1", "localhost:65535"))
    def test_correct_output(self, value: str) -> None:
        assert run.parse_device_address(value) == value


class TestParseHours:
    @pytest.mark.parametrize("value", (None, 3, b"3", ["3"]), ids=repr)
    def test_incorrect_inputs(self, value: object) -> None:
        with pytest.raises(TypeError):
            run.parse_hours(value)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("value", ("1", "0", "-2", "2.5", "x"), ids=repr)
    def test_internal_errors(self, value: str) -> None:
        with pytest.raises(typer.BadParameter, match="whole number of at least"):
            run.parse_hours(value)

    @pytest.mark.parametrize(("value", "expected"), (("2", 2), ("5", 5)))
    def test_correct_output(self, value: str, expected: int) -> None:
        assert run.parse_hours(value) == expected


@pytest.fixture
def command_fakes() -> dict[str, MagicMock]:
    """Replace everything that a run could reach, so that a command line test starts nothing."""
    return {
        name: patch(target, return_value=0 if name == "run_command" else None).start()
        for name, target in (
            ("run_command", f"{MODULE}.run_command"),
            ("run_partial_check", f"{MODULE}.run_partial_check"),
            ("authenticate_sudo", f"{MODULE}.authenticate_sudo"),
            ("start_quarantine", f"{MODULE}.start_quarantine"),
            ("capture_traffic", f"{MODULE}.capture.capture_traffic"),
            ("scan_device", f"{MODULE}.scan.scan_device"),
        )
    }


def run_main(arguments: list[str] | None, capsys: pytest.CaptureFixture[str]) -> tuple[int | str | None, str, str]:
    """Run main, which must end through SystemExit. Return the exit status, the standard output and the errors."""
    with pytest.raises(SystemExit) as raised:
        run.main(arguments)
    captured = capsys.readouterr()
    return raised.value.code, captured.out, captured.err


def assert_nothing_started(fakes: dict[str, MagicMock]) -> None:
    for fake in fakes.values():
        fake.assert_not_called()


class TestCommandLine:
    """The command line: replaces the tests of parse_arguments, which did the same through argparse."""

    @pytest.mark.parametrize("hours", ("1", "0", "-2", "2.5", "x"))
    def test_incorrect_inputs_hours(
        self, hours: str, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, _, errors = run_main(["--hours", hours], capsys)
        assert code == 2
        assert "--hours" in errors
        assert_nothing_started(command_fakes)

    @pytest.mark.parametrize("address", ("nonsense", "host:0", "host:65536"))
    def test_incorrect_inputs_device(
        self, address: str, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, _, errors = run_main(["--only-device-checks", address], capsys)
        assert code == 2
        assert "host:port" in errors
        assert_nothing_started(command_fakes)

    @pytest.mark.parametrize("option", ("--interface", "--hours", "--only-device-checks", "--only-network-check"))
    def test_incorrect_inputs_option_without_a_value(
        self, option: str, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert run_main([option], capsys)[0] == 2
        assert_nothing_started(command_fakes)

    @pytest.mark.parametrize("arguments", (["--unknown"], ["positional"]), ids=repr)
    def test_internal_errors_unknown_option_and_positional(
        self, arguments: list[str], command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert run_main(arguments, capsys)[0] == 2
        assert_nothing_started(command_fakes)

    @pytest.mark.parametrize(
        "partial", (["--only-device-checks", DEVICE_ADDRESS], ["--only-network-check", "c.log"]), ids=repr
    )
    @pytest.mark.parametrize("full_option", (["--interface", "eno1"], ["--hours", "3"]), ids=repr)
    def test_internal_errors(
        self,
        partial: list[str],
        full_option: list[str],
        command_fakes: dict[str, MagicMock],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        code, _, errors = run_main(partial + full_option, capsys)
        assert code == 2
        assert "--interface and --hours" in errors
        assert_nothing_started(command_fakes)

    @pytest.mark.parametrize(
        "arguments",
        (
            ["--only-device-checks", DEVICE_ADDRESS, "--hours", "2"],
            ["--only-network-check", "c.log", "--hours", "2"],
            ["--only-device-checks", DEVICE_ADDRESS, "--only-network-check", "c.log", "--interface", "eno1"],
            ["--only-device-checks", DEVICE_ADDRESS, "--only-network-check", "c.log", "--hours", "3"],
            ["--interface", "eno1", "--only-device-checks", DEVICE_ADDRESS, "--hours", "3"],
        ),
        ids=repr,
    )
    def test_an_option_that_was_given_counts_even_when_it_equals_the_default(
        self, arguments: list[str], command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, _, errors = run_main(arguments, capsys)
        assert code == 2
        assert "--interface and --hours" in errors
        assert_nothing_started(command_fakes)

    @pytest.mark.parametrize(
        ("arguments", "expected_call"),
        (
            ([], (None, 2, None, None)),
            (["--interface", "eno1", "--hours", "5"], ("eno1", 5, None, None)),
            (["--hours", "2"], (None, 2, None, None)),
            (["--only-device-checks", DEVICE_ADDRESS], (None, 2, DEVICE_ADDRESS, None)),
            (["--only-network-check", "/c/box.log"], (None, 2, None, Path("/c/box.log"))),
            (
                ["--only-device-checks", DEVICE_ADDRESS, "--only-network-check", "/c/box.log"],
                (None, 2, DEVICE_ADDRESS, Path("/c/box.log")),
            ),
        ),
        ids=repr,
    )
    def test_correct_output(
        self,
        arguments: list[str],
        expected_call: tuple[Any, ...],
        command_fakes: dict[str, MagicMock],
        capsys: pytest.CaptureFixture[str],
    ) -> None:
        assert run_main(arguments, capsys) == (0, "", "")
        command_fakes["run_command"].assert_called_once_with(*expected_call)

    def test_the_default_hours_are_the_default_of_the_capture(
        self, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        run_main([], capsys)
        assert command_fakes["run_command"].call_args.args[1] == run.capture.DEFAULT_PERIOD_HOURS

    def test_version_option_prints_the_distribution_version(
        self, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, output, errors = run_main(["--version"], capsys)
        assert code == 0
        assert output.strip() == f"badbox-botnet-detector {version('badbox-botnet-detector')}"
        assert errors == ""
        assert_nothing_started(command_fakes)

    @pytest.mark.parametrize("help_option", ("--help", "-h"))
    def test_help_uses_the_real_command_name(
        self,
        help_option: str,
        command_fakes: dict[str, MagicMock],
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("COLUMNS", "200")
        code, output, _ = run_main([help_option], capsys)
        assert code == 0
        assert "Usage: badbox-botnet-detector" in output
        assert "make run" not in output
        for option, metavar in (
            ("--interface", "NAME"),
            ("--hours", "N"),
            ("--only-device-checks", "HOST:PORT"),
            ("--only-network-check", "PATH"),
        ):
            assert re.search(rf"{option}\s+{metavar}\b", output)
        assert "--version" in output
        assert "--install-completion" not in output
        assert_nothing_started(command_fakes)

    def test_the_arguments_default_to_those_of_the_process(
        self, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch.object(sys, "argv", ["badbox-botnet-detector", "--hours", "4"]):
            assert run_main(None, capsys)[0] == 0
        command_fakes["run_command"].assert_called_once_with(None, 4, None, None)

    def test_python_dash_m_runs_the_same_command(
        self, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch.object(sys, "argv", ["badbox-botnet-detector", "--help"]), pytest.raises(SystemExit) as raised:
            runpy.run_module("badbox_botnet_detector", run_name="__main__")
        assert raised.value.code == 0
        assert "Usage: badbox-botnet-detector" in capsys.readouterr().out
        assert_nothing_started(command_fakes)

    def test_python_dash_m_gives_exit_status_two_for_a_usage_error(
        self, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        arguments = ["badbox-botnet-detector", "--hours", "1"]
        with patch.object(sys, "argv", arguments), pytest.raises(SystemExit) as raised:
            runpy.run_module("badbox_botnet_detector", run_name="__main__")
        assert raised.value.code == 2
        assert "--hours" in capsys.readouterr().err
        assert_nothing_started(command_fakes)

    def test_a_usage_error_starts_nothing(
        self, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        assert run_main(["--only-device-checks", DEVICE_ADDRESS, "--hours", "3"], capsys)[0] == 2
        assert_nothing_started(command_fakes)


class TestAuthenticateSudo:
    def test_internal_errors(self) -> None:
        with patch(f"{MODULE}.subprocess.run", return_value=MagicMock(returncode=1)):
            with pytest.raises(run.RunError, match="sudo"):
                run.authenticate_sudo()
        with patch(f"{MODULE}.subprocess.run", side_effect=FileNotFoundError("sudo")):
            with pytest.raises(run.RunError, match="sudo"):
                run.authenticate_sudo()

    def test_correct_output(self) -> None:
        with patch(f"{MODULE}.subprocess.run", return_value=MagicMock(returncode=0)) as fake_run:
            run.authenticate_sudo()
        assert fake_run.call_args.args[0] == ["sudo", "-v"]


class TestStartQuarantine:
    @pytest.fixture
    def log_path(self, tmp_path: Path) -> Path:
        return tmp_path / "captures" / "quarantine.log"

    @pytest.mark.parametrize("value", NOT_A_STRING, ids=repr)
    def test_incorrect_inputs_interface_type(self, value: Any, log_path: Path) -> None:
        with patch(f"{MODULE}.subprocess.Popen") as fake_popen:
            with pytest.raises(TypeError):
                run.start_quarantine(value, log_path)
        fake_popen.assert_not_called()

    @pytest.mark.parametrize("value", NOT_A_PATH, ids=repr)
    def test_incorrect_inputs_log_path_type(self, value: Any) -> None:
        with patch(f"{MODULE}.subprocess.Popen") as fake_popen:
            with pytest.raises(TypeError):
                run.start_quarantine(INTERFACE, value)
        fake_popen.assert_not_called()

    @pytest.mark.parametrize("value", ("", "-eno1", "eno1;reboot", "a" * 16), ids=repr)
    def test_incorrect_inputs_interface_value(self, value: str, log_path: Path) -> None:
        with patch(f"{MODULE}.subprocess.Popen") as fake_popen:
            with pytest.raises(ValueError):
                run.start_quarantine(value, log_path)
        fake_popen.assert_not_called()

    def test_internal_errors(self, log_path: Path) -> None:
        log_path.parent.mkdir()
        log_path.write_text("old")
        with patch(f"{MODULE}.subprocess.Popen") as fake_popen:
            with pytest.raises(run.RunError, match="log file"):
                run.start_quarantine(INTERFACE, log_path)
        fake_popen.assert_not_called()
        log_path.unlink()
        with patch(f"{MODULE}.subprocess.Popen", side_effect=OSError("no sudo")):
            with pytest.raises(run.RunError, match="no sudo"):
                run.start_quarantine(INTERFACE, log_path)

    def test_correct_output(self, log_path: Path) -> None:
        process = make_process()
        with patch(f"{MODULE}.subprocess.Popen", return_value=process) as fake_popen:
            assert run.start_quarantine(INTERFACE, log_path) is process
        assert fake_popen.call_args.args[0] == [
            "sudo",
            str(run.QUARANTINE_SCRIPT),
            "--interface",
            INTERFACE,
            "--stop-when-input-closes",
        ]
        # The same process group is the point: Ctrl-C in the terminal must reach the root script.
        keyword_arguments = fake_popen.call_args.kwargs
        assert "start_new_session" not in keyword_arguments
        assert "process_group" not in keyword_arguments
        # The pipe is how the quarantine is ended: closing the writing end makes the script clean up.
        assert keyword_arguments["stdin"] == subprocess.PIPE
        assert keyword_arguments["stderr"] == subprocess.STDOUT
        assert keyword_arguments["stdout"].name == str(log_path)
        assert log_path.exists()


class TestReadBoxAddress:
    @pytest.fixture
    def lease_file(self, tmp_path: Path) -> Path:
        return tmp_path / "leases"

    @pytest.mark.parametrize("value", NOT_A_PATH, ids=repr)
    def test_incorrect_inputs(self, value: Any) -> None:
        with pytest.raises(TypeError):
            run.read_box_address(value)

    def test_internal_errors_a_directory_cannot_be_read(self, tmp_path: Path) -> None:
        with pytest.raises(run.RunError, match="cannot read"):
            run.read_box_address(tmp_path)

    @pytest.mark.parametrize(
        "line",
        (
            "1 aa:bb 192.168.77.14;reboot box *\n",
            "1 aa:bb 10.0.0.5 box *\n",
            "1 aa:bb 192.168.77.0 box *\n",
            "1 aa:bb 192.168.77.1 box *\n",
            "1 aa:bb 192.168.77.255 box *\n",
            "1 aa:bb fe80::1 box *\n",
            "1 aa:bb -h box *\n",
            "1 aa:bb\n",
        ),
        ids=repr,
    )
    def test_internal_errors(self, line: str, lease_file: Path) -> None:
        lease_file.write_text(line)
        with pytest.raises(run.RunError, match="lease"):
            run.read_box_address(lease_file)

    def test_invalid_lease_encoding_is_a_run_error(self, lease_file: Path) -> None:
        lease_file.write_bytes(b"1 aa:bb 192.168.77.14 \xff *\n")
        with pytest.raises(run.RunError, match="cannot read the lease file"):
            run.read_box_address(lease_file)

    def test_correct_output(self, lease_file: Path) -> None:
        assert run.read_box_address(lease_file) is None
        lease_file.write_text("")
        assert run.read_box_address(lease_file) is None
        lease_file.write_text("\n" + LEASE_LINE)
        assert run.read_box_address(lease_file) == BOX_ADDRESS


class TestTailOfFile:
    def test_all(self, tmp_path: Path) -> None:
        with pytest.raises(TypeError):
            run.tail_of_file("log", 3)  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            run.tail_of_file(Path("log"), "3")  # ty: ignore[invalid-argument-type]
        with pytest.raises(ValueError):
            run.tail_of_file(Path("log"), 0)
        assert "cannot be read" in run.tail_of_file(tmp_path / "missing", 3)
        log_path = tmp_path / "log"
        log_path.write_text("one\ntwo\nthree\nfour\x07\n")
        assert run.tail_of_file(log_path, 2) == "three\nfour\\x07"


class TestWaitForBox:
    @pytest.fixture
    def lease_file(self, tmp_path: Path) -> Path:
        return tmp_path / "leases"

    @pytest.fixture
    def log_path(self, tmp_path: Path) -> Path:
        path = tmp_path / "quarantine.log"
        path.write_text("starting\nerror: interface eno1 does not exist\n")
        return path

    @pytest.mark.parametrize("value", (None, "process", 1), ids=repr)
    def test_incorrect_inputs_process(self, value: object, lease_file: Path, log_path: Path) -> None:
        with pytest.raises(TypeError):
            run.wait_for_box(value, lease_file, log_path)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("value", NOT_A_PATH, ids=repr)
    def test_incorrect_inputs_paths(self, value: Any, lease_file: Path, log_path: Path) -> None:
        process = make_process()
        with pytest.raises(TypeError):
            run.wait_for_box(process, value, log_path)
        with pytest.raises(TypeError):
            run.wait_for_box(process, lease_file, value)

    @pytest.mark.parametrize("value", ("event", 1, True), ids=repr)
    def test_incorrect_inputs_stop_waiting(self, value: object, lease_file: Path, log_path: Path) -> None:
        with pytest.raises(TypeError):
            run.wait_for_box(make_process(), lease_file, log_path, value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self, lease_file: Path, log_path: Path) -> None:
        with patch(f"{MODULE}.time.sleep") as fake_sleep:
            with pytest.raises(run.RunError, match="(?s)status 1.*does not exist"):
                run.wait_for_box(make_process(poll_result=1), lease_file, log_path)
            fake_sleep.assert_not_called()
            lease_file.write_text("1 aa:bb 10.0.0.5 box *\n")
            with pytest.raises(run.RunError, match="lease"):
                run.wait_for_box(make_process(), lease_file, log_path)

    def test_correct_output(self, lease_file: Path, log_path: Path) -> None:
        def write_lease(seconds: float) -> None:
            lease_file.write_text(LEASE_LINE)

        with patch(f"{MODULE}.time.sleep", side_effect=write_lease) as fake_sleep:
            address = run.wait_for_box(make_process(), lease_file, log_path)
        assert address == BOX_ADDRESS
        fake_sleep.assert_called_once_with(run.LEASE_POLL_SECONDS)

    def test_interrupt_propagates(self, lease_file: Path, log_path: Path) -> None:
        with patch(f"{MODULE}.time.sleep", side_effect=KeyboardInterrupt), pytest.raises(KeyboardInterrupt):
            run.wait_for_box(make_process(), lease_file, log_path)

    def test_stop_waiting_ends_the_wait_without_a_lease(self, lease_file: Path, log_path: Path) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        with patch(f"{MODULE}.time.sleep") as fake_sleep:
            with pytest.raises(run.BoxWaitStoppedError, match="did not take an address"):
                run.wait_for_box(make_process(), lease_file, log_path, stop_waiting)
        fake_sleep.assert_not_called()

    def test_a_lease_that_is_there_wins_over_stop_waiting(self, lease_file: Path, log_path: Path) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        lease_file.write_text(LEASE_LINE)
        assert run.wait_for_box(make_process(), lease_file, log_path, stop_waiting) == BOX_ADDRESS


class TestWaitForLogLine:
    @pytest.fixture
    def log_path(self, tmp_path: Path) -> Path:
        path = tmp_path / "quarantine.log"
        path.write_text("starting\n")
        return path

    @pytest.mark.parametrize("value", (None, "process", 1), ids=repr)
    def test_incorrect_inputs_process(self, value: object, log_path: Path) -> None:
        with pytest.raises(TypeError):
            run.wait_for_log_line(value, log_path, "marker")  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("value", NOT_A_PATH, ids=repr)
    def test_incorrect_inputs_path(self, value: Any) -> None:
        with pytest.raises(TypeError):
            run.wait_for_log_line(make_process(), value, "marker")

    @pytest.mark.parametrize("value", NOT_A_STRING, ids=repr)
    def test_incorrect_inputs_marker(self, value: Any, log_path: Path) -> None:
        with pytest.raises(TypeError):
            run.wait_for_log_line(make_process(), log_path, value)

    def test_incorrect_inputs_empty_marker(self, log_path: Path) -> None:
        with pytest.raises(ValueError):
            run.wait_for_log_line(make_process(), log_path, "")

    @pytest.mark.parametrize("value", ("event", 1, True), ids=repr)
    def test_incorrect_inputs_stop_waiting(self, value: object, log_path: Path) -> None:
        with pytest.raises(TypeError):
            run.wait_for_log_line(make_process(), log_path, "marker", value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self, log_path: Path) -> None:
        with patch(f"{MODULE}.time.sleep") as fake_sleep:
            with pytest.raises(run.RunError, match="(?s)status 1.*starting"):
                run.wait_for_log_line(make_process(poll_result=1), log_path, "marker")
            fake_sleep.assert_not_called()
            with pytest.raises(run.RunError, match="cannot read"):
                run.wait_for_log_line(make_process(), log_path.parent / "missing.log", "marker")

    def test_correct_output(self, log_path: Path) -> None:
        def write_marker(seconds: float) -> None:
            log_path.write_text("starting\nthe marker line\n")

        with patch(f"{MODULE}.time.sleep", side_effect=write_marker) as fake_sleep:
            run.wait_for_log_line(make_process(), log_path, "marker line")
        fake_sleep.assert_called_once_with(run.LOG_POLL_SECONDS)

    def test_interrupt_propagates(self, log_path: Path) -> None:
        with patch(f"{MODULE}.time.sleep", side_effect=KeyboardInterrupt), pytest.raises(KeyboardInterrupt):
            run.wait_for_log_line(make_process(), log_path, "marker")

    def test_stop_waiting_ends_the_wait_without_the_marker(self, log_path: Path) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        with patch(f"{MODULE}.time.sleep") as fake_sleep:
            with pytest.raises(run.BoxWaitStoppedError, match="capture period ended"):
                run.wait_for_log_line(make_process(), log_path, "marker", stop_waiting)
        fake_sleep.assert_not_called()

    def test_a_marker_that_is_there_wins_over_stop_waiting(self, log_path: Path) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        run.wait_for_log_line(make_process(), log_path, "starting", stop_waiting)


class TestCheckDevice:
    @pytest.fixture
    def stop_waiting(self) -> threading.Event:
        return threading.Event()

    @pytest.fixture
    def outcome(self) -> run.DeviceCheckOutcome:
        return run.DeviceCheckOutcome()

    @pytest.fixture
    def capture_started(self) -> threading.Event:
        started = threading.Event()
        started.set()
        return started

    @pytest.fixture
    def written(self) -> list[tuple[str, Any]]:
        return []

    @pytest.fixture
    def fakes(self, written: list[tuple[str, Any]]) -> dict[str, MagicMock]:
        def record_write(message: str, file: Any = None) -> None:
            written.append((message, file))

        return {
            "wait_for_log_line": patch(f"{MODULE}.wait_for_log_line").start(),
            "wait_for_box": patch(f"{MODULE}.wait_for_box", return_value=BOX_ADDRESS).start(),
            "scan_device": patch(f"{MODULE}.scan.scan_device", return_value="device result").start(),
            "write": patch(f"{MODULE}.tqdm.write", side_effect=record_write).start(),
        }

    @pytest.fixture
    def check(
        self,
        fakes: dict[str, MagicMock],
        stop_waiting: threading.Event,
        outcome: run.DeviceCheckOutcome,
        capture_started: threading.Event,
    ) -> Callable[..., None]:
        def check_with(**overrides: Any) -> None:
            arguments: dict[str, Any] = {
                "process": make_process(),
                "log_path": Path("quarantine.log"),
                "indicators": INDICATORS,
                "period_hours": 2,
                "stop_waiting": stop_waiting,
                "outcome": outcome,
                "capture_started": capture_started,
            }
            arguments.update(overrides)
            run.check_device(**arguments)

        return check_with

    @pytest.mark.parametrize(
        ("name", "value"),
        (
            ("process", "process"),
            ("log_path", "quarantine.log"),
            ("indicators", None),
            ("period_hours", "2"),
            ("stop_waiting", None),
            ("capture_started", None),
            ("abort_signal", "signal"),
        ),
    )
    def test_incorrect_inputs(
        self, name: str, value: Any, check: Callable[..., None], fakes: dict[str, MagicMock]
    ) -> None:
        # The thread cannot raise to anyone, so a bad argument is kept in the outcome like every other failure.
        outcome = run.DeviceCheckOutcome()
        check(**{name: value}, outcome=outcome)
        assert isinstance(outcome.failure, TypeError)
        fakes["scan_device"].assert_not_called()

    def test_internal_errors(
        self,
        check: Callable[..., None],
        fakes: dict[str, MagicMock],
        outcome: run.DeviceCheckOutcome,
        written: list[tuple[str, Any]],
    ) -> None:
        fakes["scan_device"].side_effect = AdbError("unauthorized\x07")
        check()
        assert isinstance(outcome.failure, AdbError)
        assert outcome.address == BOX_ADDRESS
        assert written[-1] == (r"error: the device checks failed: unauthorized\x07", run.sys.stderr)

    def test_a_failure_before_the_box_has_an_address_is_kept(
        self, check: Callable[..., None], fakes: dict[str, MagicMock], outcome: run.DeviceCheckOutcome
    ) -> None:
        fakes["wait_for_box"].side_effect = run.RunError("a lease is not usable")
        check()
        assert isinstance(outcome.failure, run.RunError)
        assert outcome.address is None
        fakes["scan_device"].assert_not_called()

    def test_the_end_of_the_wait_is_kept_and_is_not_an_error_message(
        self,
        check: Callable[..., None],
        fakes: dict[str, MagicMock],
        outcome: run.DeviceCheckOutcome,
        written: list[tuple[str, Any]],
    ) -> None:
        fakes["wait_for_box"].side_effect = run.BoxWaitStoppedError("no address")
        check()
        assert isinstance(outcome.failure, run.BoxWaitStoppedError)
        assert len(written) == 1
        assert "error:" not in written[0][0]

    def test_correct_output(
        self,
        check: Callable[..., None],
        fakes: dict[str, MagicMock],
        outcome: run.DeviceCheckOutcome,
        stop_waiting: threading.Event,
    ) -> None:
        check()
        assert outcome.result == "device result"
        assert outcome.failure is None
        assert outcome.address == BOX_ADDRESS
        fakes["scan_device"].assert_called_once_with(
            f"{BOX_ADDRESS}:5555", INDICATORS, run.SCAN_BAR_POSITION, abort_signal=None
        )
        markers = [call.args[2] for call in fakes["wait_for_log_line"].call_args_list]
        assert markers == [run.QUARANTINE_ACTIVE_MARKER]
        assert fakes["wait_for_log_line"].call_args.args[3] is stop_waiting
        assert fakes["wait_for_box"].call_args.args[3] is stop_waiting

    def test_the_abort_signal_is_given_to_the_scan(
        self, check: Callable[..., None], fakes: dict[str, MagicMock]
    ) -> None:
        abort_signal = threading.Event()
        check(abort_signal=abort_signal)
        assert fakes["scan_device"].call_args.kwargs["abort_signal"] is abort_signal

    def test_an_aborted_scan_is_kept_without_an_error_message_and_is_never_a_result(
        self,
        check: Callable[..., None],
        fakes: dict[str, MagicMock],
        outcome: run.DeviceCheckOutcome,
        written: list[tuple[str, Any]],
    ) -> None:
        fakes["scan_device"].side_effect = run.scan.ScanAbortedError("aborted")
        check(abort_signal=threading.Event())
        assert isinstance(outcome.failure, run.scan.ScanAbortedError)
        assert outcome.result is None
        assert len(written) == 2
        assert all("error:" not in message for message, _ in written)
        result = run.device_result_from(outcome, INDICATORS)
        assert result.unchecked_items == (UncheckedItem("device checks", "aborted"),)
        assert run.scan.exit_status_for(result) == run.scan.EXIT_STATUS_INCOMPLETE

    def test_connection_prompt_explains_when_the_capture_period_starts(
        self, check: Callable[..., None], written: list[tuple[str, Any]]
    ) -> None:
        check(period_hours=3)
        first_message = written[0][0]
        assert "Connect the box" in first_message
        assert "The capture process has started." in first_message
        assert "3-hour period includes the time before the box connects" in first_message
        assert "quarantine.log" in first_message
        assert "error:" not in first_message

    def test_a_capture_that_did_not_start_is_the_cause_and_nothing_is_printed_or_scanned(
        self,
        check: Callable[..., None],
        fakes: dict[str, MagicMock],
        outcome: run.DeviceCheckOutcome,
        capture_started: threading.Event,
        stop_waiting: threading.Event,
        written: list[tuple[str, Any]],
    ) -> None:
        capture_started.clear()
        outcome.capture_failure = CaptureError("tcpdump failed")
        stop_waiting.set()
        check()
        assert isinstance(outcome.failure, run.BoxWaitStoppedError)
        assert "the capture did not start: tcpdump failed" in str(outcome.failure)
        assert written == []
        fakes["wait_for_log_line"].assert_not_called()
        fakes["scan_device"].assert_not_called()
        result = run.device_result_from(outcome, INDICATORS)
        assert result.unchecked_items[0].subject == "device checks"
        assert "tcpdump failed" in result.unchecked_items[0].cause

    def test_the_message_to_connect_waits_for_the_capture(
        self, check: Callable[..., None], fakes: dict[str, MagicMock], capture_started: threading.Event
    ) -> None:
        capture_started.clear()
        events: list[str] = []
        fakes["write"].side_effect = lambda message, file=None: events.append("write")

        def start_capture_after_one_wait(timeout: float | None = None) -> bool:
            events.append("waited")
            capture_started.set()
            return True

        with patch.object(capture_started, "wait", side_effect=start_capture_after_one_wait):
            check()
        assert events[:2] == ["waited", "write"]


class TestWaitForCaptureToStart:
    @pytest.mark.parametrize("position", range(3))
    def test_incorrect_inputs(self, position: int) -> None:
        good = (threading.Event(), threading.Event(), run.DeviceCheckOutcome())
        arguments: list[Any] = list(good)
        arguments[position] = None
        with pytest.raises(TypeError):
            run.wait_for_capture_to_start(*arguments)

    def test_internal_errors(self) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        outcome = run.DeviceCheckOutcome(capture_failure=CaptureError("no sudo"))
        with pytest.raises(run.BoxWaitStoppedError, match="the capture did not start: no sudo"):
            run.wait_for_capture_to_start(threading.Event(), stop_waiting, outcome)
        with pytest.raises(run.BoxWaitStoppedError, match="ended before it started"):
            run.wait_for_capture_to_start(threading.Event(), stop_waiting, run.DeviceCheckOutcome())

    def test_correct_output(self) -> None:
        capture_started = threading.Event()
        capture_started.set()
        stop_waiting = threading.Event()
        stop_waiting.set()
        # A capture that started wins over a stop that came afterwards.
        assert run.wait_for_capture_to_start(capture_started, stop_waiting, run.DeviceCheckOutcome()) is None


class TestDeviceResultFrom:
    def test_incorrect_inputs(self) -> None:
        with pytest.raises(TypeError):
            run.device_result_from("outcome", INDICATORS)  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            run.device_result_from(run.DeviceCheckOutcome(), None)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with pytest.raises(run.RunError, match="without a result"):
            run.device_result_from(run.DeviceCheckOutcome(address=BOX_ADDRESS), INDICATORS)

    def test_correct_output(self) -> None:
        result = MagicMock(spec=ScanResult)
        assert run.device_result_from(run.DeviceCheckOutcome(result=result), INDICATORS) is result
        failed = run.device_result_from(
            run.DeviceCheckOutcome(address=BOX_ADDRESS, failure=AdbError("unauthorized")), INDICATORS
        )
        assert failed == run.unchecked_device_result(BOX_ADDRESS, INDICATORS, AdbError("unauthorized"))

    def test_a_box_that_never_connected_is_an_unchecked_item_with_that_cause(self) -> None:
        stopped = run.BoxWaitStoppedError("the box did not take an address before the capture period ended")
        result = run.device_result_from(run.DeviceCheckOutcome(failure=stopped), INDICATORS)
        assert result.unchecked_items == (
            UncheckedItem("device checks", "the box did not take an address before the capture period ended"),
        )
        assert result.device_serial == "no address"

    def test_a_capture_that_failed_after_it_was_launched_is_the_cause_of_a_stopped_wait(self) -> None:
        stopped = run.BoxWaitStoppedError("the capture period ended before the quarantine script wrote a marker")
        outcome = run.DeviceCheckOutcome(failure=stopped, capture_failure=CaptureError("tcpdump failed"))
        result = run.device_result_from(outcome, INDICATORS)
        expected_item = UncheckedItem("device checks", "the capture failed: tcpdump failed")
        assert result.unchecked_items == (expected_item,)


class TestBuildReport:
    def test_incorrect_inputs(self) -> None:
        capture_result = make_capture_result(Path("."))
        with pytest.raises(TypeError):
            run.build_report(DEVICE_RESULT, "not a capture result")  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            run.build_report(None, capture_result)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with patch(f"{MODULE}.scan.add_network_check", side_effect=ValueError("bad capture")):
            with pytest.raises(ValueError, match="bad capture"):
                run.build_report(DEVICE_RESULT, make_capture_result(Path(".")))

    @pytest.mark.parametrize("completed", (True, False))
    def test_correct_output(self, completed: bool) -> None:
        with (
            patch(f"{MODULE}.scan.add_network_check", return_value="result") as fake_add,
            patch(f"{MODULE}.scan.format_report", return_value="the report"),
            patch(f"{MODULE}.scan.exit_status_for", return_value=1),
        ):
            capture_result = make_capture_result(Path("."), completed)
            assert run.build_report(DEVICE_RESULT, capture_result) == ("the report", 1, "result")
        fake_add.assert_called_once_with(
            DEVICE_RESULT,
            capture_result.capture_path,
            completed,
            capture_result.start_time,
            capture_result.end_time,
        )


class TestBuildReportFailedHalves:
    def test_a_failed_capture_is_an_unchecked_item_and_the_device_result_is_kept(self) -> None:
        device_result = dataclasses.replace(
            run.unchecked_device_result(BOX_ADDRESS, INDICATORS, AdbError("x")), unchecked_items=()
        )
        with (
            patch(f"{MODULE}.scan.format_report", return_value="the report") as fake_format,
            patch(f"{MODULE}.scan.exit_status_for", return_value=2),
            patch(f"{MODULE}.scan.add_network_check") as fake_add,
        ):
            report_text, status, result = run.build_report(device_result, CaptureError("tcpdump failed"))
        assert (report_text, status) == ("the report", 2)
        assert result is fake_format.call_args.args[0]
        fake_add.assert_not_called()
        assert fake_format.call_args.args[0].unchecked_items == (
            UncheckedItem("network capture", "the capture failed: tcpdump failed"),
        )

    def test_a_failed_device_result_still_gets_the_network_check(self) -> None:
        failed_result = run.unchecked_device_result(BOX_ADDRESS, INDICATORS, AdbError("unauthorized"))
        assert failed_result.unchecked_items == (
            UncheckedItem("all device checks", "the device checks failed: unauthorized"),
        )
        assert failed_result.device_serial == f"{BOX_ADDRESS}:5555"
        capture_result = make_capture_result(Path("."))
        with (
            patch(f"{MODULE}.scan.add_network_check", return_value="result") as fake_add,
            patch(f"{MODULE}.scan.format_report", return_value="the report"),
            patch(f"{MODULE}.scan.exit_status_for", return_value=2),
        ):
            assert run.build_report(failed_result, capture_result) == ("the report", 2, "result")
        fake_add.assert_called_once_with(
            failed_result, capture_result.capture_path, True, capture_result.start_time, capture_result.end_time
        )

    def test_an_aborted_scan_keeps_its_findings_and_is_still_not_checked(self) -> None:
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "a bad file")
        result = run.unchecked_device_result(BOX_ADDRESS, INDICATORS, ScanAbortedError("aborted", (finding,)))
        assert result.findings == (finding,)
        assert result.unchecked_items == (UncheckedItem("device checks", "aborted"),)

    @pytest.mark.parametrize("value", (1, b"192.168.77.14", ["192.168.77.14"]), ids=repr)
    def test_incorrect_inputs_of_unchecked_device_result_address(self, value: object) -> None:
        with pytest.raises(TypeError):
            run.unchecked_device_result(value, INDICATORS, AdbError("x"))  # ty: ignore[invalid-argument-type]

    def test_incorrect_inputs_of_unchecked_device_result(self) -> None:
        with pytest.raises(TypeError):
            run.unchecked_device_result(BOX_ADDRESS, None, AdbError("x"))  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            run.unchecked_device_result(BOX_ADDRESS, INDICATORS, "not an error")  # ty: ignore[invalid-argument-type]


class TestWriteReport:
    @pytest.mark.parametrize("value", (None, 1, b"text"), ids=repr)
    def test_incorrect_inputs_text(self, value: object, tmp_path: Path) -> None:
        with pytest.raises(TypeError):
            run.write_report(value, tmp_path, START_TIME)  # ty: ignore[invalid-argument-type]

    def test_incorrect_inputs(self, tmp_path: Path) -> None:
        with pytest.raises(TypeError):
            run.write_report("text", "captures", START_TIME)  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            run.write_report("text", tmp_path, "now")  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self, tmp_path: Path) -> None:
        with pytest.raises(run.RunError, match="report"):
            run.write_report("text", tmp_path / "missing", START_TIME)
        run.write_report("text", tmp_path, START_TIME)
        with pytest.raises(run.RunError, match="report"):
            run.write_report("again", tmp_path, START_TIME)
        assert (tmp_path / "report-2026-11-15T09-30-05.md").read_text() == "text"

    def test_correct_output(self, tmp_path: Path) -> None:
        path = run.write_report("the report\n", tmp_path, START_TIME)
        assert path == tmp_path / "report-2026-11-15T09-30-05.md"
        assert path.read_text() == "the report\n"


class TestPrintLateFirewallWarnings:
    WARNING = "warning: firewall rules were missing and were restored"

    def test_incorrect_inputs(self) -> None:
        with pytest.raises(TypeError):
            run.print_late_firewall_warnings("log", 0)  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            run.print_late_firewall_warnings(Path("log"), "0")  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        run.print_late_firewall_warnings(tmp_path / "missing.log", 0)
        assert "cannot read the quarantine log file" in capsys.readouterr().err

    def test_correct_output(self, tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
        log_path = tmp_path / "script.log"
        log_path.write_text(f"{self.WARNING}\nother line\n{self.WARNING}\n")
        run.print_late_firewall_warnings(log_path, 1)
        assert capsys.readouterr().out == f"{self.WARNING}\n"


class TestWaitForQuarantineToEnd:
    @pytest.mark.parametrize("value", (None, "process", 1), ids=repr)
    def test_incorrect_inputs(self, value: object) -> None:
        with pytest.raises(TypeError):
            run.wait_for_quarantine_to_end(value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        process = make_process()
        process.wait.side_effect = OSError("lost the child")
        with pytest.raises(OSError, match="lost the child"):
            run.wait_for_quarantine_to_end(process)

    def test_a_time_out_warns_and_keeps_waiting_because_the_script_may_still_be_in_its_wait_for_a_link(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        process = make_process()
        process.wait.side_effect = [subprocess.TimeoutExpired("sudo", 180), subprocess.TimeoutExpired("sudo", 180), 0]
        assert run.wait_for_quarantine_to_end(process) == 0
        errors = capsys.readouterr().err
        assert process.wait.call_count == 3
        assert errors.count("did not end") == 2
        assert "Ctrl-C" in errors
        assert "sudo kill 4242" in errors

    def test_correct_output(self) -> None:
        process = make_process(wait_result=0)
        assert run.wait_for_quarantine_to_end(process) == 0
        process.wait.assert_called_once_with(timeout=run.QUARANTINE_END_TIMEOUT_SECONDS)

    def test_ctrl_c_while_waiting_keeps_waiting(self, capsys: pytest.CaptureFixture[str]) -> None:
        process = make_process(wait_result=130)
        process.wait.side_effect = [KeyboardInterrupt, KeyboardInterrupt, 130]
        assert run.wait_for_quarantine_to_end(process) == 130
        assert process.wait.call_count == 3
        assert "clean-up" in capsys.readouterr().out


class TestFirewallWarningLines:
    @pytest.fixture
    def log_path(self, tmp_path: Path) -> Path:
        return tmp_path / "quarantine.log"

    @pytest.mark.parametrize("value", NOT_A_PATH, ids=repr)
    def test_incorrect_inputs(self, value: Any) -> None:
        with pytest.raises(TypeError):
            run.firewall_warning_lines(value)

    def test_internal_errors(self, log_path: Path) -> None:
        with pytest.raises(run.RunError, match="cannot read"):
            run.firewall_warning_lines(log_path)

    def test_correct_output(self, log_path: Path) -> None:
        warning_one = "warning: firewall rules were missing and were restored (IPv4)"
        warning_two = "warning: firewall rules were missing and were restored (IPv6)"
        log_path.write_text(
            f"Quarantine is active\n{warning_one}\nan error: warning: firewall rules were missing\n{warning_two}\n"
        )
        assert run.firewall_warning_lines(log_path) == [warning_one, warning_two]
        log_path.write_text("Quarantine is active\n")
        assert run.firewall_warning_lines(log_path) == []


class TestCloseQuarantineInput:
    @pytest.mark.parametrize("value", (None, "process", 1), ids=repr)
    def test_incorrect_inputs(self, value: object) -> None:
        with pytest.raises(TypeError):
            run.close_quarantine_input(value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        process = make_process()
        process.stdin = None
        with pytest.raises(run.RunError, match="without an input pipe"):
            run.close_quarantine_input(process)
        process = make_process()
        process.stdin.close.side_effect = OSError("broken")
        with pytest.raises(run.RunError, match="broken"):
            run.close_quarantine_input(process)

    def test_correct_output(self) -> None:
        process = make_process()
        run.close_quarantine_input(process)
        process.stdin.close.assert_called_once_with()
        process.stdin.write.assert_not_called()


def end(process: Any, capsys: pytest.CaptureFixture[str]) -> tuple[int | None, str, str]:
    status = run.end_quarantine(process)
    captured = capsys.readouterr()
    return status, captured.out, captured.err


class TestEndQuarantine:
    @pytest.mark.parametrize("value", (None, "process", 1), ids=repr)
    def test_incorrect_inputs(self, value: object) -> None:
        with pytest.raises(TypeError):
            run.end_quarantine(value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self, capsys: pytest.CaptureFixture[str]) -> None:
        process = make_process(wait_result=0)
        process.stdin.close.side_effect = OSError("broken")
        status, _, errors = end(process, capsys)
        assert status == 0
        assert "broken" in errors
        process.wait.assert_called_once()

    def test_ctrl_c_while_closing_the_pipe_still_waits_for_the_script(self, capsys: pytest.CaptureFixture[str]) -> None:
        process = make_process(wait_result=0)
        process.stdin.close.side_effect = KeyboardInterrupt
        status, _, _ = end(process, capsys)
        assert status == 0
        process.wait.assert_called_once()

    def test_correct_output(self, capsys: pytest.CaptureFixture[str]) -> None:
        process = make_process(wait_result=3)
        order: list[str] = []
        process.stdin.close.side_effect = lambda: order.append("close")
        process.wait.side_effect = lambda timeout: order.append("wait") or 3
        status, output, errors = end(process, capsys)
        assert status == 3
        assert order == ["close", "wait"]
        assert "Waiting for its clean-up" in output
        assert errors == ""


class TestStopDeviceThread:
    @pytest.fixture
    def abort_signal(self) -> threading.Event:
        return threading.Event()

    @pytest.fixture
    def thread(self) -> MagicMock:
        fake_thread = MagicMock(spec=threading.Thread)
        fake_thread.is_alive.return_value = False
        return fake_thread

    @staticmethod
    def stop(thread: MagicMock, abort_signal: threading.Event, capsys: pytest.CaptureFixture[str]) -> tuple[str, str]:
        run.stop_device_thread(thread, abort_signal)
        captured = capsys.readouterr()
        return captured.out, captured.err

    @pytest.mark.parametrize("value", (None, "thread", 1), ids=repr)
    def test_incorrect_inputs_thread(self, value: object, thread: MagicMock, abort_signal: threading.Event) -> None:
        with pytest.raises(TypeError):
            run.stop_device_thread(value, abort_signal)  # ty: ignore[invalid-argument-type]
        thread.join.assert_not_called()
        assert not abort_signal.is_set()

    @pytest.mark.parametrize("value", (None, "signal", 1), ids=repr)
    def test_incorrect_inputs_abort_signal(
        self, value: object, thread: MagicMock, abort_signal: threading.Event
    ) -> None:
        with pytest.raises(TypeError):
            run.stop_device_thread(thread, value)  # ty: ignore[invalid-argument-type]
        thread.join.assert_not_called()
        assert not abort_signal.is_set()

    def test_internal_errors(
        self, thread: MagicMock, abort_signal: threading.Event, capsys: pytest.CaptureFixture[str]
    ) -> None:
        thread.join.side_effect = RuntimeError("cannot join")
        with pytest.raises(RuntimeError):
            self.stop(thread, abort_signal, capsys)
        assert abort_signal.is_set()

    def test_a_second_ctrl_c_during_the_wait_is_said_and_does_not_escape(
        self, thread: MagicMock, abort_signal: threading.Event, capsys: pytest.CaptureFixture[str]
    ) -> None:
        thread.join.side_effect = KeyboardInterrupt
        _, errors = self.stop(thread, abort_signal, capsys)
        assert "Interrupted again" in errors
        assert abort_signal.is_set()

    def test_correct_output_for_a_thread_that_ends(
        self, thread: MagicMock, abort_signal: threading.Event, capsys: pytest.CaptureFixture[str]
    ) -> None:
        signal_states: list[bool] = []
        thread.join.side_effect = lambda timeout=None: signal_states.append(abort_signal.is_set())
        output, errors = self.stop(thread, abort_signal, capsys)
        assert signal_states == [True]
        thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)
        assert (output, errors) == ("", "")

    def test_a_thread_that_does_not_end_is_said_and_the_program_goes_on(
        self, thread: MagicMock, abort_signal: threading.Event, capsys: pytest.CaptureFixture[str]
    ) -> None:
        thread.is_alive.return_value = True
        _, errors = self.stop(thread, abort_signal, capsys)
        assert f"{run.DEVICE_THREAD_ABORT_WAIT_SECONDS:.0f} seconds" in errors
        assert "adb" in errors
        assert "continues" in errors
        assert abort_signal.is_set()


class TestRunWithQuarantine:
    @pytest.fixture
    def log_path(self) -> Path:
        return Path("quarantine.log")

    @pytest.fixture
    def order(self) -> list[str]:
        return []

    @pytest.fixture
    def capture_result(self) -> CaptureResult:
        return make_capture_result(Path("."))

    @pytest.fixture
    def fake_thread_class(self) -> MagicMock:
        return patch(f"{MODULE}.threading.Thread").start()

    @pytest.fixture
    def fakes(
        self, order: list[str], capture_result: CaptureResult, fake_thread_class: MagicMock
    ) -> dict[str, MagicMock]:
        fake_functions = {
            name: patch(f"{MODULE}.{name}").start()
            for name in (
                "wait_for_log_line",
                "device_result_from",
                "build_report",
                "write_report",
                "write_unreadable_paths",
                "write_scan_data",
                "firewall_warning_lines",
                "end_quarantine",
                "capture.capture_traffic",
            )
        }
        fake_functions["write_unreadable_paths"].return_value = Path("unreadable.txt")
        fake_functions["write_scan_data"].return_value = Path("scan-data.json")
        fake_functions["device_result_from"].return_value = DEVICE_RESULT
        fake_functions["build_report"].return_value = ("THE REPORT", 1, FINAL_RESULT)
        fake_functions["write_report"].return_value = Path("report.txt")
        fake_functions["firewall_warning_lines"].return_value = []
        fake_functions["end_quarantine"].return_value = 0
        fake_functions["capture.capture_traffic"].return_value = capture_result
        for name in ("wait_for_log_line", "capture.capture_traffic", "build_report", "write_report", "end_quarantine"):
            fake = fake_functions[name]
            fake.side_effect = lambda *args, _name=name, _fake=fake, **kwargs: order.append(_name) or _fake.return_value
        return fake_functions

    @pytest.fixture
    def thread(self, fakes: dict[str, MagicMock], fake_thread_class: MagicMock, order: list[str]) -> MagicMock:
        fake_thread = fake_thread_class.return_value
        fake_thread.start.side_effect = lambda: order.append("thread start")
        fake_thread.join.side_effect = lambda timeout=None: order.append(
            "thread join" if timeout is None else "thread stop"
        )
        fake_thread.is_alive.return_value = False
        return fake_thread

    @pytest.fixture
    def run_it(
        self, fakes: dict[str, MagicMock], thread: MagicMock, log_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> Callable[..., tuple[int, str, str]]:
        def run_with(process: Any = None) -> tuple[int, str, str]:
            status = run.run_with_quarantine(
                make_process() if process is None else process, INDICATORS, INTERFACE, 2, log_path, START_TIME
            )
            captured = capsys.readouterr()
            return status, captured.out, captured.err

        return run_with

    @pytest.mark.parametrize("value", (None, "process"), ids=repr)
    def test_incorrect_inputs_process(
        self, value: object, fakes: dict[str, MagicMock], thread: MagicMock, log_path: Path
    ) -> None:
        with pytest.raises(TypeError):
            run.run_with_quarantine(value, INDICATORS, INTERFACE, 2, log_path, START_TIME)  # ty: ignore[invalid-argument-type]
        fakes["end_quarantine"].assert_not_called()
        fakes["capture.capture_traffic"].assert_not_called()

    def test_incorrect_inputs(self, fakes: dict[str, MagicMock], thread: MagicMock, log_path: Path) -> None:
        with pytest.raises(TypeError):
            run.run_with_quarantine(make_process(), INDICATORS, INTERFACE, 2, "log", START_TIME)  # ty: ignore[invalid-argument-type]
        with pytest.raises(TypeError):
            run.run_with_quarantine(make_process(), INDICATORS, INTERFACE, 2, log_path, "now")  # ty: ignore[invalid-argument-type]
        fakes["end_quarantine"].assert_not_called()
        fakes["capture.capture_traffic"].assert_not_called()

    def test_correct_output(
        self,
        fakes: dict[str, MagicMock],
        fake_thread_class: MagicMock,
        capture_result: CaptureResult,
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        process = make_process()
        status, output, errors = run_it(process)
        assert status == 1
        assert "THE REPORT" in output
        assert "report.txt" in output
        assert errors == ""
        fakes["end_quarantine"].assert_called_once_with(process)
        fakes["capture.capture_traffic"].assert_called_once_with(
            INTERFACE,
            run.CAPTURES_DIRECTORY,
            run.CAPTURE_BAR_POSITION,
            2,
            on_started=fake_thread_class.call_args.kwargs["args"][6].set,
        )
        assert fakes["build_report"].call_args.args == (DEVICE_RESULT, capture_result)
        assert fakes["write_unreadable_paths"].call_args.args[:2] == (UNREADABLE_PROBLEMS, run.CAPTURES_DIRECTORY)
        assert "unreadable.txt" in output
        assert fakes["write_scan_data"].call_args.args[:2] == (FINAL_RESULT, run.CAPTURES_DIRECTORY)
        assert "scan-data.json" in output
        assert run.SCAN_BAR_POSITION != run.CAPTURE_BAR_POSITION

    def test_the_steps_run_in_order(
        self, fakes: dict[str, MagicMock], order: list[str], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        run_it()
        assert order == [
            "wait_for_log_line",
            "thread start",
            "capture.capture_traffic",
            "thread join",
            "build_report",
            "write_report",
            "end_quarantine",
        ]
        assert fakes["wait_for_log_line"].call_args.args[2] == run.LINK_WAIT_MARKER

    def test_the_device_thread_is_a_daemon_that_gets_the_stop_event_and_is_stopped_after_the_capture(
        self,
        fake_thread_class: MagicMock,
        thread: MagicMock,
        log_path: Path,
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        process = make_process()
        stop_states: list[bool] = []
        abort_states: list[bool] = []
        thread.join.side_effect = lambda timeout=None: (
            stop_states.append(fake_thread_class.call_args.kwargs["args"][4].is_set()),
            abort_states.append(fake_thread_class.call_args.kwargs["args"][7].is_set()),
        )
        run_it(process)
        keyword_arguments = fake_thread_class.call_args.kwargs
        assert keyword_arguments["target"] is run.check_device
        assert keyword_arguments["daemon"]
        assert keyword_arguments["args"][:4] == (process, log_path, INDICATORS, 2)
        assert isinstance(keyword_arguments["args"][4], threading.Event)
        assert isinstance(keyword_arguments["args"][5], run.DeviceCheckOutcome)
        assert isinstance(keyword_arguments["args"][6], threading.Event)
        abort_signal = keyword_arguments["args"][7]
        assert isinstance(abort_signal, threading.Event)
        assert abort_signal not in keyword_arguments["args"][4:7]
        assert stop_states == [True]
        # The normal end lets a scan that still runs finish: the signal stays unset and the join has no timeout.
        assert abort_states == [False]
        assert not abort_signal.is_set()
        thread.join.assert_called_once_with()

    def test_a_clean_report_status_is_kept(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["build_report"].return_value = ("THE REPORT", 0, FINAL_RESULT)
        assert run_it()[0] == 0

    def test_the_firewall_warnings_are_printed_after_the_report(
        self, fakes: dict[str, MagicMock], log_path: Path, run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["firewall_warning_lines"].return_value = ["warning: firewall rules were missing and were restored"]
        _, output, _ = run_it()
        assert output.index("THE REPORT") < output.index("warning: firewall rules were missing")
        assert output.count("warning: firewall rules were missing") == 1
        fakes["firewall_warning_lines"].assert_called_with(log_path)

    def test_a_warning_that_came_after_the_first_read_or_after_a_write_failure_is_still_printed(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        first = "warning: firewall rules were missing and were restored"
        fakes["firewall_warning_lines"].side_effect = [[first], [first, first]]
        _, output, _ = run_it()
        assert output.count(first) == 2
        fakes["firewall_warning_lines"].side_effect = None
        fakes["firewall_warning_lines"].return_value = [first]
        fakes["write_report"].side_effect = run.RunError("cannot write")
        _, output, _ = run_it()
        assert output.count(first) == 1

    def test_no_warning_is_read_when_no_report_exists(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        run_it()
        fakes["firewall_warning_lines"].assert_not_called()

    def test_the_script_ending_before_the_end_marks_the_capture_incomplete_and_is_status_two(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        status, _, errors = run_it(make_process(poll_result=1))
        assert status == 2
        assert not fakes["build_report"].call_args.args[1].completed_full_period
        assert "script ended before the end of the run" in errors
        fakes["end_quarantine"].assert_called_once()

    def test_a_clean_up_with_a_failure_status_is_status_two_and_shows_the_log(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["end_quarantine"].side_effect = None
        fakes["end_quarantine"].return_value = 3
        status, _, errors = run_it()
        assert status == 2
        assert "ended with status 3" in errors

    def test_the_report_is_written_before_it_is_printed_and_a_write_failure_is_an_error(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["write_report"].side_effect = run.RunError("cannot write")
        status, output, errors = run_it()
        assert status == 2
        assert "THE REPORT" in output
        assert "cannot write" in errors
        fakes["end_quarantine"].assert_called_once()

    def test_a_capture_that_fails_ends_the_run_with_status_two_but_keeps_the_device_result(
        self,
        fakes: dict[str, MagicMock],
        fake_thread_class: MagicMock,
        thread: MagicMock,
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        capture_failure = CaptureError("tcpdump failed")
        fakes["capture.capture_traffic"].side_effect = capture_failure
        status, _, errors = run_it()
        assert status == 2
        assert "tcpdump failed" in errors
        assert fakes["build_report"].call_args.args[1] is capture_failure
        assert fake_thread_class.call_args.kwargs["args"][5].capture_failure is capture_failure
        fakes["end_quarantine"].assert_called_once()
        thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)
        assert fake_thread_class.call_args.kwargs["args"][7].is_set()

    def test_a_capture_that_fails_while_the_device_thread_does_not_stop_still_makes_the_report(
        self, fakes: dict[str, MagicMock], thread: MagicMock, run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["capture.capture_traffic"].side_effect = CaptureError("tcpdump failed")
        thread.is_alive.return_value = True
        status, _, errors = run_it()
        assert status == 2
        assert "did not stop" in errors
        fakes["device_result_from"].assert_not_called()
        device_result = fakes["build_report"].call_args.args[0]
        assert [item.subject for item in device_result.unchecked_items] == ["device checks"]
        fakes["write_report"].assert_called_once()
        fakes["end_quarantine"].assert_called_once()

    def test_an_error_before_the_capture_ends_the_quarantine(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["wait_for_log_line"].side_effect = run.RunError("the script ended")
        process = make_process()
        status, _, errors = run_it(process)
        assert status == 2
        assert "error: the script ended" in errors
        assert "ends the quarantine now" in errors
        fakes["capture.capture_traffic"].assert_not_called()
        fakes["end_quarantine"].assert_called_once_with(process)

    def test_an_unexpected_exception_is_an_error_and_ends_the_quarantine(
        self,
        fakes: dict[str, MagicMock],
        fake_thread_class: MagicMock,
        thread: MagicMock,
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        fakes["capture.capture_traffic"].side_effect = ValueError("bad period")
        status, _, errors = run_it()
        assert status == 2
        assert "bad period" in errors
        fakes["end_quarantine"].assert_called_once()
        thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)
        assert fake_thread_class.call_args.kwargs["args"][7].is_set()
        assert "The device checks did not finish" in errors

    def test_a_device_finding_is_reported_when_the_run_stops_on_an_unexpected_exception(
        self,
        fakes: dict[str, MagicMock],
        fake_thread_class: MagicMock,
        thread: MagicMock,
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "a bad file")
        thread.start.side_effect = lambda: setattr(
            fake_thread_class.call_args.kwargs["args"][5], "result", make_result(findings=(finding,))
        )
        fakes["capture.capture_traffic"].side_effect = ValueError("bad period")
        status, _, errors = run_it()
        assert status == 2
        assert "Device finding: somewhere: a bad file" in errors

    def test_a_finding_of_an_aborted_scan_is_reported_when_the_run_stops_on_an_unexpected_exception(
        self,
        fakes: dict[str, MagicMock],
        fake_thread_class: MagicMock,
        thread: MagicMock,
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "a bad file")
        thread.start.side_effect = lambda: setattr(
            fake_thread_class.call_args.kwargs["args"][5], "failure", ScanAbortedError("aborted", (finding,))
        )
        fakes["capture.capture_traffic"].side_effect = ValueError("bad period")
        status, _, errors = run_it()
        assert status == 2
        assert "Device finding: somewhere: a bad file" in errors
        assert "The device checks did not finish: aborted" in errors

    def test_the_device_thread_result_missing_is_an_error(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["device_result_from"].side_effect = run.RunError("without a result")
        status, _, errors = run_it()
        assert status == 2
        assert "without a result" in errors
        fakes["end_quarantine"].assert_called_once()

    def test_ctrl_c_during_the_capture_ends_the_quarantine_and_does_not_wait_for_the_thread(
        self, fakes: dict[str, MagicMock], thread: MagicMock, run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        status, output, _ = run_it()
        assert status == 2
        assert "THE REPORT" not in output
        assert "uv run badbox-botnet-detector --only-network-check PATH" in output
        assert "make run" not in output
        thread.join.assert_not_called()
        fakes["end_quarantine"].assert_called_once()

    def test_ctrl_c_during_the_capture_aborts_the_device_checks_and_waits_for_them_before_the_quarantine_ends(
        self,
        fakes: dict[str, MagicMock],
        fake_thread_class: MagicMock,
        thread: MagicMock,
        order: list[str],
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        thread.is_alive.side_effect = [True, False]
        status, _, errors = run_it()
        assert status == 2
        assert fake_thread_class.call_args.kwargs["args"][7].is_set()
        assert order == ["wait_for_log_line", "thread start", "thread stop", "end_quarantine"]
        thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)
        assert "did not stop" not in errors

    def test_a_device_thread_that_does_not_end_is_said_and_the_quarantine_still_ends(
        self,
        fakes: dict[str, MagicMock],
        thread: MagicMock,
        order: list[str],
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        thread.is_alive.side_effect = None
        thread.is_alive.return_value = True
        status, _, errors = run_it()
        assert status == 2
        assert "did not stop" in errors
        assert order[-2:] == ["thread stop", "end_quarantine"]
        thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)

    def test_ctrl_c_while_waiting_for_the_thread_aborts_it_and_waits_only_the_fixed_time(
        self,
        fakes: dict[str, MagicMock],
        fake_thread_class: MagicMock,
        thread: MagicMock,
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        thread.join.side_effect = [KeyboardInterrupt, None]
        thread.is_alive.side_effect = [True, False]
        status, _, _ = run_it()
        assert status == 2
        assert fake_thread_class.call_args.kwargs["args"][7].is_set()
        assert thread.join.call_args_list[-1].kwargs == {"timeout": run.DEVICE_THREAD_ABORT_WAIT_SECONDS}
        fakes["end_quarantine"].assert_called_once()

    def test_a_second_ctrl_c_while_the_thread_is_stopped_still_ends_the_quarantine(
        self, fakes: dict[str, MagicMock], thread: MagicMock, run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        thread.is_alive.return_value = True
        thread.join.side_effect = KeyboardInterrupt
        status, _, errors = run_it()
        assert status == 2
        assert "Interrupted again" in errors
        fakes["end_quarantine"].assert_called_once()

    def test_an_error_before_the_thread_exists_sets_no_signal_and_waits_for_no_thread(
        self,
        fakes: dict[str, MagicMock],
        fake_thread_class: MagicMock,
        thread: MagicMock,
        run_it: Callable[..., tuple[int, str, str]],
    ) -> None:
        fakes["wait_for_log_line"].side_effect = run.RunError("the script ended")
        run_it()
        fake_thread_class.assert_not_called()
        thread.join.assert_not_called()

    def test_ctrl_c_while_waiting_for_the_thread_does_not_hang_and_ends_the_quarantine(
        self, fakes: dict[str, MagicMock], thread: MagicMock, run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        thread.join.side_effect = KeyboardInterrupt
        status, _, _ = run_it()
        assert status == 2
        fakes["end_quarantine"].assert_called_once()

    def test_ctrl_c_before_the_firewall_is_in_place_ends_the_quarantine(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["wait_for_log_line"].side_effect = KeyboardInterrupt
        status, _, _ = run_it()
        assert status == 2
        fakes["capture.capture_traffic"].assert_not_called()
        fakes["end_quarantine"].assert_called_once()

    def test_ctrl_c_after_the_report_keeps_its_status_and_a_failed_clean_up_is_not_judged(
        self, fakes: dict[str, MagicMock], run_it: Callable[..., tuple[int, str, str]]
    ) -> None:
        fakes["write_report"].side_effect = KeyboardInterrupt
        fakes["end_quarantine"].side_effect = None
        fakes["end_quarantine"].return_value = 130
        status, output, _ = run_it()
        assert status == 1
        assert "THE REPORT" in output
        assert "report was not saved" in output
        fakes["end_quarantine"].assert_called_once()


class TestRunCommand:
    """run_command now receives the checked options: the command line itself is tested in TestCommandLine."""

    @pytest.fixture
    def calls(self) -> list[str]:
        return []

    @pytest.fixture
    def fakes(self, calls: list[str]) -> dict[str, MagicMock]:
        fake_functions: dict[str, MagicMock] = {}
        for name, result in (
            ("list_ethernet_ports", ["eno1"]),
            ("choose_port", INTERFACE),
            ("load_indicators", INDICATORS),
            ("authenticate_sudo", None),
            ("start_quarantine", make_process()),
            ("run_with_quarantine", 1),
        ):
            fake = patch(f"{MODULE}.{name}", return_value=result).start()
            fake.side_effect = lambda *args, _name=name, _result=result, **kwargs: calls.append(_name) or _result
            fake_functions[name] = fake
        patch(f"{MODULE}.capture.current_time", return_value=START_TIME).start()
        return fake_functions

    def test_correct_output(self, fakes: dict[str, MagicMock], calls: list[str]) -> None:
        assert run.run_command(None, 3, None, None) == 1
        assert calls == [
            "list_ethernet_ports",
            "choose_port",
            "load_indicators",
            "authenticate_sudo",
            "start_quarantine",
            "run_with_quarantine",
        ]
        assert fakes["run_with_quarantine"].call_args.args[2:3] == (INTERFACE,)
        assert fakes["run_with_quarantine"].call_args.args[3] == 3
        log_path = fakes["start_quarantine"].call_args.args[1]
        assert log_path.name == "quarantine-2026-11-15T09-30-05.log"

    def test_the_requested_interface_is_given_to_the_choice_of_the_port(self, fakes: dict[str, MagicMock]) -> None:
        run.run_command("eno1", 3, None, None)
        assert fakes["choose_port"].call_args.args[1] == "eno1"

    @pytest.mark.parametrize("failing", ("list_ethernet_ports", "choose_port", "load_indicators", "authenticate_sudo"))
    def test_nothing_starts_when_an_earlier_step_fails(
        self, failing: str, fakes: dict[str, MagicMock], calls: list[str]
    ) -> None:
        fakes[failing].side_effect = run.RunError("stop")
        with pytest.raises(run.RunError):
            run.run_command(None, 2, None, None)
        assert "start_quarantine" not in calls

    @pytest.mark.parametrize(
        ("device_address", "capture_file"),
        (
            (DEVICE_ADDRESS, None),
            (None, Path("c.log")),
            (DEVICE_ADDRESS, Path("c.log")),
        ),
        ids=repr,
    )
    def test_a_named_part_starts_no_quarantine_and_no_sudo(
        self, device_address: str | None, capture_file: Path | None, fakes: dict[str, MagicMock], calls: list[str]
    ) -> None:
        patch(f"{MODULE}.run_partial_check", return_value=2).start()
        assert run.run_command(None, 2, device_address, capture_file) == 2
        assert calls == []

    def test_the_named_parts_are_passed_on(self, fakes: dict[str, MagicMock]) -> None:
        fake = patch(f"{MODULE}.run_partial_check", return_value=0).start()
        run.run_command(None, 2, None, Path("c.log"))
        fake.assert_called_once_with(None, Path("c.log"))

    def test_start_failure_propagates(self, fakes: dict[str, MagicMock], calls: list[str]) -> None:
        fakes["start_quarantine"].side_effect = run.RunError("cannot start")
        with pytest.raises(run.RunError, match="cannot start"):
            run.run_command(None, 2, None, None)
        assert "run_with_quarantine" not in calls

    @pytest.mark.parametrize(
        ("arguments", "expected_error"),
        (
            ((5, 2, None, None), TypeError),
            ((None, "2", None, None), TypeError),
            ((None, True, None, None), TypeError),
            ((None, 2, 5, None), TypeError),
            ((None, 2, None, "c.log"), TypeError),
        ),
        ids=repr,
    )
    def test_incorrect_inputs(
        self, arguments: tuple[Any, ...], expected_error: type[Exception], fakes: dict[str, MagicMock], calls: list[str]
    ) -> None:
        with pytest.raises(expected_error):
            run.run_command(*arguments)
        assert calls == []


class TestRunPartialCheck:
    CAPTURE_FILE = Path("capture.log")

    @pytest.fixture
    def fakes(self) -> dict[str, MagicMock]:
        return {
            "load_indicators": patch(f"{MODULE}.load_indicators", return_value=make_result().indicators).start(),
            "scan_device": patch(f"{MODULE}.scan.scan_device", return_value=make_result()).start(),
            "add_network_check": patch(
                f"{MODULE}.scan.add_network_check", side_effect=lambda result, path: result
            ).start(),
            "authenticate_sudo": patch(f"{MODULE}.authenticate_sudo").start(),
            "start_quarantine": patch(f"{MODULE}.start_quarantine").start(),
            "capture_traffic": patch(f"{MODULE}.capture.capture_traffic").start(),
        }

    @staticmethod
    def partial(device_address: Any, capture_file: Any, capsys: pytest.CaptureFixture[str]) -> tuple[int, str, str]:
        status = run.run_partial_check(device_address, capture_file)
        captured = capsys.readouterr()
        return status, captured.out, captured.err

    @staticmethod
    def assert_nothing_privileged_ran(fakes: dict[str, MagicMock]) -> None:
        for name in ("authenticate_sudo", "start_quarantine", "capture_traffic"):
            fakes[name].assert_not_called()

    @pytest.mark.parametrize(
        ("device_address", "capture_file"), ((5, None), (None, "capture.log"), (None, None)), ids=repr
    )
    def test_incorrect_inputs(self, device_address: object, capture_file: object, fakes: dict[str, MagicMock]) -> None:
        with pytest.raises((TypeError, ValueError)):
            run.run_partial_check(device_address, capture_file)  # ty: ignore[invalid-argument-type]
        fakes["scan_device"].assert_not_called()

    def test_a_device_failure_does_not_stop_the_network_check(
        self, fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        fakes["scan_device"].side_effect = AdbError("no device")
        finding = Finding(FindingKind.NETWORK, "dns", "value", "description")
        fakes["add_network_check"].side_effect = lambda result, path: dataclasses.replace(result, findings=(finding,))
        status, output, errors = self.partial(DEVICE_ADDRESS, self.CAPTURE_FILE, capsys)
        assert status == 1
        assert "no device" in errors
        assert "all device checks" in output
        assert DEVICE_ADDRESS in output
        assert fakes["add_network_check"].call_args.args[1] == self.CAPTURE_FILE
        fakes["add_network_check"].side_effect = lambda result, path: result
        status, _, _ = self.partial(DEVICE_ADDRESS, self.CAPTURE_FILE, capsys)
        assert status == 2

    def test_a_missing_capture_file_is_an_unchecked_item_and_not_a_stop(
        self, tmp_path: Path, fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        patch.stopall()
        indicators = make_result().indicators
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "description")
        missing_path = tmp_path / "missing.log"
        with (
            patch(f"{MODULE}.load_indicators", return_value=indicators),
            patch(f"{MODULE}.scan.scan_device", return_value=make_result()) as fake_scan,
        ):
            status, output, _ = self.partial(DEVICE_ADDRESS, missing_path, capsys)
            assert status == 2
            assert "could not read the capture" in output
            fake_scan.return_value = make_result(findings=(finding,))
            status, _, _ = self.partial(DEVICE_ADDRESS, missing_path, capsys)
            assert status == 1

    def test_internal_errors(self, fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]) -> None:
        fakes["load_indicators"].side_effect = ValueError("bad table")
        with pytest.raises(ValueError):
            self.partial(DEVICE_ADDRESS, None, capsys)
        fakes["load_indicators"].side_effect = None
        fakes["add_network_check"].side_effect = ValueError("bad capture")
        with pytest.raises(ValueError):
            self.partial(None, self.CAPTURE_FILE, capsys)
        self.assert_nothing_privileged_ran(fakes)

    def test_both_parts_run_and_nothing_is_unchecked_for_that_reason(
        self, fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        status, output, _ = self.partial(DEVICE_ADDRESS, self.CAPTURE_FILE, capsys)
        assert status == 0
        assert "no device address was given" not in output
        assert "`no capture was supplied`" not in output
        assert fakes["scan_device"].call_args.args == (DEVICE_ADDRESS, fakes["load_indicators"].return_value, 0)
        assert fakes["add_network_check"].call_args.args[1] == self.CAPTURE_FILE
        self.assert_nothing_privileged_ran(fakes)

    def test_only_the_device_checks_leave_the_network_indicators_unchecked(
        self, fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        status, output, _ = self.partial(DEVICE_ADDRESS, None, capsys)
        assert status == 2
        assert "network indicators" in output
        assert "`no capture was supplied`" in output
        fakes["add_network_check"].assert_not_called()
        self.assert_nothing_privileged_ran(fakes)

    def test_only_the_capture_leaves_the_device_checks_unchecked(
        self, fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        status, output, _ = self.partial(None, self.CAPTURE_FILE, capsys)
        assert status == 2
        assert "device checks" in output
        assert "no device address was given" in output
        fakes["scan_device"].assert_not_called()
        assert fakes["add_network_check"].call_args.args[1] == self.CAPTURE_FILE
        self.assert_nothing_privileged_ran(fakes)

    def test_a_finding_gives_status_one_and_the_unchecked_items_of_the_scan_are_kept(
        self, fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "description")
        earlier_item = UncheckedItem("earlier", "cause")
        fakes["scan_device"].return_value = make_result(findings=(finding,), unchecked_items=(earlier_item,))
        with patch(f"{MODULE}.scan.format_report", return_value="the report") as fake_format:
            status, _, _ = self.partial(DEVICE_ADDRESS, None, capsys)
        assert status == 1
        subjects = [item.subject for item in fake_format.call_args.args[0].unchecked_items]
        assert subjects == ["earlier", "network indicators"]


def call_main(capsys: pytest.CaptureFixture[str], **patch_arguments: Any) -> tuple[int | str | None, str]:
    with patch(f"{MODULE}.run_command", **patch_arguments):
        code, _, errors = run_main([], capsys)
    return code, errors


class TestMain:
    @pytest.mark.parametrize("status", (0, 1, 2))
    def test_status_of_the_run_is_the_exit_status(self, status: int, capsys: pytest.CaptureFixture[str]) -> None:
        assert call_main(capsys, return_value=status) == (status, "")

    @pytest.mark.parametrize(
        "error", (run.RunError("bad"), ValueError("bad"), KeyError("bad"), CaptureError("bad")), ids=repr
    )
    def test_every_exception_is_exit_status_two(self, error: Exception, capsys: pytest.CaptureFixture[str]) -> None:
        code, errors = call_main(capsys, side_effect=error)
        assert code == 2
        assert "error:" in errors
        assert "bad" in errors

    def test_an_end_of_input_error_is_exit_status_two_and_keeps_its_text(
        self, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # Typer would turn an EOFError into its own Abort with exit status 1, and 1 means a finding.
        code, errors = call_main(capsys, side_effect=EOFError("no input"))
        assert code == 2
        assert "error: no input" in errors

    def test_ctrl_c_is_exit_status_two(self, capsys: pytest.CaptureFixture[str]) -> None:
        assert call_main(capsys, side_effect=KeyboardInterrupt)[0] == 2

    def test_the_text_of_an_error_is_shown_without_control_characters(self, capsys: pytest.CaptureFixture[str]) -> None:
        code, errors = call_main(capsys, side_effect=RuntimeError("from the box\x1b[2J"))
        assert code == 2
        assert "\x1b" not in errors

    def test_a_missing_installation_is_exit_status_two_and_nothing_starts(
        self, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        # The version is read only for --version now, so that is the run that a missing installation breaks.
        with patch(f"{MODULE}.version", side_effect=PackageNotFoundError("badbox")):
            code, _, errors = run_main(["--version"], capsys)
        assert code == 2
        assert "badbox" in errors
        assert_nothing_started(command_fakes)

    @pytest.mark.parametrize("arguments", (["--help"], ["--version"]), ids=repr)
    def test_a_broken_pipe_is_never_exit_status_one(
        self,
        arguments: list[str],
        command_fakes: dict[str, MagicMock],
        capsys: pytest.CaptureFixture[str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def broken_write(*_: object, **__: object) -> None:
            raise BrokenPipeError(errno.EPIPE, "Broken pipe")

        monkeypatch.setattr("typer.echo", broken_write)
        monkeypatch.setattr("typer.rich_utils.rich_format_help", broken_write)
        code, _, _ = run_main(arguments, capsys)
        assert code != 1
        assert_nothing_started(command_fakes)

    def test_ctrl_c_while_the_options_are_read_is_exit_status_two_and_says_so(
        self, command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        with patch(f"{MODULE}.capture.validate_period_hours", side_effect=KeyboardInterrupt):
            code, _, errors = run_main(["--hours", "3"], capsys)
        assert code == 2
        assert "Interrupted." in errors
        assert_nothing_started(command_fakes)

    def test_a_usage_error_is_exit_status_two_and_nothing_starts(self, capsys: pytest.CaptureFixture[str]) -> None:
        with (
            patch(f"{MODULE}.run_partial_check") as fake_partial,
            patch(f"{MODULE}.authenticate_sudo") as fake_sudo,
        ):
            code, _, _ = run_main(["--only-network-check", "c.log", "--interface", "eno1"], capsys)
        assert code == 2
        fake_partial.assert_not_called()
        fake_sudo.assert_not_called()


class TestWriteScanData:
    @pytest.mark.parametrize("value", (None, "result", {"findings": []}))
    def test_rejects_an_incorrect_result(self, value: object, tmp_path: Path) -> None:
        with pytest.raises(TypeError):
            run.write_scan_data(value, tmp_path, START_TIME)  # ty: ignore[invalid-argument-type]

    def test_gives_a_run_error_when_the_file_cannot_be_written(self, tmp_path: Path) -> None:
        with pytest.raises(run.RunError, match="cannot write"):
            run.write_scan_data(DEVICE_RESULT, tmp_path / "missing", START_TIME)

    def test_writes_every_field_of_the_result_as_json(self, tmp_path: Path) -> None:
        finding = Finding(FindingKind.PACKAGE_NAME, "package bad\x1b[2J", "com.bad", "a description")
        result = make_result(
            findings=(finding,),
            unchecked_items=(UncheckedItem("an apk", "no pull"),),
            capture_path=Path("/c/box.log"),
            capture_start_time=START_TIME,
        )
        path = run.write_scan_data(result, tmp_path, START_TIME)
        assert path == tmp_path / "scan-data-2026-11-15T09-30-05.json"
        text = path.read_text()
        assert "\x1b" not in text
        data = json.loads(text)
        assert set(data) == {field.name for field in dataclasses.fields(result)}
        assert data["findings"] == [
            {
                "kind": "PACKAGE_NAME",
                "location": "package bad\x1b[2J",
                "indicator_value": "com.bad",
                "description": "a description",
            }
        ]
        assert data["unchecked_items"] == [{"subject": "an apk", "cause": "no pull"}]
        assert data["capture_path"] == "/c/box.log"
        assert data["capture_start_time"] == START_TIME.isoformat()
        assert data["unreadable_sweep_problems"] == []
        assert data["indicators"]["package_names"] == sorted(result.indicators.package_names)

    def test_a_value_of_an_unknown_type_is_a_type_error(self) -> None:
        with pytest.raises(TypeError, match="cannot write a bytes"):
            run.scan_data_value(b"raw")


def rich_result() -> ScanResult:
    """A result with a finding, an unchecked item, a network match and every optional field set."""
    observable = make_result().indicators.network_observables[0]
    observation = NetworkObservation(
        next(iter(ObservationKind)), "2026-11-15 09:31:00", "192.168.77.14", "1.2.3.4", 53, "c2.example", "A"
    )
    return make_result(
        findings=(Finding(FindingKind.PACKAGE_NAME, "package bad\x1b[2J", "com.bad", "a description"),),
        unchecked_items=(UncheckedItem("an apk", "no pull"),),
        capture_path=Path("/c/box.log"),
        capture_period=("start", "end"),
        capture_start_time=START_TIME,
        capture_end_time=START_TIME + timedelta(hours=2),
        network_matches=(NetworkMatch(observation, observable),),
        unreadable_sweep_problems=UNREADABLE_PROBLEMS,
    )


class TestReadScanData:
    def test_rejects_a_path_of_the_wrong_type(self) -> None:
        with pytest.raises(TypeError):
            run.read_scan_data("scan-data.json")  # ty: ignore[invalid-argument-type]

    def test_a_file_that_does_not_exist_is_a_run_error(self, tmp_path: Path) -> None:
        with pytest.raises(run.RunError, match="cannot read the scan data file"):
            run.read_scan_data(tmp_path / "missing.json")

    def test_a_file_that_is_not_json_is_a_run_error(self, tmp_path: Path) -> None:
        path = tmp_path / "data.json"
        path.write_text("{not json")
        with pytest.raises(run.RunError, match="cannot read the scan data file"):
            run.read_scan_data(path)

    @pytest.mark.parametrize(
        ("field", "value", "problem"),
        (
            ("package_count", "7", "package_count"),
            ("package_count", True, "package_count"),
            ("findings", {}, "findings"),
            ("findings", [{"kind": "NO_SUCH_KIND", "location": "", "indicator_value": "", "description": ""}], "kind"),
            ("findings", [{"kind": "PACKAGE_NAME"}], "findings"),
            ("capture_period", ["only one"], "capture_period"),
            ("capture_start_time", "not a time", "capture_start_time"),
            ("capture_path", 5, "capture_path"),
            ("indicators", None, "indicators"),
        ),
    )
    def test_a_value_of_the_wrong_shape_is_a_run_error_that_names_the_field(
        self, field: str, value: object, problem: str, tmp_path: Path
    ) -> None:
        path = run.write_scan_data(rich_result(), tmp_path, START_TIME)
        data = json.loads(path.read_text())
        data[field] = value
        path.write_text(json.dumps(data))
        with pytest.raises(run.RunError, match=f"not valid at .*{problem}"):
            run.read_scan_data(path)

    @pytest.mark.parametrize("change", ("missing", "extra", "list"))
    def test_a_file_with_other_fields_is_a_run_error(self, change: str, tmp_path: Path) -> None:
        path = run.write_scan_data(rich_result(), tmp_path, START_TIME)
        data = json.loads(path.read_text())
        if change == "missing":
            del data["findings"]
        elif change == "extra":
            data["surprise"] = 1
        else:
            data = [data]
        path.write_text(json.dumps(data))
        with pytest.raises(run.RunError, match="not valid at"):
            run.read_scan_data(path)

    @pytest.mark.parametrize("result", (make_result(), rich_result()), ids=("plain", "rich"))
    def test_gives_back_the_result_that_was_written(self, result: ScanResult, tmp_path: Path) -> None:
        path = run.write_scan_data(result, tmp_path, START_TIME)
        assert run.read_scan_data(path) == result


class TestRunReportFrom:
    def test_a_file_that_cannot_be_read_is_a_run_error(self, tmp_path: Path) -> None:
        with pytest.raises(run.RunError):
            run.run_report_from(tmp_path / "missing.json")

    def test_prints_the_same_report_and_gives_the_same_status_as_the_result(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        result = rich_result()
        path = run.write_scan_data(result, tmp_path, START_TIME)
        status = run.run_report_from(path)
        assert capsys.readouterr().out == scan.format_report(result) + "\n"
        assert status == scan.exit_status_for(result) == 1


class TestReportFromOption:
    @pytest.mark.parametrize(
        "other",
        (
            ["--interface", "eno1"],
            ["--hours", "2"],
            ["--only-device-checks", DEVICE_ADDRESS],
            ["--only-network-check", "c"],
        ),
        ids=repr,
    )
    def test_with_another_option_is_a_usage_error(
        self, other: list[str], command_fakes: dict[str, MagicMock], capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, _, errors = run_main(["--report-from", "data.json", *other], capsys)
        assert code == 2
        assert "--report-from" in errors
        assert_nothing_started(command_fakes)

    def test_a_file_that_does_not_exist_gives_status_two(
        self, command_fakes: dict[str, MagicMock], tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        code, _, errors = run_main(["--report-from", str(tmp_path / "missing.json")], capsys)
        assert code == 2
        assert "cannot read the scan data file" in errors
        assert_nothing_started(command_fakes)

    def test_prints_the_report_of_the_file_and_starts_nothing(
        self, command_fakes: dict[str, MagicMock], tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        result = rich_result()
        path = run.write_scan_data(result, tmp_path, START_TIME)
        code, output, _ = run_main(["--report-from", str(path)], capsys)
        assert code == 1
        assert scan.format_report(result) in output
        assert_nothing_started(command_fakes)


class TestWriteUnreadablePaths:
    @pytest.mark.parametrize("value", (None, "a line", ["a line"], (5,)))
    def test_rejects_incorrect_problems(self, value: object, tmp_path: Path) -> None:
        with pytest.raises(TypeError):
            run.write_unreadable_paths(value, tmp_path, START_TIME)  # ty: ignore[invalid-argument-type]

    def test_gives_a_run_error_when_the_file_cannot_be_written(self, tmp_path: Path) -> None:
        with pytest.raises(run.RunError, match="cannot write"):
            run.write_unreadable_paths(("a line",), tmp_path / "missing", START_TIME)

    def test_writes_nothing_when_there_are_no_problems(self, tmp_path: Path) -> None:
        assert run.write_unreadable_paths((), tmp_path, START_TIME) is None
        assert list(tmp_path.iterdir()) == []

    def test_writes_one_escaped_line_for_each_problem(self, tmp_path: Path) -> None:
        path = run.write_unreadable_paths(("find: '/a': Permission denied", "bad\x1b[2Jname"), tmp_path, START_TIME)
        assert path == tmp_path / "unreadable-paths-2026-11-15T09-30-05.txt"
        assert path.read_text() == "find: '/a': Permission denied\nbad\\x1b[2Jname\n"
