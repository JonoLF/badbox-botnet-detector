import argparse
import contextlib
import dataclasses
import io
import subprocess
import tempfile
import threading
import unittest
from datetime import datetime, timedelta, timezone
from importlib.metadata import PackageNotFoundError, version
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

from tests.test_scan import make_result
from videostrong_botnet_detector import run
from videostrong_botnet_detector.adb import AdbError
from videostrong_botnet_detector.capture import CaptureError, CaptureResult
from videostrong_botnet_detector.indicators import Indicators
from videostrong_botnet_detector.scan import Finding, FindingKind, ScanAbortedError, ScanResult, UncheckedItem

# No test starts a process, sleeps for real, or touches a device: subprocess, time, the capture and the scan are
# replaced in every test that could reach them.
MODULE = "videostrong_botnet_detector.run"
START_TIME = datetime(2026, 11, 15, 9, 30, 5, tzinfo=timezone(timedelta(hours=2)))
INDICATORS = MagicMock(spec=Indicators)
DEVICE_RESULT = MagicMock(spec=ScanResult)
INTERFACE = "eno1"
BOX_ADDRESS = "192.168.77.14"
LEASE_LINE = f"1763200000 aa:bb:cc:dd:ee:ff {BOX_ADDRESS} box 01:aa:bb:cc:dd:ee:ff\n"
DEVICE_ADDRESS = f"{BOX_ADDRESS}:5555"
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


class ListEthernetPortsTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_incorrect_inputs(self) -> None:
        for value in NOT_A_PATH:
            with self.subTest(value=value), self.assertRaises(TypeError):
                run.list_ethernet_ports(value)

    def test_internal_errors(self) -> None:
        with self.assertRaisesRegex(run.RunError, "cannot list"):
            run.list_ethernet_ports(self.root / "missing")
        make_port(self.root, "eno1")
        (self.root / "eno1" / "type").unlink()
        (self.root / "eno1" / "type").mkdir()
        with self.assertRaisesRegex(run.RunError, "eno1"):
            run.list_ethernet_ports(self.root)

    def test_correct_output(self) -> None:
        make_port(self.root, "enp3s0")
        make_port(self.root, "eno1")
        make_port(self.root, "wlan0", is_wireless=True)
        make_port(self.root, "veth0", has_device=False)
        make_port(self.root, "lo", kind="772")
        make_port(self.root, "wwan0", kind="519")
        make_port(self.root, "wlp2s0")
        (self.root / "wlp2s0" / "phy80211").mkdir()
        self.assertEqual(run.list_ethernet_ports(self.root), ["eno1", "enp3s0"])

    def test_no_port_gives_an_empty_list(self) -> None:
        self.assertEqual(run.list_ethernet_ports(self.root), [])


class ChoosePortTests(unittest.TestCase):
    def choose(self, ports: Any, requested: Any, answers: list[str] | None = None, interactive: bool = True) -> str:
        answer_iterator = iter(answers or [])

        def ask(prompt: str) -> str:
            try:
                return next(answer_iterator)
            except StopIteration:
                raise EOFError from None

        with contextlib.redirect_stdout(io.StringIO()):
            return run.choose_port(ports, requested, ask, interactive)

    def test_incorrect_inputs(self) -> None:
        for ports in (None, "eno1", ("eno1",), [1]):
            with self.subTest(ports=ports), self.assertRaises(TypeError):
                self.choose(ports, None)
        for requested in (1, b"eno1", ["eno1"]):
            with self.subTest(requested=requested), self.assertRaises(TypeError):
                self.choose(["eno1"], requested)
        for requested in ("", "-eno1", "eno1;reboot", "a" * 16):
            with self.subTest(requested=requested), self.assertRaises(ValueError):
                self.choose(["eno1"], requested)
        with self.assertRaises(TypeError):
            run.choose_port(["eno1"], None, "not callable", True)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.choose_port(["eno1"], None, input, "yes")  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with self.assertRaisesRegex(run.RunError, "No wired Ethernet port"):
            self.choose([], None)
        with self.assertRaisesRegex(run.RunError, "not a wired Ethernet port"):
            self.choose(["eno1", "enp3s0"], "eth9")
        with self.assertRaisesRegex(run.RunError, "--interface"):
            self.choose(["eno1", "enp3s0"], None, interactive=False)
        with self.assertRaisesRegex(run.RunError, "No answer"):
            self.choose(["eno1", "enp3s0"], None, [])

    def test_correct_output(self) -> None:
        self.assertEqual(self.choose(["eno1"], None, interactive=False), "eno1")
        self.assertEqual(self.choose(["eno1", "enp3s0"], "enp3s0", interactive=False), "enp3s0")
        self.assertEqual(self.choose(["eno1", "enp3s0"], None, ["2"]), "enp3s0")
        self.assertEqual(self.choose(["eno1", "enp3s0"], None, [" 1 "]), "eno1")

    def test_a_bad_answer_is_refused_and_asked_again(self) -> None:
        output = io.StringIO()
        answers = iter(["0", "3", "x", "", "1 2", "٢", "-1", "2"])
        with contextlib.redirect_stdout(output):
            chosen = run.choose_port(["eno1", "enp3s0"], None, lambda prompt: next(answers), True)
        self.assertEqual(chosen, "enp3s0")
        self.assertEqual(output.getvalue().count("is not a valid choice"), 7)
        self.assertIn("1) eno1", output.getvalue())
        self.assertIn("2) enp3s0", output.getvalue())


class ParseDeviceAddressTests(unittest.TestCase):
    def test_incorrect_inputs(self) -> None:
        for value in (None, 5555, b"a:1", ["a:1"]):
            with self.subTest(value=value), self.assertRaises(TypeError):
                run.parse_device_address(value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        for value in ("", "host", "host:", ":5555", "host:0", "host:65536", "host:55x5", "-h:1", "a b:5", "a:1\n"):
            with self.subTest(value=value), self.assertRaisesRegex(argparse.ArgumentTypeError, "host:port"):
                run.parse_device_address(value)

    def test_correct_output(self) -> None:
        for value in (DEVICE_ADDRESS, "box.local:1", "localhost:65535"):
            with self.subTest(value=value):
                self.assertEqual(run.parse_device_address(value), value)


class ParseArgumentsTests(unittest.TestCase):
    def parse_and_fail(self, arguments: list[str]) -> tuple[int | str | None, str]:
        with contextlib.redirect_stderr(io.StringIO()) as error_output, self.assertRaises(SystemExit) as raised:
            run.parse_arguments(arguments)
        return raised.exception.code, error_output.getvalue()

    def test_incorrect_inputs(self) -> None:
        for value in (None, "--hours 3", ("--hours", "3")):
            with self.subTest(value=value), self.assertRaises(TypeError):
                run.parse_arguments(value)  # ty: ignore[invalid-argument-type]
        for hours in ("1", "0", "-2", "2.5", "x"):
            with self.subTest(hours=hours):
                code, errors = self.parse_and_fail(["--hours", hours])
                self.assertEqual(code, 2)
                self.assertIn("--hours", errors)
        for address in ("nonsense", "host:0", "host:65536"):
            with self.subTest(address=address):
                code, errors = self.parse_and_fail(["--device", address])
                self.assertEqual(code, 2)
                self.assertIn("host:port", errors)
        self.assertEqual(self.parse_and_fail(["--device"])[0], 2)
        self.assertEqual(self.parse_and_fail(["--capture-file"])[0], 2)

    def test_internal_errors(self) -> None:
        self.assertEqual(self.parse_and_fail(["--unknown"])[0], 2)
        self.assertEqual(self.parse_and_fail(["positional"])[0], 2)
        for partial in (["--device", DEVICE_ADDRESS], ["--capture-file", "c.log"]):
            for full_option in (["--interface", "eno1"], ["--hours", "3"]):
                with self.subTest(partial=partial, full_option=full_option):
                    code, errors = self.parse_and_fail(partial + full_option)
                    self.assertEqual(code, 2)
                    self.assertIn("--interface and --hours", errors)

    def test_correct_output(self) -> None:
        defaults = run.parse_arguments([])
        self.assertEqual(
            (defaults.interface, defaults.hours, defaults.device, defaults.capture_file), (None, 2, None, None)
        )
        chosen = run.parse_arguments(["--interface", "eno1", "--hours", "5"])
        self.assertEqual((chosen.interface, chosen.hours), ("eno1", 5))
        partial = run.parse_arguments(["--device", DEVICE_ADDRESS, "--capture-file", "/c/box.log"])
        self.assertEqual((partial.device, partial.capture_file), (DEVICE_ADDRESS, Path("/c/box.log")))
        self.assertIsNone(partial.hours)

    def test_version_option_prints_the_distribution_version(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as raised:
            run.parse_arguments(["--version"])
        self.assertEqual(raised.exception.code, 0)
        self.assertEqual(
            output.getvalue().strip(), f"videostrong-botnet-detector {version('videostrong-botnet-detector')}"
        )

    def test_help_uses_the_real_command_name(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(SystemExit) as raised:
            run.parse_arguments(["--help"])
        self.assertEqual(raised.exception.code, 0)
        self.assertIn("usage: videostrong-botnet-detector", output.getvalue())
        self.assertNotIn("make run", output.getvalue())
        self.assertIn("[--interface NAME] [--hours N]", " ".join(output.getvalue().split()))


class AuthenticateSudoTests(unittest.TestCase):
    def test_internal_errors(self) -> None:
        with patch(f"{MODULE}.subprocess.run", return_value=MagicMock(returncode=1)):
            with self.assertRaisesRegex(run.RunError, "sudo"):
                run.authenticate_sudo()
        with patch(f"{MODULE}.subprocess.run", side_effect=FileNotFoundError("sudo")):
            with self.assertRaisesRegex(run.RunError, "sudo"):
                run.authenticate_sudo()

    def test_correct_output(self) -> None:
        with patch(f"{MODULE}.subprocess.run", return_value=MagicMock(returncode=0)) as fake_run:
            run.authenticate_sudo()
        self.assertEqual(fake_run.call_args.args[0], ["sudo", "-v"])


class StartQuarantineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.log_path = Path(self.directory.name) / "captures" / "quarantine.log"

    def test_incorrect_inputs(self) -> None:
        with patch(f"{MODULE}.subprocess.Popen") as fake_popen:
            for value in NOT_A_STRING:
                with self.subTest(interface=value), self.assertRaises(TypeError):
                    run.start_quarantine(value, self.log_path)
            for value in NOT_A_PATH:
                with self.subTest(log_path=value), self.assertRaises(TypeError):
                    run.start_quarantine(INTERFACE, value)
            for value in ("", "-eno1", "eno1;reboot", "a" * 16):
                with self.subTest(interface=value), self.assertRaises(ValueError):
                    run.start_quarantine(value, self.log_path)
        fake_popen.assert_not_called()

    def test_internal_errors(self) -> None:
        self.log_path.parent.mkdir()
        self.log_path.write_text("old")
        with patch(f"{MODULE}.subprocess.Popen") as fake_popen:
            with self.assertRaisesRegex(run.RunError, "log file"):
                run.start_quarantine(INTERFACE, self.log_path)
        fake_popen.assert_not_called()
        self.log_path.unlink()
        with patch(f"{MODULE}.subprocess.Popen", side_effect=OSError("no sudo")):
            with self.assertRaisesRegex(run.RunError, "no sudo"):
                run.start_quarantine(INTERFACE, self.log_path)

    def test_correct_output(self) -> None:
        process = make_process()
        with patch(f"{MODULE}.subprocess.Popen", return_value=process) as fake_popen:
            self.assertIs(run.start_quarantine(INTERFACE, self.log_path), process)
        self.assertEqual(
            fake_popen.call_args.args[0],
            ["sudo", str(run.QUARANTINE_SCRIPT), "--interface", INTERFACE, "--stop-when-input-closes"],
        )
        # The same process group is the point: Ctrl-C in the terminal must reach the root script.
        keyword_arguments = fake_popen.call_args.kwargs
        self.assertNotIn("start_new_session", keyword_arguments)
        self.assertNotIn("process_group", keyword_arguments)
        # The pipe is how the quarantine is ended: closing the writing end makes the script clean up.
        self.assertEqual(keyword_arguments["stdin"], subprocess.PIPE)
        self.assertEqual(keyword_arguments["stderr"], subprocess.STDOUT)
        self.assertEqual(keyword_arguments["stdout"].name, str(self.log_path))
        self.assertTrue(self.log_path.exists())


class ReadBoxAddressTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.lease_file = Path(self.directory.name) / "leases"

    def test_incorrect_inputs(self) -> None:
        for value in NOT_A_PATH:
            with self.subTest(value=value), self.assertRaises(TypeError):
                run.read_box_address(value)

    def test_internal_errors(self) -> None:
        with self.assertRaisesRegex(run.RunError, "cannot read"):
            run.read_box_address(Path(self.directory.name))
        hostile_lines = (
            "1 aa:bb 192.168.77.14;reboot box *\n",
            "1 aa:bb 10.0.0.5 box *\n",
            "1 aa:bb 192.168.77.1 box *\n",
            "1 aa:bb 192.168.77.255 box *\n",
            "1 aa:bb fe80::1 box *\n",
            "1 aa:bb -h box *\n",
            "1 aa:bb\n",
        )
        for line in hostile_lines:
            with self.subTest(line=line):
                self.lease_file.write_text(line)
                with self.assertRaisesRegex(run.RunError, "lease"):
                    run.read_box_address(self.lease_file)

    def test_correct_output(self) -> None:
        self.assertIsNone(run.read_box_address(self.lease_file))
        self.lease_file.write_text("")
        self.assertIsNone(run.read_box_address(self.lease_file))
        self.lease_file.write_text("\n" + LEASE_LINE)
        self.assertEqual(run.read_box_address(self.lease_file), BOX_ADDRESS)


class TailOfFileTests(unittest.TestCase):
    def test_all(self) -> None:
        with self.assertRaises(TypeError):
            run.tail_of_file("log", 3)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.tail_of_file(Path("log"), "3")  # ty: ignore[invalid-argument-type]
        with self.assertRaises(ValueError):
            run.tail_of_file(Path("log"), 0)
        with tempfile.TemporaryDirectory() as directory:
            self.assertIn("cannot be read", run.tail_of_file(Path(directory) / "missing", 3))
            log_path = Path(directory) / "log"
            log_path.write_text("one\ntwo\nthree\nfour\n")
            self.assertEqual(run.tail_of_file(log_path, 2), "three\nfour")


class WaitForBoxTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.lease_file = Path(self.directory.name) / "leases"
        self.log_path = Path(self.directory.name) / "quarantine.log"
        self.log_path.write_text("starting\nerror: interface eno1 does not exist\n")

    def test_incorrect_inputs(self) -> None:
        process = make_process()
        for value in (None, "process", 1):
            with self.subTest(process=value), self.assertRaises(TypeError):
                run.wait_for_box(value, self.lease_file, self.log_path)  # ty: ignore[invalid-argument-type]
        for value in NOT_A_PATH:
            with self.subTest(path=value):
                with self.assertRaises(TypeError):
                    run.wait_for_box(process, value, self.log_path)
                with self.assertRaises(TypeError):
                    run.wait_for_box(process, self.lease_file, value)
        for value in ("event", 1, True):
            with self.subTest(stop_waiting=value), self.assertRaises(TypeError):
                run.wait_for_box(process, self.lease_file, self.log_path, value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with patch(f"{MODULE}.time.sleep") as fake_sleep:
            with self.assertRaisesRegex(run.RunError, "(?s)status 1.*does not exist"):
                run.wait_for_box(make_process(poll_result=1), self.lease_file, self.log_path)
            fake_sleep.assert_not_called()
            self.lease_file.write_text("1 aa:bb 10.0.0.5 box *\n")
            with self.assertRaisesRegex(run.RunError, "lease"):
                run.wait_for_box(make_process(), self.lease_file, self.log_path)

    def test_correct_output(self) -> None:
        def write_lease(seconds: float) -> None:
            self.lease_file.write_text(LEASE_LINE)

        with patch(f"{MODULE}.time.sleep", side_effect=write_lease) as fake_sleep:
            address = run.wait_for_box(make_process(), self.lease_file, self.log_path)
        self.assertEqual(address, BOX_ADDRESS)
        fake_sleep.assert_called_once_with(run.LEASE_POLL_SECONDS)

    def test_interrupt_propagates(self) -> None:
        with patch(f"{MODULE}.time.sleep", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            run.wait_for_box(make_process(), self.lease_file, self.log_path)

    def test_stop_waiting_ends_the_wait_without_a_lease(self) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        with patch(f"{MODULE}.time.sleep") as fake_sleep:
            with self.assertRaisesRegex(run.BoxWaitStoppedError, "did not take an address"):
                run.wait_for_box(make_process(), self.lease_file, self.log_path, stop_waiting)
        fake_sleep.assert_not_called()

    def test_a_lease_that_is_there_wins_over_stop_waiting(self) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        self.lease_file.write_text(LEASE_LINE)
        self.assertEqual(run.wait_for_box(make_process(), self.lease_file, self.log_path, stop_waiting), BOX_ADDRESS)


class WaitForLogLineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.log_path = Path(self.directory.name) / "quarantine.log"
        self.log_path.write_text("starting\n")

    def test_incorrect_inputs(self) -> None:
        for value in (None, "process", 1):
            with self.subTest(process=value), self.assertRaises(TypeError):
                run.wait_for_log_line(value, self.log_path, "marker")  # ty: ignore[invalid-argument-type]
        for value in NOT_A_PATH:
            with self.subTest(path=value), self.assertRaises(TypeError):
                run.wait_for_log_line(make_process(), value, "marker")
        for value in NOT_A_STRING:
            with self.subTest(marker=value), self.assertRaises(TypeError):
                run.wait_for_log_line(make_process(), self.log_path, value)
        with self.assertRaises(ValueError):
            run.wait_for_log_line(make_process(), self.log_path, "")
        for value in ("event", 1, True):
            with self.subTest(stop_waiting=value), self.assertRaises(TypeError):
                run.wait_for_log_line(make_process(), self.log_path, "marker", value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with patch(f"{MODULE}.time.sleep") as fake_sleep:
            with self.assertRaisesRegex(run.RunError, "(?s)status 1.*starting"):
                run.wait_for_log_line(make_process(poll_result=1), self.log_path, "marker")
            fake_sleep.assert_not_called()
            with self.assertRaisesRegex(run.RunError, "cannot read"):
                run.wait_for_log_line(make_process(), self.log_path.parent / "missing.log", "marker")

    def test_correct_output(self) -> None:
        def write_marker(seconds: float) -> None:
            self.log_path.write_text("starting\nthe marker line\n")

        with patch(f"{MODULE}.time.sleep", side_effect=write_marker) as fake_sleep:
            run.wait_for_log_line(make_process(), self.log_path, "marker line")
        fake_sleep.assert_called_once_with(run.LOG_POLL_SECONDS)

    def test_interrupt_propagates(self) -> None:
        with patch(f"{MODULE}.time.sleep", side_effect=KeyboardInterrupt), self.assertRaises(KeyboardInterrupt):
            run.wait_for_log_line(make_process(), self.log_path, "marker")

    def test_stop_waiting_ends_the_wait_without_the_marker(self) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        with patch(f"{MODULE}.time.sleep") as fake_sleep:
            with self.assertRaisesRegex(run.BoxWaitStoppedError, "capture period ended"):
                run.wait_for_log_line(make_process(), self.log_path, "marker", stop_waiting)
        fake_sleep.assert_not_called()

    def test_a_marker_that_is_there_wins_over_stop_waiting(self) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        run.wait_for_log_line(make_process(), self.log_path, "starting", stop_waiting)


class CheckDeviceTests(unittest.TestCase):
    def setUp(self) -> None:
        self.stop_waiting = threading.Event()
        self.outcome = run.DeviceCheckOutcome()
        self.capture_started = threading.Event()
        self.capture_started.set()
        self.calls: list[str] = []
        self.written: list[tuple[str, Any]] = []

        def record_write(message: str, file: Any = None) -> None:
            self.calls.append("write")
            self.written.append((message, file))

        self.fakes = {
            "wait_for_log_line": patch(f"{MODULE}.wait_for_log_line").start(),
            "wait_for_box": patch(f"{MODULE}.wait_for_box", return_value=BOX_ADDRESS).start(),
            "scan_device": patch(f"{MODULE}.scan.scan_device", return_value="device result").start(),
            "write": patch(f"{MODULE}.tqdm.write", side_effect=record_write).start(),
        }
        self.addCleanup(patch.stopall)

    def check(self, **overrides: Any) -> None:
        arguments: dict[str, Any] = {
            "process": make_process(),
            "log_path": Path("quarantine.log"),
            "indicators": INDICATORS,
            "period_hours": 2,
            "stop_waiting": self.stop_waiting,
            "outcome": self.outcome,
            "capture_started": self.capture_started,
        }
        arguments.update(overrides)
        run.check_device(**arguments)

    def test_incorrect_inputs(self) -> None:
        # The thread cannot raise to anyone, so a bad argument is kept in the outcome like every other failure.
        bad_arguments = {
            "process": "process",
            "log_path": "quarantine.log",
            "indicators": None,
            "period_hours": "2",
            "stop_waiting": None,
            "capture_started": None,
            "abort_signal": "signal",
        }
        for name, value in bad_arguments.items():
            with self.subTest(argument=name):
                outcome = run.DeviceCheckOutcome()
                self.check(**{name: value}, outcome=outcome)
                self.assertIsInstance(outcome.failure, TypeError)
        self.fakes["scan_device"].assert_not_called()

    def test_internal_errors(self) -> None:
        self.fakes["scan_device"].side_effect = AdbError("unauthorized")
        self.check()
        self.assertIsInstance(self.outcome.failure, AdbError)
        self.assertEqual(self.outcome.address, BOX_ADDRESS)
        self.assertEqual(self.written[-1], ("error: the device checks failed: unauthorized", run.sys.stderr))

    def test_a_failure_before_the_box_has_an_address_is_kept(self) -> None:
        self.fakes["wait_for_box"].side_effect = run.RunError("a lease is not usable")
        self.check()
        self.assertIsInstance(self.outcome.failure, run.RunError)
        self.assertIsNone(self.outcome.address)
        self.fakes["scan_device"].assert_not_called()

    def test_the_end_of_the_wait_is_kept_and_is_not_an_error_message(self) -> None:
        self.fakes["wait_for_box"].side_effect = run.BoxWaitStoppedError("no address")
        self.check()
        self.assertIsInstance(self.outcome.failure, run.BoxWaitStoppedError)
        self.assertEqual(len(self.written), 1)
        self.assertNotIn("error:", self.written[0][0])

    def test_correct_output(self) -> None:
        self.check()
        self.assertEqual(self.outcome.result, "device result")
        self.assertIsNone(self.outcome.failure)
        self.assertEqual(self.outcome.address, BOX_ADDRESS)
        self.fakes["scan_device"].assert_called_once_with(
            f"{BOX_ADDRESS}:5555", INDICATORS, run.SCAN_BAR_POSITION, abort_signal=None
        )
        markers = [call.args[2] for call in self.fakes["wait_for_log_line"].call_args_list]
        self.assertEqual(markers, [run.QUARANTINE_ACTIVE_MARKER])
        self.assertIs(self.fakes["wait_for_log_line"].call_args.args[3], self.stop_waiting)
        self.assertIs(self.fakes["wait_for_box"].call_args.args[3], self.stop_waiting)

    def test_the_abort_signal_is_given_to_the_scan(self) -> None:
        abort_signal = threading.Event()
        self.check(abort_signal=abort_signal)
        self.assertIs(self.fakes["scan_device"].call_args.kwargs["abort_signal"], abort_signal)

    def test_an_aborted_scan_is_kept_without_an_error_message_and_is_never_a_result(self) -> None:
        self.fakes["scan_device"].side_effect = run.scan.ScanAbortedError("aborted")
        self.check(abort_signal=threading.Event())
        self.assertIsInstance(self.outcome.failure, run.scan.ScanAbortedError)
        self.assertIsNone(self.outcome.result)
        self.assertEqual(len(self.written), 2)
        self.assertTrue(all("error:" not in message for message, _ in self.written))
        result = run.device_result_from(self.outcome, INDICATORS)
        self.assertEqual(result.unchecked_items, (UncheckedItem("device checks", "aborted"),))
        self.assertEqual(run.scan.exit_status_for(result), run.scan.EXIT_STATUS_INCOMPLETE)

    def test_the_user_is_told_to_connect_and_that_the_period_has_started(self) -> None:
        self.check(period_hours=3)
        first_message = self.written[0][0]
        self.assertIn("Connect the box", first_message)
        self.assertIn("period of 3 hours has started", first_message)
        self.assertIn("quarantine.log", first_message)
        self.assertNotIn("error:", first_message)

    def test_a_capture_that_did_not_start_is_the_cause_and_nothing_is_printed_or_scanned(self) -> None:
        self.capture_started.clear()
        self.outcome.capture_failure = CaptureError("tcpdump failed")
        self.stop_waiting.set()
        self.check()
        self.assertIsInstance(self.outcome.failure, run.BoxWaitStoppedError)
        self.assertIn("the capture did not start: tcpdump failed", str(self.outcome.failure))
        self.assertEqual(self.written, [])
        self.fakes["wait_for_log_line"].assert_not_called()
        self.fakes["scan_device"].assert_not_called()
        result = run.device_result_from(self.outcome, INDICATORS)
        self.assertEqual(result.unchecked_items[0].subject, "device checks")
        self.assertIn("tcpdump failed", result.unchecked_items[0].cause)

    def test_the_message_to_connect_waits_for_the_capture(self) -> None:
        self.capture_started.clear()
        events: list[str] = []
        self.fakes["write"].side_effect = lambda message, file=None: events.append("write")

        def start_capture_after_one_wait(timeout: float | None = None) -> bool:
            events.append("waited")
            self.capture_started.set()
            return True

        with patch.object(self.capture_started, "wait", side_effect=start_capture_after_one_wait):
            self.check()
        self.assertEqual(events[:2], ["waited", "write"])


class WaitForCaptureToStartTests(unittest.TestCase):
    def test_incorrect_inputs(self) -> None:
        good = (threading.Event(), threading.Event(), run.DeviceCheckOutcome())
        for position in range(3):
            arguments: list[Any] = list(good)
            arguments[position] = None
            with self.subTest(position=position), self.assertRaises(TypeError):
                run.wait_for_capture_to_start(*arguments)

    def test_internal_errors(self) -> None:
        stop_waiting = threading.Event()
        stop_waiting.set()
        outcome = run.DeviceCheckOutcome(capture_failure=CaptureError("no sudo"))
        with self.assertRaisesRegex(run.BoxWaitStoppedError, "the capture did not start: no sudo"):
            run.wait_for_capture_to_start(threading.Event(), stop_waiting, outcome)
        with self.assertRaisesRegex(run.BoxWaitStoppedError, "ended before it started"):
            run.wait_for_capture_to_start(threading.Event(), stop_waiting, run.DeviceCheckOutcome())

    def test_correct_output(self) -> None:
        capture_started = threading.Event()
        capture_started.set()
        stop_waiting = threading.Event()
        stop_waiting.set()
        # A capture that started wins over a stop that came afterwards.
        self.assertIsNone(run.wait_for_capture_to_start(capture_started, stop_waiting, run.DeviceCheckOutcome()))


class DeviceResultFromTests(unittest.TestCase):
    def test_incorrect_inputs(self) -> None:
        with self.assertRaises(TypeError):
            run.device_result_from("outcome", INDICATORS)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.device_result_from(run.DeviceCheckOutcome(), None)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with self.assertRaisesRegex(run.RunError, "without a result"):
            run.device_result_from(run.DeviceCheckOutcome(address=BOX_ADDRESS), INDICATORS)

    def test_correct_output(self) -> None:
        result = MagicMock(spec=ScanResult)
        self.assertIs(run.device_result_from(run.DeviceCheckOutcome(result=result), INDICATORS), result)
        failed = run.device_result_from(
            run.DeviceCheckOutcome(address=BOX_ADDRESS, failure=AdbError("unauthorized")), INDICATORS
        )
        self.assertEqual(failed, run.unchecked_device_result(BOX_ADDRESS, INDICATORS, AdbError("unauthorized")))

    def test_a_box_that_never_connected_is_an_unchecked_item_with_that_cause(self) -> None:
        stopped = run.BoxWaitStoppedError("the box did not take an address before the capture period ended")
        result = run.device_result_from(run.DeviceCheckOutcome(failure=stopped), INDICATORS)
        self.assertEqual(
            result.unchecked_items,
            (UncheckedItem("device checks", "the box did not take an address before the capture period ended"),),
        )
        self.assertEqual(result.device_serial, "no address")

    def test_a_capture_that_failed_after_it_was_launched_is_the_cause_of_a_stopped_wait(self) -> None:
        stopped = run.BoxWaitStoppedError("the capture period ended before the quarantine script wrote a marker")
        outcome = run.DeviceCheckOutcome(failure=stopped, capture_failure=CaptureError("tcpdump failed"))
        result = run.device_result_from(outcome, INDICATORS)
        expected_item = UncheckedItem("device checks", "the capture failed: tcpdump failed")
        self.assertEqual(result.unchecked_items, (expected_item,))


class BuildReportTests(unittest.TestCase):
    def test_incorrect_inputs(self) -> None:
        capture_result = make_capture_result(Path("."))
        with self.assertRaises(TypeError):
            run.build_report(DEVICE_RESULT, "not a capture result")  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.build_report(None, capture_result)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with patch(f"{MODULE}.scan.add_network_check", side_effect=ValueError("bad capture")):
            with self.assertRaisesRegex(ValueError, "bad capture"):
                run.build_report(DEVICE_RESULT, make_capture_result(Path(".")))

    def test_correct_output(self) -> None:
        for completed in (True, False):
            with (
                self.subTest(completed=completed),
                patch(f"{MODULE}.scan.add_network_check", return_value="result") as fake_add,
                patch(f"{MODULE}.scan.format_report", return_value="the report"),
                patch(f"{MODULE}.scan.exit_status_for", return_value=1),
            ):
                capture_result = make_capture_result(Path("."), completed)
                self.assertEqual(run.build_report(DEVICE_RESULT, capture_result), ("the report", 1))
            fake_add.assert_called_once_with(
                DEVICE_RESULT,
                capture_result.capture_path,
                completed,
                capture_result.start_time,
                capture_result.end_time,
            )


class BuildReportFailedHalvesTests(unittest.TestCase):
    def test_a_failed_capture_is_an_unchecked_item_and_the_device_result_is_kept(self) -> None:
        device_result = dataclasses.replace(
            run.unchecked_device_result(BOX_ADDRESS, INDICATORS, AdbError("x")), unchecked_items=()
        )
        with (
            patch(f"{MODULE}.scan.format_report", return_value="the report") as fake_format,
            patch(f"{MODULE}.scan.exit_status_for", return_value=2),
            patch(f"{MODULE}.scan.add_network_check") as fake_add,
        ):
            self.assertEqual(run.build_report(device_result, CaptureError("tcpdump failed")), ("the report", 2))
        fake_add.assert_not_called()
        self.assertEqual(
            fake_format.call_args.args[0].unchecked_items,
            (UncheckedItem("network capture", "the capture failed: tcpdump failed"),),
        )

    def test_a_failed_device_result_still_gets_the_network_check(self) -> None:
        failed_result = run.unchecked_device_result(BOX_ADDRESS, INDICATORS, AdbError("unauthorized"))
        self.assertEqual(
            failed_result.unchecked_items,
            (UncheckedItem("all device checks", "the device checks failed: unauthorized"),),
        )
        self.assertEqual(failed_result.device_serial, f"{BOX_ADDRESS}:5555")
        capture_result = make_capture_result(Path("."))
        with (
            patch(f"{MODULE}.scan.add_network_check", return_value="result") as fake_add,
            patch(f"{MODULE}.scan.format_report", return_value="the report"),
            patch(f"{MODULE}.scan.exit_status_for", return_value=2),
        ):
            self.assertEqual(run.build_report(failed_result, capture_result), ("the report", 2))
        fake_add.assert_called_once_with(
            failed_result, capture_result.capture_path, True, capture_result.start_time, capture_result.end_time
        )

    def test_an_aborted_scan_keeps_its_findings_and_is_still_not_checked(self) -> None:
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "a bad file")
        result = run.unchecked_device_result(BOX_ADDRESS, INDICATORS, ScanAbortedError("aborted", (finding,)))
        self.assertEqual(result.findings, (finding,))
        self.assertEqual(result.unchecked_items, (UncheckedItem("device checks", "aborted"),))

    def test_incorrect_inputs_of_unchecked_device_result(self) -> None:
        for value in (1, b"192.168.77.14", ["192.168.77.14"]):
            with self.subTest(address=value), self.assertRaises(TypeError):
                run.unchecked_device_result(value, INDICATORS, AdbError("x"))  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.unchecked_device_result(BOX_ADDRESS, None, AdbError("x"))  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.unchecked_device_result(BOX_ADDRESS, INDICATORS, "not an error")  # ty: ignore[invalid-argument-type]


class WriteReportTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)

    def test_incorrect_inputs(self) -> None:
        for value in (None, 1, b"text"):
            with self.subTest(text=value), self.assertRaises(TypeError):
                run.write_report(value, self.root, START_TIME)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.write_report("text", "captures", START_TIME)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.write_report("text", self.root, "now")  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with self.assertRaisesRegex(run.RunError, "report"):
            run.write_report("text", self.root / "missing", START_TIME)
        run.write_report("text", self.root, START_TIME)
        with self.assertRaisesRegex(run.RunError, "report"):
            run.write_report("again", self.root, START_TIME)
        self.assertEqual((self.root / "report-2026-11-15T09-30-05.txt").read_text(), "text")

    def test_correct_output(self) -> None:
        path = run.write_report("the report\n", self.root, START_TIME)
        self.assertEqual(path, self.root / "report-2026-11-15T09-30-05.txt")
        self.assertEqual(path.read_text(), "the report\n")


class PrintLateFirewallWarningsTests(unittest.TestCase):
    WARNING = "warning: firewall rules were missing and were restored"

    def test_incorrect_inputs(self) -> None:
        with self.assertRaises(TypeError):
            run.print_late_firewall_warnings("log", 0)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.print_late_firewall_warnings(Path("log"), "0")  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()) as errors:
            run.print_late_firewall_warnings(Path(directory) / "missing.log", 0)
        self.assertIn("cannot read the quarantine log file", errors.getvalue())

    def test_correct_output(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            log_path = Path(directory) / "script.log"
            log_path.write_text(f"{self.WARNING}\nother line\n{self.WARNING}\n")
            with contextlib.redirect_stdout(io.StringIO()) as output:
                run.print_late_firewall_warnings(log_path, 1)
        self.assertEqual(output.getvalue(), f"{self.WARNING}\n")


class WaitForQuarantineToEndTests(unittest.TestCase):
    def test_incorrect_inputs(self) -> None:
        for value in (None, "process", 1):
            with self.subTest(process=value), self.assertRaises(TypeError):
                run.wait_for_quarantine_to_end(value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        process = make_process()
        process.wait.side_effect = OSError("lost the child")
        with self.assertRaisesRegex(OSError, "lost the child"):
            run.wait_for_quarantine_to_end(process)

    def test_a_time_out_warns_and_keeps_waiting_because_the_script_may_still_be_in_its_wait_for_a_link(self) -> None:
        process = make_process()
        process.wait.side_effect = [subprocess.TimeoutExpired("sudo", 180), subprocess.TimeoutExpired("sudo", 180), 0]
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            self.assertEqual(run.wait_for_quarantine_to_end(process), 0)
        self.assertEqual(process.wait.call_count, 3)
        self.assertEqual(errors.getvalue().count("did not end"), 2)
        self.assertIn("Ctrl-C", errors.getvalue())
        self.assertIn("sudo kill 4242", errors.getvalue())

    def test_correct_output(self) -> None:
        process = make_process(wait_result=0)
        self.assertEqual(run.wait_for_quarantine_to_end(process), 0)
        process.wait.assert_called_once_with(timeout=run.QUARANTINE_END_TIMEOUT_SECONDS)

    def test_ctrl_c_while_waiting_keeps_waiting(self) -> None:
        process = make_process(wait_result=130)
        process.wait.side_effect = [KeyboardInterrupt, KeyboardInterrupt, 130]
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(run.wait_for_quarantine_to_end(process), 130)
        self.assertEqual(process.wait.call_count, 3)
        self.assertIn("clean-up", output.getvalue())


class FirewallWarningLinesTests(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.log_path = Path(self.directory.name) / "quarantine.log"

    def test_incorrect_inputs(self) -> None:
        for value in NOT_A_PATH:
            with self.subTest(value=value), self.assertRaises(TypeError):
                run.firewall_warning_lines(value)

    def test_internal_errors(self) -> None:
        with self.assertRaisesRegex(run.RunError, "cannot read"):
            run.firewall_warning_lines(self.log_path)

    def test_correct_output(self) -> None:
        warning_one = "warning: firewall rules were missing and were restored (IPv4)"
        warning_two = "warning: firewall rules were missing and were restored (IPv6)"
        self.log_path.write_text(
            f"Quarantine is active\n{warning_one}\nan error: warning: firewall rules were missing\n{warning_two}\n"
        )
        self.assertEqual(run.firewall_warning_lines(self.log_path), [warning_one, warning_two])
        self.log_path.write_text("Quarantine is active\n")
        self.assertEqual(run.firewall_warning_lines(self.log_path), [])


class CloseQuarantineInputTests(unittest.TestCase):
    def test_incorrect_inputs(self) -> None:
        for value in (None, "process", 1):
            with self.subTest(process=value), self.assertRaises(TypeError):
                run.close_quarantine_input(value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        process = make_process()
        process.stdin = None
        with self.assertRaisesRegex(run.RunError, "without an input pipe"):
            run.close_quarantine_input(process)
        process = make_process()
        process.stdin.close.side_effect = OSError("broken")
        with self.assertRaisesRegex(run.RunError, "broken"):
            run.close_quarantine_input(process)

    def test_correct_output(self) -> None:
        process = make_process()
        run.close_quarantine_input(process)
        process.stdin.close.assert_called_once_with()
        process.stdin.write.assert_not_called()


class EndQuarantineTests(unittest.TestCase):
    def end(self, process: Any) -> tuple[int | None, str, str]:
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as errors:
            status = run.end_quarantine(process)
        return status, output.getvalue(), errors.getvalue()

    def test_incorrect_inputs(self) -> None:
        for value in (None, "process", 1):
            with self.subTest(process=value), self.assertRaises(TypeError):
                run.end_quarantine(value)  # ty: ignore[invalid-argument-type]

    def test_internal_errors(self) -> None:
        process = make_process(wait_result=0)
        process.stdin.close.side_effect = OSError("broken")
        status, _, errors = self.end(process)
        self.assertEqual(status, 0)
        self.assertIn("broken", errors)
        process.wait.assert_called_once()

    def test_ctrl_c_while_closing_the_pipe_still_waits_for_the_script(self) -> None:
        process = make_process(wait_result=0)
        process.stdin.close.side_effect = KeyboardInterrupt
        status, _, _ = self.end(process)
        self.assertEqual(status, 0)
        process.wait.assert_called_once()

    def test_correct_output(self) -> None:
        process = make_process(wait_result=3)
        order: list[str] = []
        process.stdin.close.side_effect = lambda: order.append("close")
        process.wait.side_effect = lambda timeout: order.append("wait") or 3
        status, output, errors = self.end(process)
        self.assertEqual(status, 3)
        self.assertEqual(order, ["close", "wait"])
        self.assertIn("Waiting for its clean-up", output)
        self.assertEqual(errors, "")


class StopDeviceThreadTests(unittest.TestCase):
    def setUp(self) -> None:
        self.abort_signal = threading.Event()
        self.thread = MagicMock(spec=threading.Thread)
        self.thread.is_alive.return_value = False

    def stop(self) -> tuple[str, str]:
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as errors:
            run.stop_device_thread(self.thread, self.abort_signal)
        return output.getvalue(), errors.getvalue()

    def test_incorrect_inputs(self) -> None:
        for value in (None, "thread", 1):
            with self.subTest(thread=value), self.assertRaises(TypeError):
                run.stop_device_thread(value, self.abort_signal)  # ty: ignore[invalid-argument-type]
        for value in (None, "signal", 1):
            with self.subTest(abort_signal=value), self.assertRaises(TypeError):
                run.stop_device_thread(self.thread, value)  # ty: ignore[invalid-argument-type]
        self.thread.join.assert_not_called()
        self.assertFalse(self.abort_signal.is_set())

    def test_internal_errors(self) -> None:
        self.thread.join.side_effect = RuntimeError("cannot join")
        with self.assertRaises(RuntimeError):
            self.stop()
        self.assertTrue(self.abort_signal.is_set())

    def test_a_second_ctrl_c_during_the_wait_is_said_and_does_not_escape(self) -> None:
        self.thread.join.side_effect = KeyboardInterrupt
        _, errors = self.stop()
        self.assertIn("Interrupted again", errors)
        self.assertTrue(self.abort_signal.is_set())

    def test_correct_output_for_a_thread_that_ends(self) -> None:
        signal_states: list[bool] = []
        self.thread.join.side_effect = lambda timeout=None: signal_states.append(self.abort_signal.is_set())
        output, errors = self.stop()
        self.assertEqual(signal_states, [True])
        self.thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)
        self.assertEqual((output, errors), ("", ""))

    def test_a_thread_that_does_not_end_is_said_and_the_program_goes_on(self) -> None:
        self.thread.is_alive.return_value = True
        _, errors = self.stop()
        self.assertIn(f"{run.DEVICE_THREAD_ABORT_WAIT_SECONDS:.0f} seconds", errors)
        self.assertIn("adb", errors)
        self.assertIn("continues", errors)
        self.assertTrue(self.abort_signal.is_set())


class RunWithQuarantineTests(unittest.TestCase):
    def setUp(self) -> None:
        self.log_path = Path("quarantine.log")
        self.order: list[str] = []
        self.fakes = {
            name: patch(f"{MODULE}.{name}").start()
            for name in (
                "wait_for_log_line",
                "device_result_from",
                "build_report",
                "write_report",
                "firewall_warning_lines",
                "end_quarantine",
                "capture.capture_traffic",
            )
        }
        self.fake_thread_class = patch(f"{MODULE}.threading.Thread").start()
        self.addCleanup(patch.stopall)
        self.capture_result = make_capture_result(Path("."))
        self.fakes["device_result_from"].return_value = "device result"
        self.fakes["build_report"].return_value = ("THE REPORT", 1)
        self.fakes["write_report"].return_value = Path("report.txt")
        self.fakes["firewall_warning_lines"].return_value = []
        self.fakes["end_quarantine"].return_value = 0
        self.fakes["capture.capture_traffic"].return_value = self.capture_result
        for name in ("wait_for_log_line", "capture.capture_traffic", "build_report", "write_report", "end_quarantine"):
            self.record_order(name)
        self.thread = self.fake_thread_class.return_value
        self.thread.start.side_effect = lambda: self.order.append("thread start")
        self.thread.join.side_effect = lambda timeout=None: self.order.append(
            "thread join" if timeout is None else "thread stop"
        )
        self.thread.is_alive.return_value = False

    def record_order(self, name: str) -> None:
        fake = self.fakes[name]
        fake.side_effect = lambda *args, **kwargs: self.order.append(name) or fake.return_value

    def run_it(self, process: Any = None) -> tuple[int, str, str]:
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()) as errors:
            status = run.run_with_quarantine(
                make_process() if process is None else process, INDICATORS, INTERFACE, 2, self.log_path, START_TIME
            )
        return status, output.getvalue(), errors.getvalue()

    def test_incorrect_inputs(self) -> None:
        for value in (None, "process"):
            with self.subTest(process=value), self.assertRaises(TypeError):
                run.run_with_quarantine(value, INDICATORS, INTERFACE, 2, self.log_path, START_TIME)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.run_with_quarantine(make_process(), INDICATORS, INTERFACE, 2, "log", START_TIME)  # ty: ignore[invalid-argument-type]
        with self.assertRaises(TypeError):
            run.run_with_quarantine(make_process(), INDICATORS, INTERFACE, 2, self.log_path, "now")  # ty: ignore[invalid-argument-type]
        self.fakes["end_quarantine"].assert_not_called()
        self.fakes["capture.capture_traffic"].assert_not_called()

    def test_correct_output(self) -> None:
        process = make_process()
        status, output, errors = self.run_it(process)
        self.assertEqual(status, 1)
        self.assertIn("THE REPORT", output)
        self.assertIn("report.txt", output)
        self.assertEqual(errors, "")
        self.fakes["end_quarantine"].assert_called_once_with(process)
        self.fakes["capture.capture_traffic"].assert_called_once_with(
            INTERFACE,
            run.CAPTURES_DIRECTORY,
            run.CAPTURE_BAR_POSITION,
            2,
            on_started=self.fake_thread_class.call_args.kwargs["args"][6].set,
        )
        self.assertEqual(self.fakes["build_report"].call_args.args, ("device result", self.capture_result))
        self.assertNotEqual(run.SCAN_BAR_POSITION, run.CAPTURE_BAR_POSITION)

    def test_the_steps_run_in_order(self) -> None:
        self.run_it()
        self.assertEqual(
            self.order,
            [
                "wait_for_log_line",
                "thread start",
                "capture.capture_traffic",
                "thread join",
                "build_report",
                "write_report",
                "end_quarantine",
            ],
        )
        self.assertEqual(self.fakes["wait_for_log_line"].call_args.args[2], run.LINK_WAIT_MARKER)

    def test_the_device_thread_is_a_daemon_that_gets_the_stop_event_and_is_stopped_after_the_capture(self) -> None:
        process = make_process()
        stop_states: list[bool] = []
        abort_states: list[bool] = []
        self.thread.join.side_effect = lambda timeout=None: (
            stop_states.append(self.fake_thread_class.call_args.kwargs["args"][4].is_set()),
            abort_states.append(self.fake_thread_class.call_args.kwargs["args"][7].is_set()),
        )
        self.run_it(process)
        keyword_arguments = self.fake_thread_class.call_args.kwargs
        self.assertIs(keyword_arguments["target"], run.check_device)
        self.assertTrue(keyword_arguments["daemon"])
        self.assertEqual(keyword_arguments["args"][:4], (process, self.log_path, INDICATORS, 2))
        self.assertIsInstance(keyword_arguments["args"][4], threading.Event)
        self.assertIsInstance(keyword_arguments["args"][5], run.DeviceCheckOutcome)
        self.assertIsInstance(keyword_arguments["args"][6], threading.Event)
        abort_signal = keyword_arguments["args"][7]
        self.assertIsInstance(abort_signal, threading.Event)
        self.assertNotIn(abort_signal, keyword_arguments["args"][4:7])
        self.assertEqual(stop_states, [True])
        # The normal end lets a scan that still runs finish: the signal stays unset and the join has no timeout.
        self.assertEqual(abort_states, [False])
        self.assertFalse(abort_signal.is_set())
        self.thread.join.assert_called_once_with()

    def test_a_clean_report_status_is_kept(self) -> None:
        self.fakes["build_report"].return_value = ("THE REPORT", 0)
        self.assertEqual(self.run_it()[0], 0)

    def test_the_firewall_warnings_are_printed_after_the_report(self) -> None:
        self.fakes["firewall_warning_lines"].return_value = ["warning: firewall rules were missing and were restored"]
        _, output, _ = self.run_it()
        self.assertLess(output.index("THE REPORT"), output.index("warning: firewall rules were missing"))
        self.assertEqual(output.count("warning: firewall rules were missing"), 1)
        self.fakes["firewall_warning_lines"].assert_called_with(self.log_path)

    def test_a_warning_that_came_after_the_first_read_or_after_a_write_failure_is_still_printed(self) -> None:
        first = "warning: firewall rules were missing and were restored"
        self.fakes["firewall_warning_lines"].side_effect = [[first], [first, first]]
        _, output, _ = self.run_it()
        self.assertEqual(output.count(first), 2)
        self.fakes["firewall_warning_lines"].side_effect = None
        self.fakes["firewall_warning_lines"].return_value = [first]
        self.fakes["write_report"].side_effect = run.RunError("cannot write")
        _, output, _ = self.run_it()
        self.assertEqual(output.count(first), 1)

    def test_no_warning_is_read_when_no_report_exists(self) -> None:
        self.fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        self.run_it()
        self.fakes["firewall_warning_lines"].assert_not_called()

    def test_the_script_ending_before_the_end_marks_the_capture_incomplete_and_is_status_two(self) -> None:
        status, _, errors = self.run_it(make_process(poll_result=1))
        self.assertEqual(status, 2)
        self.assertFalse(self.fakes["build_report"].call_args.args[1].completed_full_period)
        self.assertIn("script ended before the end of the run", errors)
        self.fakes["end_quarantine"].assert_called_once()

    def test_a_clean_up_with_a_failure_status_is_status_two_and_shows_the_log(self) -> None:
        self.fakes["end_quarantine"].side_effect = None
        self.fakes["end_quarantine"].return_value = 3
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("ended with status 3", errors)

    def test_the_report_is_written_before_it_is_printed_and_a_write_failure_is_an_error(self) -> None:
        self.fakes["write_report"].side_effect = run.RunError("cannot write")
        status, output, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("THE REPORT", output)
        self.assertIn("cannot write", errors)
        self.fakes["end_quarantine"].assert_called_once()

    def test_a_capture_that_fails_ends_the_run_with_status_two_but_keeps_the_device_result(self) -> None:
        capture_failure = CaptureError("tcpdump failed")
        self.fakes["capture.capture_traffic"].side_effect = capture_failure
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("tcpdump failed", errors)
        self.assertIs(self.fakes["build_report"].call_args.args[1], capture_failure)
        self.assertIs(self.fake_thread_class.call_args.kwargs["args"][5].capture_failure, capture_failure)
        self.fakes["end_quarantine"].assert_called_once()
        self.thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)
        self.assertTrue(self.fake_thread_class.call_args.kwargs["args"][7].is_set())

    def test_a_capture_that_fails_while_the_device_thread_does_not_stop_still_makes_the_report(self) -> None:
        self.fakes["capture.capture_traffic"].side_effect = CaptureError("tcpdump failed")
        self.thread.is_alive.return_value = True
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("did not stop", errors)
        self.fakes["device_result_from"].assert_not_called()
        device_result = self.fakes["build_report"].call_args.args[0]
        self.assertEqual([item.subject for item in device_result.unchecked_items], ["device checks"])
        self.fakes["write_report"].assert_called_once()
        self.fakes["end_quarantine"].assert_called_once()

    def test_an_error_before_the_capture_ends_the_quarantine(self) -> None:
        self.fakes["wait_for_log_line"].side_effect = run.RunError("the script ended")
        process = make_process()
        status, _, errors = self.run_it(process)
        self.assertEqual(status, 2)
        self.assertIn("error: the script ended", errors)
        self.assertIn("ends the quarantine now", errors)
        self.fakes["capture.capture_traffic"].assert_not_called()
        self.fakes["end_quarantine"].assert_called_once_with(process)

    def test_an_unexpected_exception_is_an_error_and_ends_the_quarantine(self) -> None:
        self.fakes["capture.capture_traffic"].side_effect = ValueError("bad period")
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("bad period", errors)
        self.fakes["end_quarantine"].assert_called_once()
        self.thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)
        self.assertTrue(self.fake_thread_class.call_args.kwargs["args"][7].is_set())
        self.assertIn("The device checks did not finish", errors)

    def test_a_device_finding_is_reported_when_the_run_stops_on_an_unexpected_exception(self) -> None:
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "a bad file")
        self.thread.start.side_effect = lambda: setattr(
            self.fake_thread_class.call_args.kwargs["args"][5], "result", make_result(findings=(finding,))
        )
        self.fakes["capture.capture_traffic"].side_effect = ValueError("bad period")
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("Device finding: somewhere: a bad file", errors)

    def test_a_finding_of_an_aborted_scan_is_reported_when_the_run_stops_on_an_unexpected_exception(self) -> None:
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "a bad file")
        self.thread.start.side_effect = lambda: setattr(
            self.fake_thread_class.call_args.kwargs["args"][5], "failure", ScanAbortedError("aborted", (finding,))
        )
        self.fakes["capture.capture_traffic"].side_effect = ValueError("bad period")
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("Device finding: somewhere: a bad file", errors)
        self.assertIn("The device checks did not finish: aborted", errors)

    def test_the_device_thread_result_missing_is_an_error(self) -> None:
        self.fakes["device_result_from"].side_effect = run.RunError("without a result")
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("without a result", errors)
        self.fakes["end_quarantine"].assert_called_once()

    def test_ctrl_c_during_the_capture_ends_the_quarantine_and_does_not_wait_for_the_thread(self) -> None:
        self.fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        status, output, _ = self.run_it()
        self.assertEqual(status, 2)
        self.assertNotIn("THE REPORT", output)
        self.assertIn("uv run videostrong-botnet-detector --capture-file PATH", output)
        self.assertNotIn("make run", output)
        self.thread.join.assert_not_called()
        self.fakes["end_quarantine"].assert_called_once()

    def test_ctrl_c_during_the_capture_aborts_the_device_checks_and_waits_for_them_before_the_quarantine_ends(
        self,
    ) -> None:
        self.fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        self.thread.is_alive.side_effect = [True, False]
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertTrue(self.fake_thread_class.call_args.kwargs["args"][7].is_set())
        self.assertEqual(self.order, ["wait_for_log_line", "thread start", "thread stop", "end_quarantine"])
        self.thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)
        self.assertNotIn("did not stop", errors)

    def test_a_device_thread_that_does_not_end_is_said_and_the_quarantine_still_ends(self) -> None:
        self.fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        self.thread.is_alive.side_effect = None
        self.thread.is_alive.return_value = True
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("did not stop", errors)
        self.assertEqual(self.order[-2:], ["thread stop", "end_quarantine"])
        self.thread.join.assert_called_once_with(timeout=run.DEVICE_THREAD_ABORT_WAIT_SECONDS)

    def test_ctrl_c_while_waiting_for_the_thread_aborts_it_and_waits_only_the_fixed_time(self) -> None:
        self.thread.join.side_effect = [KeyboardInterrupt, None]
        self.thread.is_alive.side_effect = [True, False]
        status, _, _ = self.run_it()
        self.assertEqual(status, 2)
        self.assertTrue(self.fake_thread_class.call_args.kwargs["args"][7].is_set())
        self.assertEqual(self.thread.join.call_args_list[-1].kwargs, {"timeout": run.DEVICE_THREAD_ABORT_WAIT_SECONDS})
        self.fakes["end_quarantine"].assert_called_once()

    def test_a_second_ctrl_c_while_the_thread_is_stopped_still_ends_the_quarantine(self) -> None:
        self.fakes["capture.capture_traffic"].side_effect = KeyboardInterrupt
        self.thread.is_alive.return_value = True
        self.thread.join.side_effect = KeyboardInterrupt
        status, _, errors = self.run_it()
        self.assertEqual(status, 2)
        self.assertIn("Interrupted again", errors)
        self.fakes["end_quarantine"].assert_called_once()

    def test_an_error_before_the_thread_exists_sets_no_signal_and_waits_for_no_thread(self) -> None:
        self.fakes["wait_for_log_line"].side_effect = run.RunError("the script ended")
        self.run_it()
        self.fake_thread_class.assert_not_called()
        self.thread.join.assert_not_called()

    def test_ctrl_c_while_waiting_for_the_thread_does_not_hang_and_ends_the_quarantine(self) -> None:
        self.thread.join.side_effect = KeyboardInterrupt
        status, _, _ = self.run_it()
        self.assertEqual(status, 2)
        self.fakes["end_quarantine"].assert_called_once()

    def test_ctrl_c_before_the_firewall_is_in_place_ends_the_quarantine(self) -> None:
        self.fakes["wait_for_log_line"].side_effect = KeyboardInterrupt
        status, _, _ = self.run_it()
        self.assertEqual(status, 2)
        self.fakes["capture.capture_traffic"].assert_not_called()
        self.fakes["end_quarantine"].assert_called_once()

    def test_ctrl_c_after_the_report_keeps_its_status_and_a_failed_clean_up_is_not_judged(self) -> None:
        self.fakes["write_report"].side_effect = KeyboardInterrupt
        self.fakes["end_quarantine"].side_effect = None
        self.fakes["end_quarantine"].return_value = 130
        status, output, _ = self.run_it()
        self.assertEqual(status, 1)
        self.assertIn("THE REPORT", output)
        self.assertIn("report was not saved", output)
        self.fakes["end_quarantine"].assert_called_once()


class RunCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.calls: list[str] = []
        self.fakes: dict[str, MagicMock] = {}
        for name, result in (
            ("list_ethernet_ports", ["eno1"]),
            ("choose_port", INTERFACE),
            ("load_indicators", INDICATORS),
            ("authenticate_sudo", None),
            ("start_quarantine", make_process()),
            ("run_with_quarantine", 1),
        ):
            fake = patch(f"{MODULE}.{name}", return_value=result).start()
            fake.side_effect = lambda *args, _name=name, _result=result, **kwargs: self.calls.append(_name) or _result
            self.fakes[name] = fake
        patch(f"{MODULE}.capture.current_time", return_value=START_TIME).start()
        self.addCleanup(patch.stopall)

    def test_correct_output(self) -> None:
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(run.run_command(["--hours", "3"]), 1)
        self.assertEqual(
            self.calls,
            [
                "list_ethernet_ports",
                "choose_port",
                "load_indicators",
                "authenticate_sudo",
                "start_quarantine",
                "run_with_quarantine",
            ],
        )
        self.assertEqual(self.fakes["run_with_quarantine"].call_args.args[2:3], (INTERFACE,))
        self.assertEqual(self.fakes["run_with_quarantine"].call_args.args[3], 3)
        log_path = self.fakes["start_quarantine"].call_args.args[1]
        self.assertEqual(log_path.name, "quarantine-2026-11-15T09-30-05.log")

    def test_nothing_starts_when_an_earlier_step_fails(self) -> None:
        for failing in ("list_ethernet_ports", "choose_port", "load_indicators", "authenticate_sudo"):
            with self.subTest(failing=failing):
                self.calls.clear()
                original = self.fakes[failing].side_effect
                self.fakes[failing].side_effect = run.RunError("stop")
                with self.assertRaises(run.RunError):
                    run.run_command([])
                self.fakes[failing].side_effect = original
                self.assertNotIn("start_quarantine", self.calls)

    def test_a_named_part_starts_no_quarantine_and_no_sudo(self) -> None:
        patch(f"{MODULE}.run_partial_check", return_value=2).start()
        for arguments in (
            ["--device", DEVICE_ADDRESS],
            ["--capture-file", "c.log"],
            ["--device", DEVICE_ADDRESS, "--capture-file", "c.log"],
        ):
            with self.subTest(arguments=arguments):
                self.assertEqual(run.run_command(arguments), 2)
        self.assertEqual(self.calls, [])

    def test_the_named_parts_are_passed_on(self) -> None:
        fake = patch(f"{MODULE}.run_partial_check", return_value=0).start()
        run.run_command(["--capture-file", "c.log"])
        fake.assert_called_once_with(None, Path("c.log"))

    def test_a_usage_error_starts_nothing(self) -> None:
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as raised:
            run.run_command(["--device", DEVICE_ADDRESS, "--hours", "3"])
        self.assertEqual(raised.exception.code, 2)
        self.assertEqual(self.calls, [])

    def test_start_failure_propagates(self) -> None:
        self.fakes["start_quarantine"].side_effect = run.RunError("cannot start")
        with self.assertRaisesRegex(run.RunError, "cannot start"):
            run.run_command([])
        self.assertNotIn("run_with_quarantine", self.calls)


class RunPartialCheckTests(unittest.TestCase):
    CAPTURE_FILE = Path("capture.log")

    def setUp(self) -> None:
        self.fakes = {
            "load_indicators": patch(f"{MODULE}.load_indicators", return_value=make_result().indicators).start(),
            "scan_device": patch(f"{MODULE}.scan.scan_device", return_value=make_result()).start(),
            "add_network_check": patch(
                f"{MODULE}.scan.add_network_check", side_effect=lambda result, path: result
            ).start(),
            "authenticate_sudo": patch(f"{MODULE}.authenticate_sudo").start(),
            "start_quarantine": patch(f"{MODULE}.start_quarantine").start(),
            "capture_traffic": patch(f"{MODULE}.capture.capture_traffic").start(),
        }
        self.addCleanup(patch.stopall)

    def partial(self, device_address: Any, capture_file: Any) -> tuple[int, str]:
        with contextlib.redirect_stdout(io.StringIO()) as output:
            status = run.run_partial_check(device_address, capture_file)
        return status, output.getvalue()

    def assert_nothing_privileged_ran(self) -> None:
        for name in ("authenticate_sudo", "start_quarantine", "capture_traffic"):
            self.fakes[name].assert_not_called()

    def test_incorrect_inputs(self) -> None:
        for arguments in ((5, None), (None, "capture.log"), (None, None)):
            with self.subTest(arguments=arguments), self.assertRaises((TypeError, ValueError)):
                run.run_partial_check(*arguments)  # ty: ignore[invalid-argument-type]
        self.fakes["scan_device"].assert_not_called()

    def test_a_device_failure_does_not_stop_the_network_check(self) -> None:
        self.fakes["scan_device"].side_effect = AdbError("no device")
        finding = Finding(FindingKind.NETWORK, "dns", "value", "description")
        self.fakes["add_network_check"].side_effect = lambda result, path: dataclasses.replace(
            result, findings=(finding,)
        )
        with contextlib.redirect_stderr(io.StringIO()) as errors:
            status, output = self.partial(DEVICE_ADDRESS, self.CAPTURE_FILE)
        self.assertEqual(status, 1)
        self.assertIn("no device", errors.getvalue())
        self.assertIn("all device checks", output)
        self.assertIn(DEVICE_ADDRESS, output)
        self.assertEqual(self.fakes["add_network_check"].call_args.args[1], self.CAPTURE_FILE)
        self.fakes["add_network_check"].side_effect = lambda result, path: result
        with contextlib.redirect_stderr(io.StringIO()):
            status, _ = self.partial(DEVICE_ADDRESS, self.CAPTURE_FILE)
        self.assertEqual(status, 2)

    def test_a_missing_capture_file_is_an_unchecked_item_and_not_a_stop(self) -> None:
        patch.stopall()
        indicators = make_result().indicators
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "description")
        with tempfile.TemporaryDirectory() as directory:
            missing_path = Path(directory) / "missing.log"
            with (
                patch(f"{MODULE}.load_indicators", return_value=indicators),
                patch(f"{MODULE}.scan.scan_device", return_value=make_result()) as fake_scan,
            ):
                status, output = self.partial(DEVICE_ADDRESS, missing_path)
                self.assertEqual(status, 2)
                self.assertIn("could not read the capture", output)
                fake_scan.return_value = make_result(findings=(finding,))
                status, _ = self.partial(DEVICE_ADDRESS, missing_path)
                self.assertEqual(status, 1)

    def test_internal_errors(self) -> None:
        self.fakes["load_indicators"].side_effect = ValueError("bad table")
        with self.assertRaises(ValueError):
            self.partial(DEVICE_ADDRESS, None)
        self.fakes["load_indicators"].side_effect = None
        self.fakes["add_network_check"].side_effect = ValueError("bad capture")
        with self.assertRaises(ValueError):
            self.partial(None, self.CAPTURE_FILE)
        self.assert_nothing_privileged_ran()

    def test_both_parts_run_and_nothing_is_unchecked_for_that_reason(self) -> None:
        status, output = self.partial(DEVICE_ADDRESS, self.CAPTURE_FILE)
        self.assertEqual(status, 0)
        self.assertNotIn("Cause: no device address was given", output)
        self.assertNotIn("Cause: no capture was supplied", output)
        self.assertEqual(
            self.fakes["scan_device"].call_args.args, (DEVICE_ADDRESS, self.fakes["load_indicators"].return_value, 0)
        )
        self.assertEqual(self.fakes["add_network_check"].call_args.args[1], self.CAPTURE_FILE)
        self.assert_nothing_privileged_ran()

    def test_only_the_device_checks_leave_the_network_indicators_unchecked(self) -> None:
        status, output = self.partial(DEVICE_ADDRESS, None)
        self.assertEqual(status, 2)
        self.assertIn("network indicators", output)
        self.assertIn("Cause: no capture was supplied", output)
        self.fakes["add_network_check"].assert_not_called()
        self.assert_nothing_privileged_ran()

    def test_only_the_capture_leaves_the_device_checks_unchecked(self) -> None:
        status, output = self.partial(None, self.CAPTURE_FILE)
        self.assertEqual(status, 2)
        self.assertIn("device checks", output)
        self.assertIn("Cause: no device address was given", output)
        self.fakes["scan_device"].assert_not_called()
        self.assertEqual(self.fakes["add_network_check"].call_args.args[1], self.CAPTURE_FILE)
        self.assert_nothing_privileged_ran()

    def test_a_finding_gives_status_one_and_the_unchecked_items_of_the_scan_are_kept(self) -> None:
        finding = Finding(FindingKind.FILE_HASH, "somewhere", "value", "description")
        earlier_item = UncheckedItem("earlier", "cause")
        self.fakes["scan_device"].return_value = make_result(findings=(finding,), unchecked_items=(earlier_item,))
        with patch(f"{MODULE}.scan.format_report", return_value="the report") as fake_format:
            status, _ = self.partial(DEVICE_ADDRESS, None)
        self.assertEqual(status, 1)
        subjects = [item.subject for item in fake_format.call_args.args[0].unchecked_items]
        self.assertEqual(subjects, ["earlier", "network indicators"])


class MainTests(unittest.TestCase):
    def call_main(self, **patch_arguments: Any) -> tuple[int | str | None, str]:
        with (
            patch(f"{MODULE}.run_command", **patch_arguments),
            contextlib.redirect_stderr(io.StringIO()) as errors,
            self.assertRaises(SystemExit) as raised,
        ):
            run.main([])
        return raised.exception.code, errors.getvalue()

    def test_status_of_the_run_is_the_exit_status(self) -> None:
        for status in (0, 1, 2):
            with self.subTest(status=status):
                self.assertEqual(self.call_main(return_value=status), (status, ""))

    def test_every_exception_is_exit_status_two(self) -> None:
        for error in (run.RunError("bad"), ValueError("bad"), KeyError("bad"), CaptureError("bad")):
            with self.subTest(error=error):
                code, errors = self.call_main(side_effect=error)
                self.assertEqual(code, 2)
                self.assertIn("error:", errors)
                self.assertIn("bad", errors)

    def test_ctrl_c_is_exit_status_two(self) -> None:
        self.assertEqual(self.call_main(side_effect=KeyboardInterrupt)[0], 2)

    def test_the_text_of_an_error_is_shown_without_control_characters(self) -> None:
        code, errors = self.call_main(side_effect=RuntimeError("from the box\x1b[2J"))
        self.assertEqual(code, 2)
        self.assertNotIn("\x1b", errors)

    def test_a_missing_installation_is_exit_status_two_and_nothing_starts(self) -> None:
        with (
            patch(f"{MODULE}.version", side_effect=PackageNotFoundError("videostrong")),
            patch(f"{MODULE}.run_partial_check") as fake_partial,
            contextlib.redirect_stderr(io.StringIO()) as errors,
            self.assertRaises(SystemExit) as raised,
        ):
            run.main(["--device", DEVICE_ADDRESS])
        self.assertEqual(raised.exception.code, 2)
        self.assertIn("videostrong", errors.getvalue())
        fake_partial.assert_not_called()

    def test_a_usage_error_is_exit_status_two_and_nothing_starts(self) -> None:
        with (
            patch(f"{MODULE}.run_partial_check") as fake_partial,
            patch(f"{MODULE}.authenticate_sudo") as fake_sudo,
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as raised,
        ):
            run.main(["--capture-file", "c.log", "--interface", "eno1"])
        self.assertEqual(raised.exception.code, 2)
        fake_partial.assert_not_called()
        fake_sudo.assert_not_called()


if __name__ == "__main__":
    unittest.main()
