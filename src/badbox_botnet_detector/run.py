"""The one command, badbox-botnet-detector.

Without --only-device-checks and --only-network-check it runs the full check: isolate the port, capture the traffic and
scan the box, then print one report. The run is timed and ends by itself. Ctrl-C is the early abort.

With --only-device-checks, --only-network-check or both it runs only the parts that were named. No quarantine is
started, nothing is captured and sudo is never called.
"""

import dataclasses
import ipaddress
import json
import subprocess
import sys
import threading
import time
import types
import typing
from collections.abc import Callable
from datetime import datetime
from enum import Enum
from importlib.metadata import version
from pathlib import Path
from typing import Annotated, Any

import typer
from tqdm import tqdm
from typer._click.exceptions import ClickException

from badbox_botnet_detector import adb, capture, scan
from badbox_botnet_detector.indicators import Indicators, load_indicators

DISTRIBUTION_NAME = "badbox-botnet-detector"
SYSFS_NETWORK_DIRECTORY = Path("/sys/class/net")
ETHERNET_TYPE = "1"
REPOSITORY_ROOT = Path(__file__).resolve().parents[2]
QUARANTINE_SCRIPT = REPOSITORY_ROOT / "scripts" / "quarantine_network.sh"
CAPTURES_DIRECTORY = REPOSITORY_ROOT / "captures"
LEASE_FILE = Path("/run/box-quarantine.leases")
QUARANTINE_NETWORK = ipaddress.IPv4Network("192.168.77.0/24")
HOST_ADDRESS = ipaddress.IPv4Address("192.168.77.1")
ADB_PORT = 5555
LEASE_POLL_SECONDS = 2.0
LOG_TAIL_LINE_COUNT = 20
LOG_POLL_SECONDS = 0.5
# Lines of the quarantine script. The firewall is in place before the first one, dnsmasq runs before the second.
LINK_WAIT_MARKER = "Waiting for a link on"
QUARANTINE_ACTIVE_MARKER = "Quarantine is active"
STOP_WHEN_INPUT_CLOSES_OPTION = "--stop-when-input-closes"
# The script prints a line with this prefix when it had to restore its firewall rules. The report must show it.
FIREWALL_WARNING_PREFIX = "warning: firewall rules were missing"
CAPTURE_BAR_POSITION = 0
SCAN_BAR_POSITION = 1
DEVICE_ONLY_BAR_POSITION = 0
MAXIMUM_PORT = 65535
NO_DEVICE_ITEM = scan.UncheckedItem("device checks", "no device address was given")
NO_CAPTURE_ITEM = scan.UncheckedItem("network indicators", "no capture was supplied")
COMMAND_DESCRIPTION = (
    "Detect the BADBOX botnet on an Android TV box. Without --only-device-checks and --only-network-check it isolates "
    "the box, captures its traffic and scans it. With one or both of them it runs only those parts. "
    "Exit status 0: no finding and all checks ran. 1: a finding. 2: an error, or a check did not run."
)
CAPTURE_CHECK_HINT = "uv run badbox-botnet-detector --only-network-check PATH [--only-device-checks HOST:PORT]"
EXIT_STATUS_ERROR = scan.EXIT_STATUS_INCOMPLETE
TYPER_INTERRUPT_STATUS = 130
# The script cleans up in seconds after its input closes. A wait this long is reported, and the wait goes on.
QUARANTINE_END_TIMEOUT_SECONDS = 180.0
# After the abort signal, the device thread gets this long to stop. One adb command in progress cannot be interrupted.
DEVICE_THREAD_ABORT_WAIT_SECONDS = 10.0


class RunError(RuntimeError):
    """Raised when the run cannot continue and the cause is known."""


class BoxWaitStoppedError(RunError):
    """Raised in the device thread when the capture period ended while it still waited for the quarantine or the box."""


@dataclasses.dataclass
class DeviceCheckOutcome:
    """What the device thread found out. The thread writes it, the main thread reads it after the thread ended."""

    address: str | None = None
    result: scan.ScanResult | None = None
    failure: Exception | None = None
    # Set by the main thread before it stops the wait, when the capture could not start.
    capture_failure: Exception | None = None


def require_type(name: str, value: object, expected_type: type | tuple[type, ...]) -> None:
    """Refuse a value of the wrong type. A bool is never accepted as an int."""
    if not isinstance(value, expected_type) or (isinstance(value, bool) and expected_type is int):
        raise TypeError(f"{name} must be {expected_type}, received {type(value).__name__}: {value!r}")


def list_ethernet_ports(network_directory: Path) -> list[str]:
    """Return the sorted names of the wired Ethernet ports: physical, type Ethernet, not wireless or cfg80211."""
    require_type("network_directory", network_directory, Path)
    try:
        entries = sorted(network_directory.iterdir())
    except OSError as error:
        raise RunError(f"cannot list the network ports in {network_directory}: {error}") from error
    port_names = []
    for entry in entries:
        if not (entry / "device").exists() or (entry / "wireless").exists() or (entry / "phy80211").exists():
            continue
        try:
            port_type = (entry / "type").read_text().strip()
        except OSError as error:
            raise RunError(f"cannot read the type of the network port {entry.name}: {error}") from error
        if port_type == ETHERNET_TYPE:
            port_names.append(entry.name)
    return port_names


def choose_port(port_names: list[str], requested: str | None, ask: Callable[[str], str], is_interactive: bool) -> str:
    """Return the port to isolate: the requested one, the only one, or the one the user picks."""
    require_type("port_names", port_names, list)
    for port_name in port_names:
        require_type("port name", port_name, str)
    require_type("requested", requested, (str, type(None)))
    if not callable(ask):
        raise TypeError(f"ask must be callable, received {type(ask).__name__}")
    require_type("is_interactive", is_interactive, bool)
    if requested is not None:
        capture.validate_interface_name(requested)
    if not port_names:
        raise RunError("No wired Ethernet port was found on this computer.")
    if requested is not None:
        if requested not in port_names:
            raise RunError(f"{requested} is not a wired Ethernet port. The ports are: {', '.join(port_names)}.")
        return requested
    if len(port_names) == 1:
        return port_names[0]
    if not is_interactive:
        raise RunError(f"More than one port was found ({', '.join(port_names)}). Choose one with --interface NAME.")
    for number, port_name in enumerate(port_names, start=1):
        print(f"{number}) {port_name}")
    while True:
        try:
            answer = ask("Number of the port for the box: ").strip()
        except EOFError as error:
            raise RunError("No answer was given. Choose a port with --interface NAME.") from error
        if answer.isascii() and answer.isdecimal() and 1 <= int(answer) <= len(port_names):
            return port_names[int(answer) - 1]
        print(f"{answer!r} is not a valid choice. Enter a number from 1 to {len(port_names)}.")


def parse_hours(text: str) -> int:
    """Convert the --hours text to a whole number that the capture accepts."""
    require_type("text", text, str)
    try:
        hours = int(text)
        capture.validate_period_hours(hours)
    except ValueError as error:
        raise typer.BadParameter(
            f"{text!r} is not valid, use a whole number of at least {capture.MINIMUM_PERIOD_HOURS}"
        ) from error
    return hours


def parse_device_address(text: str) -> str:
    """Return text when it has the shape host:port with a port from 1 to 65535, else raise typer.BadParameter."""
    require_type("text", text, str)
    address_match = adb.SERIAL_PATTERN.fullmatch(text)
    if address_match is None or not 1 <= int(address_match.group(1)) <= MAXIMUM_PORT:
        raise typer.BadParameter(
            f"the device address must have the form host:port with a port from 1 to {MAXIMUM_PORT}, "
            f"for example 192.168.77.14:5555, received {text!r}"
        )
    return text


def authenticate_sudo() -> None:
    """Ask for the sudo password now, so that the question comes before any progress bar.

    One call is enough: the script and the capture start within seconds, well inside the sudo timestamp time.
    """
    try:
        completed = subprocess.run(["sudo", "-v"], check=False)
    except OSError as error:
        raise RunError(f"cannot run sudo: {error}") from error
    if completed.returncode != 0:
        raise RunError(f"sudo -v failed with status {completed.returncode}")


def start_quarantine(interface_name: str, log_path: Path) -> subprocess.Popen:
    """Start the root script in this process group, so that Ctrl-C in the terminal reaches it.

    The script reads its standard input only to find the end of file. Nothing is ever written to the pipe. Closing the
    writing end, or the death of this program, ends the quarantine.
    """
    require_type("interface_name", interface_name, str)
    require_type("log_path", log_path, Path)
    capture.validate_interface_name(interface_name)
    try:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        log_file = open(log_path, "x")
    except OSError as error:
        raise RunError(f"cannot create the quarantine log file {log_path}: {error}") from error
    try:
        return subprocess.Popen(
            ["sudo", str(QUARANTINE_SCRIPT), "--interface", interface_name, STOP_WHEN_INPUT_CLOSES_OPTION],
            stdin=subprocess.PIPE,
            stdout=log_file,
            stderr=subprocess.STDOUT,
        )
    except OSError as error:
        raise RunError(f"cannot start the quarantine script: {error}") from error
    finally:
        log_file.close()


def read_box_address(lease_file: Path) -> str | None:
    """Return the address of the first lease, or None when there is none. The box is hostile, so check it."""
    require_type("lease_file", lease_file, Path)
    try:
        text = lease_file.read_text(encoding="utf-8")
    except FileNotFoundError:
        return None
    except (OSError, UnicodeError) as error:
        raise RunError(f"cannot read the lease file {lease_file}: {error}") from error
    for line in text.splitlines():
        fields = line.split()
        if not fields:
            continue
        try:
            if len(fields) < 3:
                raise ValueError("fewer than 3 fields")
            address = ipaddress.IPv4Address(fields[2])
            if address not in QUARANTINE_NETWORK or address in (
                QUARANTINE_NETWORK.network_address,
                HOST_ADDRESS,
                QUARANTINE_NETWORK.broadcast_address,
            ):
                raise ValueError("not a usable box address on the quarantine network")
        except ValueError as error:
            raise RunError(f"a lease in {lease_file} is not usable ({error}): {line!r}") from error
        return str(address)
    return None


def tail_of_file(path: Path, line_count: int) -> str:
    """Return the last lines of a text file, or a message when it cannot be read."""
    require_type("path", path, Path)
    require_type("line_count", line_count, int)
    if line_count < 1:
        raise ValueError(f"line_count must be at least 1, received {line_count}")
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError as error:
        return f"(the file {path} cannot be read: {error})"
    return "\n".join(lines[-line_count:])


def wait_for_log_line(
    process: subprocess.Popen, log_path: Path, marker: str, stop_waiting: threading.Event | None = None
) -> None:
    """Wait until the script has written the marker to its log. Fail if the script ends first.

    When stop_waiting is set and the marker is not there yet, give up with BoxWaitStoppedError.
    """
    require_type("process", process, subprocess.Popen)
    require_type("log_path", log_path, Path)
    require_type("marker", marker, str)
    require_type("stop_waiting", stop_waiting, (threading.Event, type(None)))
    if not marker:
        raise ValueError("marker must not be empty")
    while True:
        exit_status = process.poll()
        if exit_status is not None:
            raise RunError(
                f"the quarantine script ended with status {exit_status} before it wrote {marker!r}. "
                f"The end of {log_path}:\n{tail_of_file(log_path, LOG_TAIL_LINE_COUNT)}"
            )
        try:
            log_text = log_path.read_text(errors="replace")
        except OSError as error:
            raise RunError(f"cannot read the quarantine log file {log_path}: {error}") from error
        if marker in log_text:
            return
        if stop_waiting is not None and stop_waiting.is_set():
            raise BoxWaitStoppedError(f"the capture period ended before the quarantine script wrote {marker!r}")
        time.sleep(LOG_POLL_SECONDS)


def wait_for_box(
    process: subprocess.Popen, lease_file: Path, log_path: Path, stop_waiting: threading.Event | None = None
) -> str:
    """Wait until the box has a lease and return its address. Fail if the quarantine script ends first.

    When stop_waiting is set and there is no lease yet, give up with BoxWaitStoppedError.
    """
    require_type("process", process, subprocess.Popen)
    require_type("lease_file", lease_file, Path)
    require_type("log_path", log_path, Path)
    require_type("stop_waiting", stop_waiting, (threading.Event, type(None)))
    while True:
        exit_status = process.poll()
        if exit_status is not None:
            raise RunError(
                f"the quarantine script ended with status {exit_status} before the box connected. "
                f"The end of {log_path}:\n{tail_of_file(log_path, LOG_TAIL_LINE_COUNT)}"
            )
        address = read_box_address(lease_file)
        if address is not None:
            return address
        if stop_waiting is not None and stop_waiting.is_set():
            raise BoxWaitStoppedError("the box did not take an address before the capture period ended")
        time.sleep(LEASE_POLL_SECONDS)


def wait_for_capture_to_start(
    capture_started: threading.Event, stop_waiting: threading.Event, outcome: DeviceCheckOutcome
) -> None:
    """Wait until the capture runs. Raise BoxWaitStoppedError, naming the capture failure, when it never did."""
    require_type("capture_started", capture_started, threading.Event)
    require_type("stop_waiting", stop_waiting, threading.Event)
    require_type("outcome", outcome, DeviceCheckOutcome)
    while not capture_started.is_set():
        if stop_waiting.is_set():
            cause = (
                "the capture ended before it started"
                if outcome.capture_failure is None
                else str(outcome.capture_failure)
            )
            raise BoxWaitStoppedError(f"the capture did not start: {cause}")
        capture_started.wait(LOG_POLL_SECONDS)


def check_device(
    process: subprocess.Popen,
    log_path: Path,
    indicators: Indicators,
    period_hours: int,
    stop_waiting: threading.Event,
    outcome: DeviceCheckOutcome,
    capture_started: threading.Event,
    abort_signal: threading.Event | None = None,
) -> None:
    """Thread body: tell the user to connect the box, wait for it, and run the device checks.

    The message to connect the box waits until the capture runs, so that the first packets after DHCP are recorded.
    When the capture did not start, the message is not printed and the device checks are not done.

    The abort signal goes to the scan, which then stops between its steps and ends with scan.ScanAbortedError. That
    is kept in the outcome like any failure, but it is not announced, because the user asked for it.

    Every exception is kept in the outcome, so that none is lost. The messages go through tqdm.write so that the bars
    stay whole.
    """
    try:
        require_type("process", process, subprocess.Popen)
        require_type("log_path", log_path, Path)
        require_type("indicators", indicators, Indicators)
        require_type("period_hours", period_hours, int)
        require_type("stop_waiting", stop_waiting, threading.Event)
        require_type("outcome", outcome, DeviceCheckOutcome)
        require_type("capture_started", capture_started, threading.Event)
        require_type("abort_signal", abort_signal, (threading.Event, type(None)))
        wait_for_capture_to_start(capture_started, stop_waiting, outcome)
        tqdm.write(
            f"The firewall is in place and the capture has started. The capture period of {period_hours} hours has "
            "started, and it includes the time before the box connects. Connect the box to the port and power it on. "
            f"The script log is {log_path}."
        )
        wait_for_log_line(process, log_path, QUARANTINE_ACTIVE_MARKER, stop_waiting)
        outcome.address = wait_for_box(process, LEASE_FILE, log_path, stop_waiting)
        tqdm.write(f"The box has the address {outcome.address}. Starting the device checks.")
        outcome.result = scan.scan_device(
            f"{outcome.address}:{ADB_PORT}", indicators, SCAN_BAR_POSITION, abort_signal=abort_signal
        )
    except Exception as error:
        outcome.failure = error
        if not isinstance(error, (BoxWaitStoppedError, scan.ScanAbortedError)):
            # Said at once: the capture runs for hours, and the user can accept the adb prompt on the television now.
            tqdm.write(f"error: the device checks failed: {error}", file=sys.stderr)


def unchecked_device_result(address: str | None, indicators: Indicators, error: Exception) -> scan.ScanResult:
    """Make the device part of the report for a box that could not be checked, so that the capture is still used.

    The address is None when the box never took one.
    """
    require_type("address", address, (str, type(None)))
    require_type("indicators", indicators, Indicators)
    require_type("error", error, Exception)
    if isinstance(error, (BoxWaitStoppedError, scan.ScanAbortedError)):
        unchecked_item = scan.UncheckedItem("device checks", str(error))
    else:
        unchecked_item = scan.UncheckedItem("all device checks", f"the device checks failed: {error}")
    # An aborted scan keeps what it found before it stopped.
    findings = error.findings if isinstance(error, scan.ScanAbortedError) else ()
    return scan.ScanResult(
        device_serial="no address" if address is None else f"{address}:{ADB_PORT}",
        device_model="not read",
        android_version="not read",
        build_fingerprint="not read",
        indicators=indicators,
        package_count=0,
        apk_file_count=0,
        apk_entry_count=0,
        swept_file_count=0,
        signer_certificate_count=0,
        ota_certificate_count=0,
        findings=findings,
        unchecked_items=(unchecked_item,),
        coverage_limits=scan.COVERAGE_LIMITS,
        capture_path=None,
        capture_period=None,
        dns_query_count=0,
        connection_attempt_count=0,
        queried_names=(),
        destinations=(),
        external_destinations=(),
        network_matches=(),
        unclassified_capture_line_count=0,
    )


def device_result_from(outcome: DeviceCheckOutcome, indicators: Indicators) -> scan.ScanResult:
    """Return the scan result of the device thread, or the unchecked device result for its failure."""
    require_type("outcome", outcome, DeviceCheckOutcome)
    require_type("indicators", indicators, Indicators)
    if outcome.result is not None:
        return outcome.result
    if outcome.failure is None:
        raise RunError("the device checks ended without a result")
    failure = outcome.failure
    if isinstance(failure, BoxWaitStoppedError) and outcome.capture_failure is not None:
        # The wait ended because the capture failed after it was launched, so that failure is the real cause.
        failure = BoxWaitStoppedError(f"the capture failed: {outcome.capture_failure}")
    return unchecked_device_result(outcome.address, indicators, failure)


def build_report(
    device_result: scan.ScanResult, capture_outcome: capture.CaptureResult | Exception
) -> tuple[str, int, scan.ScanResult]:
    """Add the network check to the device result. Return the report text, its exit status and the full result.

    A capture that failed becomes an item that was not checked.
    """
    require_type("device_result", device_result, scan.ScanResult)
    require_type("capture_outcome", capture_outcome, (capture.CaptureResult, Exception))
    if isinstance(capture_outcome, Exception):
        capture_failure = scan.UncheckedItem("network capture", f"the capture failed: {capture_outcome}")
        result = dataclasses.replace(device_result, unchecked_items=(*device_result.unchecked_items, capture_failure))
    else:
        result = scan.add_network_check(
            device_result,
            capture_outcome.capture_path,
            capture_outcome.completed_full_period,
            capture_outcome.start_time,
            capture_outcome.end_time,
        )
    return scan.format_report(result), scan.exit_status_for(result), result


def write_report(report_text: str, captures_directory: Path, start_time: datetime) -> Path:
    """Write the report to captures/report-<start time>.md and return the path."""
    require_type("report_text", report_text, str)
    require_type("captures_directory", captures_directory, Path)
    require_type("start_time", start_time, datetime)
    report_path = captures_directory / f"report-{start_time.strftime(capture.CAPTURE_FILE_TIME_FORMAT)}.md"
    try:
        with open(report_path, "x") as report_file:
            report_file.write(report_text)
    except OSError as error:
        raise RunError(f"cannot write the report file {report_path}: {error}") from error
    return report_path


def scan_data_value(value: object) -> str | list[object]:
    """Return the JSON form of a value of the scan result that json does not know."""
    if isinstance(value, frozenset):
        return sorted(value)
    if isinstance(value, Enum):
        return value.name
    if isinstance(value, datetime):
        return value.isoformat()
    if isinstance(value, Path):
        return str(value)
    raise TypeError(f"cannot write a {type(value).__name__} to the scan data: {value!r}")


def write_scan_data(result: scan.ScanResult, captures_directory: Path, start_time: datetime) -> Path:
    """Write the full result as JSON to captures/scan-data-<start time>.json and return the path.

    This is all that a report is made from, so read_scan_data can give the report again. json escapes every control
    character, so the strings of the device are safe in the file.
    """
    require_type("result", result, scan.ScanResult)
    require_type("captures_directory", captures_directory, Path)
    require_type("start_time", start_time, datetime)
    data_path = captures_directory / f"scan-data-{start_time.strftime(capture.CAPTURE_FILE_TIME_FORMAT)}.json"
    try:
        with open(data_path, "x") as data_file:
            json.dump(dataclasses.asdict(result), data_file, default=scan_data_value, indent=1)
    except OSError as error:
        raise RunError(f"cannot write the scan data file {data_path}: {error}") from error
    return data_path


def scan_data_object(expected_type: Any, value: object, where: str) -> Any:
    """Return a value that json read as an object of expected_type. A value of another shape is a ValueError.

    This is the reverse of dataclasses.asdict with scan_data_value. where names the value in the error.
    """
    origin = typing.get_origin(expected_type)
    arguments = typing.get_args(expected_type)
    if origin in (types.UnionType, typing.Union):
        if value is None and type(None) in arguments:
            return None
        (inner_type,) = [argument for argument in arguments if argument is not type(None)]
        return scan_data_object(inner_type, value, where)
    if origin in (tuple, frozenset):
        if not isinstance(value, list):
            raise ValueError(f"{where}: expected a list, got {type(value).__name__}")
        if origin is tuple and not (len(arguments) == 2 and arguments[1] is Ellipsis):
            if len(value) != len(arguments):
                raise ValueError(f"{where}: expected {len(arguments)} items, got {len(value)}")
            return tuple(
                scan_data_object(item_type, item, f"{where}[{index}]")
                for index, (item_type, item) in enumerate(zip(arguments, value, strict=True))
            )
        return origin(scan_data_object(arguments[0], item, f"{where}[{index}]") for index, item in enumerate(value))
    if dataclasses.is_dataclass(expected_type):
        field_types = typing.get_type_hints(expected_type)
        if not isinstance(value, dict) or set(value) != set(field_types):
            raise ValueError(f"{where}: expected an object with the fields {', '.join(sorted(field_types))}")
        return expected_type(
            **{
                name: scan_data_object(field_type, value[name], f"{where}.{name}")
                for name, field_type in field_types.items()
            }
        )
    if issubclass(expected_type, Enum):
        if not isinstance(value, str) or value not in expected_type.__members__:
            raise ValueError(f"{where}: expected one of {', '.join(expected_type.__members__)}")
        return expected_type[value]
    if expected_type in (datetime, Path):
        if not isinstance(value, str):
            raise ValueError(f"{where}: expected a string, got {type(value).__name__}")
        try:
            return datetime.fromisoformat(value) if expected_type is datetime else Path(value)
        except ValueError as error:
            raise ValueError(f"{where}: {error}") from error
    # type() and not isinstance(), because json gives a bool where an int is expected, and bool is an int.
    if type(value) is not expected_type:
        raise ValueError(f"{where}: expected {expected_type.__name__}, got {type(value).__name__}")
    return value


def read_scan_data(data_path: Path) -> scan.ScanResult:
    """Read a scan data file that write_scan_data wrote, and return its result."""
    require_type("data_path", data_path, Path)
    try:
        with open(data_path) as data_file:
            data = json.load(data_file)
    except (OSError, ValueError) as error:
        raise RunError(f"cannot read the scan data file {data_path}: {error}") from error
    try:
        return scan_data_object(scan.ScanResult, data, "result")
    except ValueError as error:
        raise RunError(f"the scan data file {data_path} is not valid at {error}") from error


def run_report_from(data_path: Path) -> int:
    """Print the report of a saved scan data file and return its exit status. Nothing is isolated or scanned."""
    result = read_scan_data(data_path)
    print(scan.format_report(result))
    return scan.exit_status_for(result)


def write_unreadable_paths(problems: tuple[str, ...], captures_directory: Path, start_time: datetime) -> Path | None:
    """Write the sweep lines of the paths that need root to captures/unreadable-paths-<start time>.txt.

    Return the path, or None when there is no line to write. The lines come from the device, so they are escaped.
    """
    if not isinstance(problems, tuple) or not all(isinstance(problem, str) for problem in problems):
        raise TypeError(f"problems must be a tuple of str, got {type(problems).__name__}: {problems!r}")
    require_type("captures_directory", captures_directory, Path)
    require_type("start_time", start_time, datetime)
    if not problems:
        return None
    list_path = captures_directory / f"unreadable-paths-{start_time.strftime(capture.CAPTURE_FILE_TIME_FORMAT)}.txt"
    try:
        with open(list_path, "x") as list_file:
            list_file.writelines(f"{scan.escape_text(problem)}\n" for problem in problems)
    except OSError as error:
        raise RunError(f"cannot write the file of unreadable paths {list_path}: {error}") from error
    return list_path


def firewall_warning_lines(log_path: Path) -> list[str]:
    """Return the lines of the script log that tell that firewall rules were missing and were restored."""
    require_type("log_path", log_path, Path)
    try:
        log_text = log_path.read_text(errors="replace")
    except OSError as error:
        raise RunError(f"cannot read the quarantine log file {log_path}: {error}") from error
    return [line for line in log_text.splitlines() if line.startswith(FIREWALL_WARNING_PREFIX)]


def close_quarantine_input(process: subprocess.Popen) -> None:
    """Close the writing end of the pipe on the standard input of the script. This is what ends the quarantine."""
    require_type("process", process, subprocess.Popen)
    if process.stdin is None:
        raise RunError("the quarantine script was started without an input pipe, so it cannot be told to end")
    try:
        process.stdin.close()
    except OSError as error:
        raise RunError(f"cannot close the input pipe of the quarantine script: {error}") from error


def wait_for_quarantine_to_end(process: subprocess.Popen) -> int:
    """Wait for the root script and return its status. A Ctrl-C here only means: keep waiting, the script got it too.

    After QUARANTINE_END_TIMEOUT_SECONDS it warns and keeps waiting. Returning would leave the root script running
    after this program ended, and Ctrl-C would no longer reach it.
    """
    require_type("process", process, subprocess.Popen)
    while True:
        try:
            return process.wait(timeout=QUARANTINE_END_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            print(
                f"error: the quarantine did not end within {QUARANTINE_END_TIMEOUT_SECONDS:.0f} seconds after its "
                "input was closed, so the box may still be connected to an open port. The program keeps waiting. "
                f"Press Ctrl-C in this terminal, or run 'sudo kill {process.pid}' in another terminal, then check "
                "the state of the port.",
                file=sys.stderr,
            )
        except KeyboardInterrupt:
            print("\nWaiting for the quarantine script to finish its clean-up.")


def end_quarantine(process: subprocess.Popen) -> int:
    """Close the pipe once and wait for the script. Return its exit status."""
    require_type("process", process, subprocess.Popen)
    try:
        print("Ending the quarantine: the input of the script is closed. Waiting for its clean-up.")
        close_quarantine_input(process)
    except RunError as error:
        print(f"error: {error}", file=sys.stderr)
    except KeyboardInterrupt:
        # The script got the same signal and cleans up. What counts now is to wait for it.
        pass
    return wait_for_quarantine_to_end(process)


def print_late_firewall_warnings(log_path: Path, printed_count: int) -> None:
    """Print the firewall warnings that the script wrote after the first ones were printed, once it has ended."""
    require_type("log_path", log_path, Path)
    require_type("printed_count", printed_count, int)
    try:
        warning_lines = firewall_warning_lines(log_path)
    except RunError as error:
        print(f"error: {error}", file=sys.stderr)
        return
    for warning_line in warning_lines[printed_count:]:
        print(warning_line)


def stop_device_thread(device_thread: threading.Thread, abort_signal: threading.Event) -> None:
    """Set the abort signal and wait for the device thread at most DEVICE_THREAD_ABORT_WAIT_SECONDS.

    A thread that does not end in that time is said, and the program goes on: the thread is a daemon thread and one adb
    command in progress cannot be interrupted. A Ctrl-C during the wait is said and ends the wait, so the quarantine can
    still be ended.
    """
    # Duck-typed: the tests replace threading.Thread, so isinstance against it is not possible there.
    if not callable(getattr(device_thread, "join", None)) or not callable(getattr(device_thread, "is_alive", None)):
        raise TypeError(f"device_thread must be a thread, received {type(device_thread).__name__}: {device_thread!r}")
    require_type("abort_signal", abort_signal, threading.Event)
    abort_signal.set()
    try:
        device_thread.join(timeout=DEVICE_THREAD_ABORT_WAIT_SECONDS)
    except KeyboardInterrupt:
        print("\nInterrupted again: the program does not wait longer for the device checks.", file=sys.stderr)
        return
    if device_thread.is_alive():
        print(
            f"The device checks did not stop within {DEVICE_THREAD_ABORT_WAIT_SECONDS:.0f} seconds. One adb command is "
            "still running and cannot be interrupted. The program continues.",
            file=sys.stderr,
        )


def report_device_outcome_after_error(outcome: DeviceCheckOutcome) -> None:
    """Say what the device thread found or why it did not finish, when the run stopped on an error of its own."""
    require_type("outcome", outcome, DeviceCheckOutcome)
    if outcome.result is not None:
        for finding in outcome.result.findings:
            print(f"Device finding: {finding.location}: {finding.description}", file=sys.stderr)
        print(f"The device checks ended with {len(outcome.result.findings)} findings.", file=sys.stderr)
    elif outcome.failure is not None:
        if isinstance(outcome.failure, scan.ScanAbortedError):
            for finding in outcome.failure.findings:
                print(f"Device finding: {finding.location}: {finding.description}", file=sys.stderr)
        print(f"The device checks did not finish: {outcome.failure}", file=sys.stderr)
    else:
        print("The device checks did not finish.", file=sys.stderr)


def run_with_quarantine(
    process: subprocess.Popen,
    indicators: Indicators,
    interface_name: str,
    period_hours: int,
    log_path: Path,
    start_time: datetime,
) -> int:
    """Capture and check while the quarantine runs, then end the quarantine. Return the exit status.

    The pipe is closed and the script is waited for on every path: the normal end, an error of this program and Ctrl-C.
    """
    require_type("process", process, subprocess.Popen)
    require_type("log_path", log_path, Path)
    require_type("start_time", start_time, datetime)
    outcome = DeviceCheckOutcome()
    stop_waiting = threading.Event()
    capture_started = threading.Event()
    abort_signal = threading.Event()
    report_status = None
    report_path = None
    failed = False
    interrupted = False
    capture_failed = False
    script_ended_early = False
    printed_warning_count = 0
    device_thread = None
    try:
        try:
            wait_for_log_line(process, log_path, LINK_WAIT_MARKER)
            device_thread = threading.Thread(
                target=check_device,
                args=(
                    process,
                    log_path,
                    indicators,
                    period_hours,
                    stop_waiting,
                    outcome,
                    capture_started,
                    abort_signal,
                ),
                daemon=True,
            )
            device_thread.start()
            try:
                capture_outcome = capture.capture_traffic(
                    interface_name,
                    CAPTURES_DIRECTORY,
                    CAPTURE_BAR_POSITION,
                    period_hours,
                    on_started=capture_started.set,
                )
            except capture.CaptureError as error:
                capture_failed = True
                capture_outcome = error
                outcome.capture_failure = error
                print(f"error: the capture failed: {error}", file=sys.stderr)
            stop_waiting.set()
            if capture_failed:
                # The period ended early, so the scan is aborted, not awaited. One adb command may still run on.
                stop_device_thread(device_thread, abort_signal)
                if device_thread.is_alive():
                    device_result = unchecked_device_result(
                        outcome.address,
                        indicators,
                        scan.ScanAbortedError("the device checks were aborted because the capture failed"),
                    )
                else:
                    device_result = device_result_from(outcome, indicators)
            else:
                # A scan that already runs when the period ends may finish. A thread that waits for the box gives up.
                device_thread.join()
                device_result = device_result_from(outcome, indicators)
            script_ended_early = process.poll() is not None
            if script_ended_early:
                print(
                    f"The quarantine script ended before the end of the run. The end of {log_path}:\n"
                    f"{tail_of_file(log_path, LOG_TAIL_LINE_COUNT)}",
                    file=sys.stderr,
                )
                if isinstance(capture_outcome, capture.CaptureResult):
                    # The port was not isolated for the whole capture, so the network check is only partial.
                    capture_outcome = dataclasses.replace(capture_outcome, completed_full_period=False)
            report_text, report_status, full_result = build_report(device_result, capture_outcome)
            try:
                report_path = write_report(report_text, CAPTURES_DIRECTORY, start_time)
            finally:
                print(report_text)
            print(f"The report is also in {report_path}.")
            unreadable_paths_path = write_unreadable_paths(
                device_result.unreadable_sweep_problems, CAPTURES_DIRECTORY, start_time
            )
            if unreadable_paths_path is not None:
                print(f"The paths that the sweep could not read without root are in {unreadable_paths_path}.")
            scan_data_path = write_scan_data(full_result, CAPTURES_DIRECTORY, start_time)
            print(f"The data of the report is in {scan_data_path}. --report-from makes the report from it again.")
            for warning_line in firewall_warning_lines(log_path):
                print(warning_line)
                printed_warning_count += 1
        except KeyboardInterrupt:
            interrupted = True
            print("\nInterrupted.")
            if report_status is None:
                print(
                    f"No report was made. The captures are in {CAPTURES_DIRECTORY}. To check a capture, run: "
                    f"{CAPTURE_CHECK_HINT}"
                )
            elif report_path is None:
                print("The report was not saved to a file.")
        except Exception as error:
            failed = True
            print(f"error: {error}", file=sys.stderr)
            print("The run stops. The program ends the quarantine now.", file=sys.stderr)
            stop_waiting.set()
            if device_thread is not None:
                stop_device_thread(device_thread, abort_signal)
                report_device_outcome_after_error(outcome)
    finally:
        stop_waiting.set()
        # Ctrl-C, or another way out that the handlers did not stop the thread on, aborts the scan before the end.
        if device_thread is not None and device_thread.is_alive() and not abort_signal.is_set():
            stop_device_thread(device_thread, abort_signal)
        script_status = end_quarantine(process)
    if report_status is not None:
        print_late_firewall_warnings(log_path, printed_warning_count)
    if report_status is None or failed or capture_failed or script_ended_early:
        return EXIT_STATUS_ERROR
    if not interrupted and script_status != 0:
        print(
            f"error: the quarantine script ended with status {script_status}. The end of {log_path}:\n"
            f"{tail_of_file(log_path, LOG_TAIL_LINE_COUNT)}",
            file=sys.stderr,
        )
        return EXIT_STATUS_ERROR
    return report_status


def run_partial_check(device_address: str | None, capture_file: Path | None) -> int:
    """Run only the named parts, print the report and return its exit status. Nothing is isolated or captured.

    A part that was not named is recorded as an item that was not checked. No report file is written.
    """
    require_type("device_address", device_address, (str, type(None)))
    require_type("capture_file", capture_file, (Path, type(None)))
    if device_address is None and capture_file is None:
        raise ValueError("a partial check needs a device address or a capture file")
    indicators = load_indicators()
    if device_address is not None:
        try:
            result = scan.scan_device(device_address, indicators, DEVICE_ONLY_BAR_POSITION)
        except Exception as error:
            # The capture file is still checked, as in the full run.
            print(f"error: the device checks failed: {scan.escape_text(str(error))}", file=sys.stderr)
            result = dataclasses.replace(unchecked_device_result(None, indicators, error), device_serial=device_address)
    else:
        no_device = unchecked_device_result(None, indicators, BoxWaitStoppedError(NO_DEVICE_ITEM.cause))
        result = dataclasses.replace(no_device, unchecked_items=(NO_DEVICE_ITEM,))
    if capture_file is not None:
        result = scan.add_network_check(result, capture_file)
    else:
        result = dataclasses.replace(result, unchecked_items=(*result.unchecked_items, NO_CAPTURE_ITEM))
    print(scan.format_report(result))
    return scan.exit_status_for(result)


def run_command(
    interface_name: str | None, period_hours: int, device_address: str | None, capture_file: Path | None
) -> int:
    """Run the full check, or only the named parts. Return the exit status."""
    require_type("interface_name", interface_name, (str, type(None)))
    require_type("period_hours", period_hours, int)
    require_type("device_address", device_address, (str, type(None)))
    require_type("capture_file", capture_file, (Path, type(None)))
    if device_address is not None or capture_file is not None:
        return run_partial_check(device_address, capture_file)
    port_name = choose_port(list_ethernet_ports(SYSFS_NETWORK_DIRECTORY), interface_name, input, sys.stdin.isatty())
    indicators = load_indicators()
    authenticate_sudo()
    start_time = capture.current_time()
    log_path = CAPTURES_DIRECTORY / f"quarantine-{start_time.strftime(capture.CAPTURE_FILE_TIME_FORMAT)}.log"
    process = start_quarantine(port_name, log_path)
    return run_with_quarantine(process, indicators, port_name, period_hours, log_path, start_time)


def print_error(error: Exception) -> None:
    """Print an error of the program on the standard error."""
    # The text may come from the hostile box, so control characters are made visible.
    print(f"error: {scan.escape_text(str(error))}", file=sys.stderr)


def print_version(requested: bool) -> None:
    """Print the program name and version, then exit with status 0, when --version was given."""
    if requested:
        typer.echo(f"{DISTRIBUTION_NAME} {version(DISTRIBUTION_NAME)}")
        raise typer.Exit()


application = typer.Typer(
    add_completion=False,
    pretty_exceptions_enable=False,
    context_settings={"help_option_names": ["-h", "--help"]},
)


@application.command(help=COMMAND_DESCRIPTION)
def run_from_command_line(
    context: typer.Context,
    interface: Annotated[
        str | None, typer.Option(metavar="NAME", help="The Ethernet port for the box. Without it the program asks.")
    ] = None,
    hours: Annotated[
        int | None,
        typer.Option(
            metavar="N",
            parser=parse_hours,
            help=f"Hours of capture, at least {capture.MINIMUM_PERIOD_HOURS}, default {capture.DEFAULT_PERIOD_HOURS}.",
        ),
    ] = None,
    device: Annotated[
        str | None,
        typer.Option(
            "--only-device-checks",
            metavar="HOST:PORT",
            parser=parse_device_address,
            help="Run only the device checks, on a box that is already reachable. No quarantine and no capture.",
        ),
    ] = None,
    capture_file: Annotated[
        Path | None,
        typer.Option(
            "--only-network-check",
            metavar="PATH",
            help="Run only the network check, on a saved capture file as tcpdump wrote it.",
        ),
    ] = None,
    report_from: Annotated[
        Path | None,
        typer.Option(
            "--report-from",
            metavar="PATH",
            help="Print the report again from a scan-data file of an earlier full run. Nothing else runs.",
        ),
    ] = None,
    version_requested: Annotated[
        bool, typer.Option("--version", callback=print_version, is_eager=True, help="Show the version and exit.")
    ] = False,
) -> int:
    """Check the options, then run the command. Every error of the program is printed and gives exit status 2."""
    is_partial_run = device is not None or capture_file is not None
    if is_partial_run and (interface is not None or hours is not None):
        context.fail(
            "--interface and --hours apply to the full run, so not with --only-device-checks or --only-network-check"
        )
    if report_from is not None and (is_partial_run or interface is not None or hours is not None):
        context.fail("--report-from only prints a saved report, so not with any other option")
    period_hours = capture.DEFAULT_PERIOD_HOURS if hours is None else hours
    # typer turns KeyboardInterrupt into exit status 130 and an EOFError into 1, so both are handled here.
    try:
        if report_from is not None:
            return run_report_from(report_from)
        return run_command(interface, period_hours, device, capture_file)
    except KeyboardInterrupt:
        print("\nInterrupted.", file=sys.stderr)
        return EXIT_STATUS_ERROR
    except Exception as error:
        print_error(error)
        return EXIT_STATUS_ERROR


def main(arguments: list[str] | None = None) -> None:
    """Run the command and exit. A usage error, or any other exception, is a clear error and exit status 2.

    standalone_mode is off: typer then returns the status of the command and raises its errors, so the exit status is
    always chosen here. In standalone mode typer exits with 1 on some of them, and 1 means a finding.
    """
    try:
        status = application(
            args=sys.argv[1:] if arguments is None else arguments, prog_name=DISTRIBUTION_NAME, standalone_mode=False
        )
    except ClickException as error:
        error.show()
        status = EXIT_STATUS_ERROR
    except typer.Abort:
        print("\nAborted.", file=sys.stderr)
        status = EXIT_STATUS_ERROR
    except SystemExit as error:
        # typer exits with 1 on a broken pipe, and 1 means a finding. A finding is returned, never raised.
        status = error.code if error.code in (None, 0) else EXIT_STATUS_ERROR
    except Exception as error:
        print_error(error)
        status = EXIT_STATUS_ERROR
    if status == TYPER_INTERRUPT_STATUS:
        print("\nInterrupted.", file=sys.stderr)
        status = EXIT_STATUS_ERROR
    sys.exit(status)


if __name__ == "__main__":
    main()
