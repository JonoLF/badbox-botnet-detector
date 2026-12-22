import re
import subprocess
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import IO

from tqdm import tqdm

SECONDS_PER_HOUR = 3600
MINIMUM_PERIOD_HOURS = 2
DEFAULT_PERIOD_HOURS = 2
PROGRESS_INTERVAL_SECONDS = 1.0
# timeout exits with this status when it had to end the command at the end of the period, which is the success case.
TIMEOUT_PERIOD_ENDED_STATUS = 124
# The longest name Linux accepts is 15 characters. The name goes on a root command line, so the shape is strict.
INTERFACE_NAME_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,14}")
CAPTURE_FILE_NAME_PREFIX = "capture-"
CAPTURE_FILE_NAME_SUFFIX = ".log"
CAPTURE_FILE_TIME_FORMAT = "%Y-%m-%dT%H-%M-%S"
# network.py parses this output format, so neither the options nor the filter may change.
TCPDUMP_FILTER = "ip and (udp or (tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn))"


class CaptureError(RuntimeError):
    """Raised when the capture cannot start, cannot write its file or tcpdump fails."""


@dataclass(frozen=True)
class CaptureResult:
    capture_path: Path
    start_time: datetime
    end_time: datetime
    line_count: int
    completed_full_period: bool


@dataclass
class ReaderState:
    line_count: int = 0
    failure: BaseException | None = None


def current_time() -> datetime:
    return datetime.now().astimezone()


def validate_period_hours(period_hours: int) -> None:
    """Refuse a period that is not a whole number of hours of at least the minimum."""
    if isinstance(period_hours, bool) or not isinstance(period_hours, int):
        raise TypeError(f"period_hours must be an int, received {type(period_hours).__name__}: {period_hours!r}")
    if period_hours < MINIMUM_PERIOD_HOURS:
        raise ValueError(f"period_hours must be at least {MINIMUM_PERIOD_HOURS}, received {period_hours!r}")


def validate_interface_name(interface_name: str) -> None:
    """Refuse anything that is not a plain network interface name, because it goes on a root command line."""
    if not isinstance(interface_name, str):
        raise TypeError(f"interface_name must be a str, received {type(interface_name).__name__}: {interface_name!r}")
    if INTERFACE_NAME_PATTERN.fullmatch(interface_name) is None:
        raise ValueError(
            "interface_name must be a plain interface name of 1 to 15 letters, digits, '_', '.' or '-' "
            f"that starts with a letter or digit, received {interface_name!r}"
        )


def validate_bar_position(bar_position: int) -> None:
    """Refuse a progress bar position that is not a non-negative int."""
    if isinstance(bar_position, bool) or not isinstance(bar_position, int):
        raise TypeError(f"bar_position must be an int, received {type(bar_position).__name__}: {bar_position!r}")
    if bar_position < 0:
        raise ValueError(f"bar_position must not be negative, received {bar_position!r}")


def build_tcpdump_command(interface_name: str, period_hours: int) -> list[str]:
    """Return the argument list that runs tcpdump as root for exactly the period."""
    validate_interface_name(interface_name)
    validate_period_hours(period_hours)
    return [
        "sudo",
        "timeout",
        # Without this, timeout leaves the process group of the terminal and Ctrl-C does not reach tcpdump.
        "--foreground",
        "--signal=INT",
        str(period_hours * SECONDS_PER_HOUR),
        "tcpdump",
        "-i",
        interface_name,
        "-n",
        "-l",
        "-tttt",
        "-Q",
        "in",
        TCPDUMP_FILTER,
    ]


def build_capture_path(capture_directory: Path, start_time: datetime) -> Path:
    """Return the sortable name of the capture file for a start time."""
    if not isinstance(capture_directory, Path):
        raise TypeError(
            f"capture_directory must be a pathlib.Path, received {type(capture_directory).__name__}: "
            f"{capture_directory!r}"
        )
    if not isinstance(start_time, datetime):
        raise TypeError(f"start_time must be a datetime, received {type(start_time).__name__}: {start_time!r}")
    file_name = CAPTURE_FILE_NAME_PREFIX + start_time.strftime(CAPTURE_FILE_TIME_FORMAT) + CAPTURE_FILE_NAME_SUFFIX
    return capture_directory / file_name


def open_new_capture_file(capture_path: Path) -> IO[str]:
    """Create the directory when missing and open a file that must not exist yet."""
    if not isinstance(capture_path, Path):
        raise TypeError(
            f"capture_path must be a pathlib.Path, received {type(capture_path).__name__}: {capture_path!r}"
        )
    try:
        capture_path.parent.mkdir(parents=True, exist_ok=True)
        return capture_path.open("x", encoding="utf-8")
    except FileExistsError as error:
        raise CaptureError(f"Refusing to overwrite the existing capture file {capture_path}") from error
    except OSError as error:
        raise CaptureError(f"Could not create the capture file {capture_path}: {error}") from error


def copy_lines(source: IO[str], destination: IO[str], state: ReaderState) -> None:
    """Write each line to the file as it arrives and count it; a failure is kept in the state for the main thread."""
    try:
        for line in source:
            destination.write(line)
            destination.flush()
            state.line_count += 1
    except BaseException as error:  # noqa: BLE001 - handed to the main thread, which raises it
        state.failure = error
    finally:
        # Closing the pipe lets tcpdump end on a broken pipe when the file can no longer be written.
        source.close()


def show_progress(
    progress_bar: tqdm, started_at: float, reader_thread: threading.Thread, state: ReaderState, total_seconds: int
) -> None:
    """Advance the bar with time, not only when a line arrives, until the reader has seen the end of the output."""
    while reader_thread.is_alive():
        reader_thread.join(PROGRESS_INTERVAL_SECONDS)
        elapsed_seconds = min(int(time.monotonic() - started_at), total_seconds)
        progress_bar.update(elapsed_seconds - progress_bar.n)
        progress_bar.set_postfix(lines=state.line_count)


def capture_traffic(
    interface_name: str,
    capture_directory: Path,
    bar_position: int,
    period_hours: int = DEFAULT_PERIOD_HOURS,
    on_started: Callable[[], None] | None = None,
) -> CaptureResult:
    """Capture the traffic of the interface into a new file for the period and return what was captured.

    on_started is called once, after tcpdump has started and the reader thread runs. An exception of the callback ends
    the capture like any other error: tcpdump is collected first.

    KeyboardInterrupt and every other error reach the caller after tcpdump is collected, the file is closed and kept,
    and the bar is closed.
    """
    command = build_tcpdump_command(interface_name, period_hours)
    validate_bar_position(bar_position)
    if on_started is not None and not callable(on_started):
        raise TypeError(f"on_started must be callable or None, received {type(on_started).__name__}: {on_started!r}")
    start_time = current_time()
    capture_path = build_capture_path(capture_directory, start_time)
    total_seconds = period_hours * SECONDS_PER_HOUR

    capture_file = open_new_capture_file(capture_path)
    progress_bar = None
    process = None
    reader_thread = None
    state = ReaderState()
    try:
        progress_bar = tqdm(total=total_seconds, position=bar_position, desc="Traffic capture", unit="s")
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                shell=False,
                text=True,
                encoding="utf-8",
                errors="replace",
            )
        except OSError as error:
            raise CaptureError(f"Could not run '{' '.join(command)}' ({type(error).__name__}: {error})") from error
        started_at = time.monotonic()
        reader_thread = threading.Thread(target=copy_lines, args=(process.stdout, capture_file, state), daemon=True)
        reader_thread.start()
        if on_started is not None:
            on_started()
        show_progress(progress_bar, started_at, reader_thread, state, total_seconds)
        error_text = process.stderr.read() if process.stderr is not None else ""
        return_status = process.wait()
        if return_status == TIMEOUT_PERIOD_ENDED_STATUS:
            progress_bar.update(total_seconds - progress_bar.n)
    finally:
        # Ctrl-C cannot signal the root tcpdump from here, so the process is waited for until timeout ends it.
        try:
            if process is not None:
                process.wait()
            if reader_thread is not None:
                reader_thread.join()
        finally:
            capture_file.close()
            if progress_bar is not None:
                progress_bar.close()

    if state.failure is not None:
        raise CaptureError(f"Could not write the capture file {capture_path}: {state.failure}") from state.failure
    completed_full_period = return_status == TIMEOUT_PERIOD_ENDED_STATUS
    if return_status not in (0, TIMEOUT_PERIOD_ENDED_STATUS):
        raise CaptureError(
            f"'{' '.join(command)}' failed with exit status {return_status}: {error_text.strip()!r}; "
            f"{state.line_count} lines are kept in {capture_path}"
        )
    return CaptureResult(
        capture_path=capture_path,
        start_time=start_time,
        end_time=current_time(),
        line_count=state.line_count,
        completed_full_period=completed_full_period,
    )
