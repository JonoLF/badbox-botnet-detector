import re
import subprocess
from pathlib import Path

ADB_TIMEOUT_SECONDS = 60
PULL_TIMEOUT_SECONDS = 600
SWEEP_TIMEOUT_SECONDS = 1800
SWEEP_DIRECTORIES = ("/system", "/system_ext", "/vendor", "/product", "/odm", "/data/local/tmp")
SERIAL_PATTERN = re.compile(r"[A-Za-z0-9][A-Za-z0-9.-]*:([0-9]{1,5})")
PACKAGE_NAME_PATTERN = re.compile(r"[A-Za-z0-9_]+(\.[A-Za-z0-9_]+)*")
# adb prints its own failures on stderr with one of these prefixes, unlike the commands it runs on the device.
ADB_FAILURE_PREFIXES = ("error:", "adb:")
# A hostile device could list endless paths for one package, and every path costs a pull.
MAX_APK_PATHS_PER_PACKAGE = 64
# After this many 'pm path' failures in a row, adb is asked whether the device is still there.
CONSECUTIVE_FAILURES_BEFORE_DEVICE_CHECK = 3


class AdbError(RuntimeError):
    """Raised when adb cannot be run or reports that the device is not usable."""


class AdbUnauthorisedError(AdbError):
    """Raised when the device waits for the user to accept the debugging prompt."""


def run_adb_command(
    serial: str | None, arguments: list[str], timeout_seconds: float
) -> subprocess.CompletedProcess[bytes]:
    """Run adb once and return its result; a non-zero exit status is for the caller to interpret."""
    if serial is not None:
        if not isinstance(serial, str):
            raise TypeError(
                f"serial must be a str of the form 'host:port' or None, received {type(serial).__name__}: {serial!r}"
            )
        serial_match = SERIAL_PATTERN.fullmatch(serial)
        if serial_match is None or not 1 <= int(serial_match.group(1)) <= 65535:
            raise ValueError(
                f"serial must be a non-empty 'host:port' string such as '192.168.77.14:5555', received {serial!r}"
            )
    if not isinstance(arguments, list):
        raise TypeError(f"arguments must be a list of str, received {type(arguments).__name__}: {arguments!r}")
    if not all(isinstance(argument, str) for argument in arguments):
        raise TypeError(f"arguments must be a list in which every element is a str, received {arguments!r}")
    if len(arguments) == 0:
        raise ValueError("arguments must contain at least one adb argument, received an empty list")
    for argument in arguments:
        if "\x00" in argument:
            raise ValueError(f"arguments must not contain a NUL (U+0000) character, received {argument!r}")
    if isinstance(timeout_seconds, bool) or not isinstance(timeout_seconds, int | float):
        raise TypeError(
            f"timeout_seconds must be an int or float, received {type(timeout_seconds).__name__}: {timeout_seconds!r}"
        )
    if not timeout_seconds > 0:
        raise ValueError(f"timeout_seconds must be greater than zero, received {timeout_seconds!r}")

    serial_arguments = [] if serial is None else ["-s", serial]
    command = ["adb", *serial_arguments, *arguments]
    command_text = " ".join(command)
    try:
        # stdin is closed so that adb can never wait on the terminal of the person running this tool.
        return subprocess.run(
            command,
            capture_output=True,
            shell=False,
            check=False,
            stdin=subprocess.DEVNULL,
            timeout=timeout_seconds,
        )
    except FileNotFoundError as error:
        raise AdbError(f"adb is not installed or not on PATH, so it could not run '{command_text}'") from error
    except subprocess.TimeoutExpired as error:
        raise AdbError(f"adb timed out after {timeout_seconds} seconds running '{command_text}'") from error
    except OSError as error:
        raise AdbError(f"Could not run adb ({type(error).__name__}: {error}) running '{command_text}'") from error


def connect_device(serial: str) -> None:
    """Connect to the device and confirm that it is authorised."""
    if not isinstance(serial, str):
        raise TypeError(f"serial must be a str of the form 'host:port', received {type(serial).__name__}: {serial!r}")
    serial_match = SERIAL_PATTERN.fullmatch(serial)
    if serial_match is None or not 1 <= int(serial_match.group(1)) <= 65535:
        raise ValueError(
            f"serial must be a non-empty 'host:port' string such as '192.168.77.14:5555', received {serial!r}"
        )

    try:
        connect_result = run_adb_command(None, ["connect", serial], ADB_TIMEOUT_SECONDS)
    except AdbError as error:
        raise AdbError(f"Could not run 'adb connect {serial}': {error}") from error
    connect_stdout = connect_result.stdout.decode("utf-8", errors="replace")
    connect_output = connect_stdout + connect_result.stderr.decode("utf-8", errors="replace")
    if connect_result.returncode != 0:
        raise AdbError(
            f"'adb connect {serial}' failed with exit status {connect_result.returncode}: {connect_output!r}"
        )
    # adb connect exits 0 even when it fails, so only its output says whether it worked.
    connect_lines = [line.strip() for line in connect_output.splitlines()]
    if any(line.startswith("failed to authenticate") for line in connect_lines):
        raise AdbUnauthorisedError(
            f"'adb connect {serial}' failed to authenticate: accept the debugging prompt on the television, "
            f"then try again. adb said: {connect_output!r}"
        )
    if not any(line.startswith(("connected to", "already connected to")) for line in connect_lines):
        raise AdbError(f"'adb connect {serial}' did not report that it connected. adb said: {connect_output!r}")

    try:
        state_result = run_adb_command(serial, ["get-state"], ADB_TIMEOUT_SECONDS)
    except AdbError as error:
        raise AdbError(f"Could not run 'adb -s {serial} get-state': {error}") from error
    state_stdout = state_result.stdout.decode("utf-8", errors="replace")
    state_output = state_stdout + state_result.stderr.decode("utf-8", errors="replace")
    if state_result.returncode == 0 and state_stdout.strip() == "device":
        return
    if "unauthorized" in state_output.lower():
        raise AdbUnauthorisedError(
            f"Device {serial} is unauthorised: accept the debugging prompt on the television, then try again."
        )
    if "offline" in state_output.lower():
        raise AdbError(f"Device {serial} is offline: reconnect it (or restart the television) and try again.")
    raise AdbError(
        f"'adb -s {serial} get-state' did not report a usable device (expected 'device', "
        f"exit status {state_result.returncode}): {state_output!r}"
    )


def read_device_property(serial: str, property_name: str) -> str:
    """Return the value of an Android system property, or an empty string when it is unset."""
    if not isinstance(serial, str):
        raise TypeError(f"serial must be a str of the form 'host:port', received {type(serial).__name__}: {serial!r}")
    serial_match = SERIAL_PATTERN.fullmatch(serial)
    if serial_match is None or not 1 <= int(serial_match.group(1)) <= 65535:
        raise ValueError(
            f"serial must be a non-empty 'host:port' string such as '192.168.77.14:5555', received {serial!r}"
        )
    if not isinstance(property_name, str):
        raise TypeError(f"property_name must be a str, received {type(property_name).__name__}: {property_name!r}")
    # The name is run by a shell on the device, so it must not be able to carry shell syntax.
    if re.fullmatch(r"[A-Za-z0-9_.]+", property_name) is None:
        raise ValueError(
            f"property_name must contain only letters, digits, underscores and dots, received {property_name!r}"
        )

    try:
        result = run_adb_command(serial, ["shell", "getprop", property_name], ADB_TIMEOUT_SECONDS)
    except AdbError as error:
        raise AdbError(f"Could not read property {property_name} from device {serial}: {error}") from error
    if result.returncode != 0:
        raise AdbError(
            f"'adb shell getprop {property_name}' on device {serial} failed with exit status {result.returncode}: "
            f"{result.stderr.decode('utf-8', errors='replace')!r}"
        )
    return result.stdout.decode("utf-8", errors="replace").strip()


def list_package_base_paths(serial: str) -> dict[str, str]:
    """Return every package name (including uninstalled-for-user ones) mapped to its base APK path, in device order.

    'pm list packages -f -u' is used because, unlike 'pm path', it prints the path of a package that is uninstalled for
    the user or installed for another user. The path is not checked here, only the name.
    """
    if not isinstance(serial, str):
        raise TypeError(f"serial must be a str of the form 'host:port', received {type(serial).__name__}: {serial!r}")
    serial_match = SERIAL_PATTERN.fullmatch(serial)
    if serial_match is None or not 1 <= int(serial_match.group(1)) <= 65535:
        raise ValueError(
            f"serial must be a non-empty 'host:port' string such as '192.168.77.14:5555', received {serial!r}"
        )

    try:
        result = run_adb_command(serial, ["shell", "pm", "list", "packages", "-f", "-u"], ADB_TIMEOUT_SECONDS)
    except AdbError as error:
        raise AdbError(f"Could not list packages with 'pm list packages' on device {serial}: {error}") from error
    if result.returncode != 0:
        raise AdbError(
            f"'adb shell pm list packages -f -u' on device {serial} failed with exit status {result.returncode}: "
            f"{result.stderr.decode('utf-8', errors='replace')!r}"
        )

    base_paths: dict[str, str] = {}
    for line in result.stdout.decode("utf-8", errors="replace").split("\n"):
        line = line.rstrip("\r")
        if line == "":
            continue
        # A path can contain '=' but a package name cannot, so the name is what follows the last '='.
        base_path, separator, package_name = line.removeprefix("package:").rpartition("=")
        if not line.startswith("package:") or separator == "":
            raise AdbError(f"Device {serial} returned a malformed package line from 'pm list packages': {line!r}")
        # The package name goes onto an adb command line, so a device must not be able to smuggle in syntax.
        if PACKAGE_NAME_PATTERN.fullmatch(package_name) is None:
            raise AdbError(
                f"Device {serial} returned a line with an invalid package name from 'pm list packages': {line!r}"
            )
        if package_name in base_paths:
            raise AdbError(f"Device {serial} listed package {package_name!r} twice in 'pm list packages': {line!r}")
        base_paths[package_name] = base_path
    if len(base_paths) == 0:
        raise AdbError(f"Device {serial} reported no packages from 'pm list packages -f -u'")
    return base_paths


def is_acceptable_apk_path(apk_path: str) -> bool:
    # A leading '/' also stops a device-supplied path from being read by adb as an option.
    return apk_path.startswith("/") and "\x00" not in apk_path


def read_package_apk_paths(serial: str, package_name: str) -> tuple[list[str], list[str]]:
    """Return (every APK path of one package, problems seen along the way), asking 'pm path'.

    The paths are the base APK and every split APK. A path that repeats is returned once. A package with no path, a
    failed 'pm path' and a bad line are problems and not errors, so that one package cannot stop the scan of the rest.
    An error of adb itself (it cannot run, times out, or reports the device unusable) is an AdbError.
    """
    if not isinstance(serial, str):
        raise TypeError(f"serial must be a str of the form 'host:port', received {type(serial).__name__}: {serial!r}")
    serial_match = SERIAL_PATTERN.fullmatch(serial)
    if serial_match is None or not 1 <= int(serial_match.group(1)) <= 65535:
        raise ValueError(
            f"serial must be a non-empty 'host:port' string such as '192.168.77.14:5555', received {serial!r}"
        )
    if not isinstance(package_name, str):
        raise TypeError(f"package_name must be a str, received {type(package_name).__name__}: {package_name!r}")
    # The name is run by a shell on the device, so it must not be able to carry shell syntax or an option.
    if PACKAGE_NAME_PATTERN.fullmatch(package_name) is None:
        raise ValueError(
            f"package_name must be dot-separated words of letters, digits and underscores, received {package_name!r}"
        )

    try:
        result = run_adb_command(serial, ["shell", "pm", "path", package_name], ADB_TIMEOUT_SECONDS)
    except AdbError as error:
        raise AdbError(f"Could not run 'pm path {package_name}' on device {serial}: {error}") from error
    standard_error = result.stderr.decode("utf-8", errors="replace")
    for line in standard_error.split("\n"):
        if line.startswith(ADB_FAILURE_PREFIXES):
            raise AdbError(
                f"adb itself failed running 'pm path {package_name}' on device {serial} "
                f"(exit status {result.returncode}): {line!r}"
            )

    apk_paths: list[str] = []
    seen_paths: set[str] = set()
    skipped_path_count = 0
    problems: list[str] = []
    for line in result.stdout.decode("utf-8", errors="replace").split("\n"):
        line = line.rstrip("\r")
        if line == "":
            continue
        apk_path = line.removeprefix("package:")
        if not line.startswith("package:") or not is_acceptable_apk_path(apk_path):
            problems.append(f"'pm path' printed a malformed line: {line!r}")
        elif apk_path not in seen_paths:
            seen_paths.add(apk_path)
            if len(apk_paths) < MAX_APK_PATHS_PER_PACKAGE:
                apk_paths.append(apk_path)
            else:
                skipped_path_count += 1
    if skipped_path_count > 0:
        problems.append(
            f"'pm path' printed {skipped_path_count} more APK paths than the limit of {MAX_APK_PATHS_PER_PACKAGE}; "
            "they were not checked"
        )
    if result.returncode != 0:
        problems.append(f"'pm path' failed with exit status {result.returncode}: {standard_error!r}")
    elif len(apk_paths) == 0 and len(problems) == 0:
        problems.append("'pm path' printed no APK path")
    return apk_paths, problems


def list_package_apk_paths(serial: str) -> tuple[dict[str, list[str]], list[tuple[str, str]]]:
    """Return (every package name mapped to all its APK paths, (package name, problem) pairs).

    Every installed package is a key. The base path comes from 'pm list packages -f -u', which also knows packages that
    'pm path' cannot resolve; 'pm path' (one call per package, one after the other) adds the split paths. A package
    whose 'pm path' fails keeps its base path and gets a problem. An error of the package list is an AdbError, as is a
    run of failures that ends with the device no longer usable.
    """
    base_paths = list_package_base_paths(serial)
    apk_paths_by_package: dict[str, list[str]] = {}
    package_problems: list[tuple[str, str]] = []
    consecutive_failure_count = 0
    for package_name, base_path in base_paths.items():
        apk_paths: list[str] = []
        problems: list[str] = []
        if is_acceptable_apk_path(base_path):
            apk_paths.append(base_path)
        else:
            problems.append(f"'pm list packages -f' printed a malformed APK path: {base_path!r}")
        try:
            listed_paths, listed_problems = read_package_apk_paths(serial, package_name)
        except AdbError as error:
            listed_paths, listed_problems = [], [str(error)]
            consecutive_failure_count += 1
            if consecutive_failure_count >= CONSECUTIVE_FAILURES_BEFORE_DEVICE_CHECK:
                connect_device(serial)
        else:
            consecutive_failure_count = 0
        apk_paths.extend(path for path in listed_paths if path not in apk_paths)
        apk_paths_by_package[package_name] = apk_paths
        package_problems.extend((package_name, problem) for problem in [*problems, *listed_problems])
    return apk_paths_by_package, package_problems


def pull_file(serial: str, device_path: str, host_path: Path) -> None:
    """Copy a file from the device to host_path."""
    if not isinstance(serial, str):
        raise TypeError(f"serial must be a str of the form 'host:port', received {type(serial).__name__}: {serial!r}")
    serial_match = SERIAL_PATTERN.fullmatch(serial)
    if serial_match is None or not 1 <= int(serial_match.group(1)) <= 65535:
        raise ValueError(
            f"serial must be a non-empty 'host:port' string such as '192.168.77.14:5555', received {serial!r}"
        )
    if not isinstance(device_path, str):
        raise TypeError(f"device_path must be a str, received {type(device_path).__name__}: {device_path!r}")
    # Requiring a leading '/' also stops a device-supplied path from being read by adb as an option.
    if not device_path.startswith("/"):
        raise ValueError(f"device_path must be an absolute path starting with '/', received {device_path!r}")
    # The path may come from the device, which controls the bytes it sends, so this is an AdbError and not a ValueError.
    if "\x00" in device_path:
        raise AdbError(f"Device {serial} supplied a path containing a NUL (U+0000) character: {device_path!r}")
    if not isinstance(host_path, Path):
        raise TypeError(f"host_path must be a pathlib.Path, received {type(host_path).__name__}: {host_path!r}")

    try:
        result = run_adb_command(serial, ["pull", device_path, str(host_path)], PULL_TIMEOUT_SECONDS)
    except AdbError as error:
        raise AdbError(f"Could not run 'adb pull {device_path}' on device {serial}: {error}") from error
    if result.returncode != 0:
        raise AdbError(
            f"'adb pull {device_path}' on device {serial} failed with exit status {result.returncode}: "
            f"{result.stderr.decode('utf-8', errors='replace')!r}"
        )
    if not host_path.is_file():
        raise AdbError(f"'adb pull {device_path}' on device {serial} reported success but {host_path} does not exist")


def device_has_command(serial: str, command_name: str) -> bool:
    """Return whether the shell on the device can find command_name."""
    if not isinstance(serial, str):
        raise TypeError(f"serial must be a str of the form 'host:port', received {type(serial).__name__}: {serial!r}")
    serial_match = SERIAL_PATTERN.fullmatch(serial)
    if serial_match is None or not 1 <= int(serial_match.group(1)) <= 65535:
        raise ValueError(
            f"serial must be a non-empty 'host:port' string such as '192.168.77.14:5555', received {serial!r}"
        )
    if not isinstance(command_name, str):
        raise TypeError(f"command_name must be a str, received {type(command_name).__name__}: {command_name!r}")
    # The name is run by a shell on the device, so it must not be able to carry shell syntax.
    if re.fullmatch(r"[a-z0-9_]+", command_name) is None:
        raise ValueError(
            f"command_name must contain only lower-case letters, digits and underscores, received {command_name!r}"
        )

    try:
        result = run_adb_command(serial, ["shell", "command", "-v", command_name], ADB_TIMEOUT_SECONDS)
    except AdbError as error:
        raise AdbError(f"Could not run 'command -v {command_name}' on device {serial}: {error}") from error
    has_standard_output = result.stdout.decode("utf-8", errors="replace").strip() != ""
    has_standard_error = result.stderr.decode("utf-8", errors="replace").strip() != ""
    if result.returncode == 0 and has_standard_output:
        return True
    # A missing command exits non-zero and prints nothing. Any output with a failure is adb itself complaining.
    if result.returncode != 0 and not has_standard_output and not has_standard_error:
        return False
    raise AdbError(
        f"'adb shell command -v {command_name}' on device {serial} gave an unexpected result "
        f"(exit status {result.returncode}, stdout {result.stdout.decode('utf-8', errors='replace')!r}, "
        f"stderr {result.stderr.decode('utf-8', errors='replace')!r})"
    )


def hash_device_files(serial: str, directories: tuple[str, ...]) -> tuple[list[tuple[str, str]], list[str]]:
    """Hash every file under directories on the device.

    Return ((SHA-256, device path) pairs in output order, problems seen along the way). A path can repeat, because
    the device controls the output, so every pair is kept.
    """
    if not isinstance(serial, str):
        raise TypeError(f"serial must be a str of the form 'host:port', received {type(serial).__name__}: {serial!r}")
    serial_match = SERIAL_PATTERN.fullmatch(serial)
    if serial_match is None or not 1 <= int(serial_match.group(1)) <= 65535:
        raise ValueError(
            f"serial must be a non-empty 'host:port' string such as '192.168.77.14:5555', received {serial!r}"
        )
    if not isinstance(directories, tuple):
        raise TypeError(f"directories must be a tuple of str, received {type(directories).__name__}: {directories!r}")
    if not all(isinstance(directory, str) for directory in directories):
        raise TypeError(f"directories must be a tuple in which every element is a str, received {directories!r}")
    if len(directories) == 0:
        raise ValueError("directories must contain at least one directory, received an empty tuple")
    # The directories are run by a shell on the device, so they must not be able to carry shell syntax.
    for directory in directories:
        if re.fullmatch(r"/[A-Za-z0-9_./-]+", directory) is None:
            raise ValueError(
                "directories must contain only absolute paths made of letters, digits, "
                f"'_', '.', '/' and '-', received {directory!r}"
            )

    try:
        result = run_adb_command(
            serial,
            ["shell", "find", *directories, "-type", "f", "-exec", "sha256sum", "{}", "+"],
            SWEEP_TIMEOUT_SECONDS,
        )
    except AdbError as error:
        raise AdbError(
            f"Could not run the sha256sum sweep of {', '.join(directories)} on device {serial}: {error}"
        ) from error
    standard_output = result.stdout.decode("utf-8", errors="replace")
    standard_error_lines = [line.rstrip("\r") for line in result.stderr.decode("utf-8", errors="replace").split("\n")]
    # A non-zero exit status is expected here because some directories are unreadable, so only adb's own failures count.
    for line in standard_error_lines:
        if line.startswith(ADB_FAILURE_PREFIXES):
            raise AdbError(
                f"adb itself failed during the sha256sum sweep of {', '.join(directories)} on device {serial} "
                f"(exit status {result.returncode}), so the results are incomplete: {line!r}"
            )
    if standard_output.strip() == "":
        raise AdbError(
            f"The sha256sum sweep of {', '.join(directories)} on device {serial} produced no output "
            f"(exit status {result.returncode}): {result.stderr.decode('utf-8', errors='replace')!r}"
        )

    hashes_with_paths: list[tuple[str, str]] = []
    problems: list[str] = []
    for line in standard_output.split("\n"):
        line = line.rstrip("\r")
        if line == "":
            continue
        hash_line_match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        if hash_line_match is None:
            problems.append(line)
        else:
            hashes_with_paths.append((hash_line_match.group(1), hash_line_match.group(2)))
    problems.extend(line for line in standard_error_lines if line != "")
    return hashes_with_paths, problems
