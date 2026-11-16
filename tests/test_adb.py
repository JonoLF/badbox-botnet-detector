import re
import subprocess
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, call, patch

import pytest

from badbox_botnet_detector.adb import (
    ADB_TIMEOUT_SECONDS,
    MAX_APK_PATHS_PER_PACKAGE,
    PULL_TIMEOUT_SECONDS,
    SWEEP_DIRECTORIES,
    SWEEP_TIMEOUT_SECONDS,
    AdbError,
    AdbUnauthorisedError,
    connect_device,
    device_has_command,
    hash_device_files,
    list_package_apk_paths,
    list_package_base_paths,
    pull_file,
    read_device_property,
    read_package_apk_paths,
    run_adb_command,
)

# Every test patches subprocess.run so that the real adb, and the real device attached to it, is never touched.
RUN_TARGET = "badbox_botnet_detector.adb.subprocess.run"
SERIAL = "192.168.77.14:5555"
WRONG_TYPE_SERIALS: tuple[Any, ...] = (None, 5555, 1.5, b"192.168.77.14:5555", ["192.168.77.14:5555"], True)
WRONG_SHAPE_SERIALS = (
    "",
    "192.168.77.14",
    "192.168.77.14:",
    ":5555",
    "192.168.77.14:port",
    "192.168.77.14:0",
    "192.168.77.14:65536",
    "192.168.77.14:5555 ",
    "192.168.77.14:5555\n",
    "192.168.77.14 :5555",
    "-s:5555",
    "host:5555; rm -rf /",
)
SHA256_ONE = "a" * 64
SHA256_TWO = "0123456789abcdef" * 4
SHA256_KNOWN_BAD = "d" * 64


def completed(stdout: str = "", stderr: str = "", returncode: int = 0) -> subprocess.CompletedProcess[bytes]:
    return subprocess.CompletedProcess(args=[], returncode=returncode, stdout=stdout.encode(), stderr=stderr.encode())


def expected_call(arguments: list[str], timeout_seconds: float) -> object:
    return call(
        arguments,
        capture_output=True,
        shell=False,
        check=False,
        stdin=subprocess.DEVNULL,
        timeout=timeout_seconds,
    )


def adb_cannot_be_run_errors(timeout_seconds: float) -> list[Any]:
    return [
        pytest.param(FileNotFoundError(2, "adb"), id="adb_not_installed"),
        pytest.param(subprocess.TimeoutExpired(cmd=["adb"], timeout=timeout_seconds), id="timeout"),
        pytest.param(PermissionError(13, "Permission denied"), id="permission_denied"),
    ]


@pytest.fixture
def run_mock() -> Iterator[MagicMock]:
    with patch(RUN_TARGET) as mock:
        yield mock


class TestRunAdbCommand:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS[1:], ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            run_adb_command(serial, ["shell"], 5)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            run_adb_command(serial, ["shell"], 5)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("arguments", (None, "shell", ("shell",), {"shell"}, b"shell"), ids=repr)
    def test_rejects_arguments_of_wrong_type(self, run_mock: MagicMock, arguments: object) -> None:
        with pytest.raises(TypeError, match="arguments.*list.*received"):
            run_adb_command(SERIAL, arguments, 5)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize("arguments", (["shell", 1], [None], [b"shell"], ["shell", ["getprop"]]), ids=repr)
    def test_rejects_argument_elements_of_wrong_type(self, run_mock: MagicMock, arguments: object) -> None:
        with pytest.raises(TypeError, match="arguments.*every element.*str"):
            run_adb_command(SERIAL, arguments, 5)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "arguments", (["pull", "/system/app/a\x00b.apk"], ["\x00"], ["shell", "ls", "x\x00"]), ids=repr
    )
    def test_rejects_arguments_containing_a_nul_byte(self, run_mock: MagicMock, arguments: list[str]) -> None:
        with pytest.raises(ValueError, match="arguments.*NUL.*received"):
            run_adb_command(SERIAL, arguments, 5)
        run_mock.assert_not_called()

    def test_rejects_empty_arguments(self, run_mock: MagicMock) -> None:
        with pytest.raises(ValueError, match="arguments.*at least one"):
            run_adb_command(SERIAL, [], 5)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("timeout_seconds", (None, "5", b"5", [5], True, False), ids=repr)
    def test_rejects_timeout_of_wrong_type(self, run_mock: MagicMock, timeout_seconds: object) -> None:
        with pytest.raises(TypeError, match="timeout_seconds.*int or float.*received"):
            run_adb_command(SERIAL, ["shell"], timeout_seconds)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize("timeout_seconds", (0, -1, 0.0, -0.5, float("nan")), ids=repr)
    def test_rejects_timeout_that_is_not_positive(self, run_mock: MagicMock, timeout_seconds: float) -> None:
        with pytest.raises(ValueError, match="timeout_seconds.*greater than zero.*received"):
            run_adb_command(SERIAL, ["shell"], timeout_seconds)
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_is_not_installed(self, run_mock: MagicMock) -> None:
        original_error = FileNotFoundError(2, "No such file or directory: 'adb'")
        run_mock.side_effect = original_error
        with pytest.raises(AdbError, match="not installed.*PATH.*adb -s 192.168.77.14:5555 get-state") as context:
            run_adb_command(SERIAL, ["get-state"], 5)
        assert context.value.__cause__ is original_error

    def test_raises_adb_error_when_command_times_out(self, run_mock: MagicMock) -> None:
        original_error = subprocess.TimeoutExpired(cmd=["adb"], timeout=5)
        run_mock.side_effect = original_error
        expected_message = "timed out after 5 seconds.*adb -s 192.168.77.14:5555 get-state"
        with pytest.raises(AdbError, match=expected_message) as context:
            run_adb_command(SERIAL, ["get-state"], 5)
        assert context.value.__cause__ is original_error

    def test_raises_adb_error_when_operating_system_refuses_to_run_adb(self, run_mock: MagicMock) -> None:
        original_error = PermissionError(13, "Permission denied")
        run_mock.side_effect = original_error
        expected_message = "Could not run adb.*PermissionError.*adb -s 192.168.77.14:5555 get-state"
        with pytest.raises(AdbError, match=expected_message) as context:
            run_adb_command(SERIAL, ["get-state"], 5)
        assert context.value.__cause__ is original_error

    def test_returns_completed_process_for_serial_command(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout="device\n")
        result = run_adb_command(SERIAL, ["get-state"], 5)
        assert result is run_mock.return_value
        assert run_mock.call_args_list == [expected_call(["adb", "-s", SERIAL, "get-state"], 5)]

    def test_returns_completed_process_without_serial_for_connect(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout=f"connected to {SERIAL}\n")
        result = run_adb_command(None, ["connect", SERIAL], 2.5)
        assert result is run_mock.return_value
        assert run_mock.call_args_list == [expected_call(["adb", "connect", SERIAL], 2.5)]

    def test_returns_completed_process_without_raising_for_non_zero_exit(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stderr="error: closed\n", returncode=1)
        result = run_adb_command(SERIAL, ["shell", "false"], 5)
        assert result.returncode == 1
        assert result.stderr == b"error: closed\n"


class TestConnectDevice:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            connect_device(serial)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            connect_device(serial)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("original_error", adb_cannot_be_run_errors(60))
    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock: MagicMock, original_error: Exception) -> None:
        run_mock.side_effect = original_error
        with pytest.raises(AdbError, match="adb connect 192.168.77.14:5555") as context:
            connect_device(SERIAL)
        assert isinstance(context.value.__cause__, AdbError)
        assert context.value.__cause__.__cause__ is original_error

    def test_raises_adb_error_when_get_state_cannot_be_run(self, run_mock: MagicMock) -> None:
        original_error = subprocess.TimeoutExpired(cmd=["adb"], timeout=60)
        run_mock.side_effect = [completed(stdout=f"connected to {SERIAL}\n"), original_error]
        with pytest.raises(AdbError, match="get-state.*192.168.77.14:5555") as context:
            connect_device(SERIAL)
        assert context.value.__cause__.__cause__ is original_error  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_connect_prints_failure_with_exit_zero(self, run_mock: MagicMock) -> None:
        failure_output = f"failed to connect to '{SERIAL}': Connection refused\n"
        run_mock.return_value = completed(stdout=failure_output, returncode=0)
        with pytest.raises(AdbError, match="failed to connect to '192.168.77.14:5555': Connection refused"):
            connect_device(SERIAL)
        assert run_mock.call_count == 1

    def test_raises_adb_error_when_connect_exits_non_zero(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stderr="error: protocol fault\n", returncode=1)
        with pytest.raises(AdbError, match="adb connect.*exit status 1.*protocol fault"):
            connect_device(SERIAL)

    def test_raises_adb_error_when_connect_prints_nothing(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed()
        with pytest.raises(AdbError, match="adb connect.*did not report.*connected"):
            connect_device(SERIAL)

    def test_raises_adb_error_when_connect_fails_to_authenticate(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout=f"failed to authenticate to {SERIAL}\n")
        with pytest.raises(AdbError, match="authenticate.*accept.*debugging.*television"):
            connect_device(SERIAL)

    def test_raises_the_unauthorised_error_when_connect_fails_to_authenticate(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout=f"failed to authenticate to {SERIAL}\n")
        with pytest.raises(AdbUnauthorisedError):
            connect_device(SERIAL)

    def test_raises_the_unauthorised_error_when_get_state_says_unauthorised(self, run_mock: MagicMock) -> None:
        run_mock.side_effect = [
            completed(stdout=f"connected to {SERIAL}\n"),
            completed(stderr="error: device unauthorized.\n", returncode=1),
        ]
        with pytest.raises(AdbUnauthorisedError):
            connect_device(SERIAL)

    def test_a_refused_connection_is_not_the_unauthorised_error(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout=f"failed to connect to {SERIAL}\n")
        with pytest.raises(AdbError) as raised:
            connect_device(SERIAL)
        assert not isinstance(raised.value, AdbUnauthorisedError)

    def test_raises_adb_error_when_device_is_unauthorised(self, run_mock: MagicMock) -> None:
        run_mock.side_effect = [
            completed(stdout=f"connected to {SERIAL}\n"),
            completed(stderr="error: device unauthorized.\nThis adbd's $ADB_VENDOR_KEYS is not set\n", returncode=1),
        ]
        with pytest.raises(AdbError, match="unauthorised.*accept.*debugging.*television"):
            connect_device(SERIAL)

    def test_raises_adb_error_when_device_is_offline(self, run_mock: MagicMock) -> None:
        run_mock.side_effect = [
            completed(stdout=f"connected to {SERIAL}\n"),
            completed(stderr="error: device offline\n", returncode=1),
        ]
        with pytest.raises(AdbError, match="offline.*reconnect"):
            connect_device(SERIAL)

    @pytest.mark.parametrize(
        "state_result",
        (
            completed(stdout="bootloader\n"),
            completed(stdout="recovery\n"),
            completed(stdout=""),
            completed(stderr=f"error: device '{SERIAL}' not found\n", returncode=1),
            completed(stdout="device\n", returncode=1),
        ),
        ids=("bootloader", "recovery", "empty", "not_found", "device_with_failure_status"),
    )
    def test_raises_adb_error_when_get_state_reports_unexpected_state(
        self, run_mock: MagicMock, state_result: subprocess.CompletedProcess[bytes]
    ) -> None:
        run_mock.side_effect = [completed(stdout=f"connected to {SERIAL}\n"), state_result]
        with pytest.raises(AdbError, match="192.168.77.14:5555.*get-state.*expected 'device'"):
            connect_device(SERIAL)

    def test_returns_none_when_device_is_connected_and_authorised(self, run_mock: MagicMock) -> None:
        run_mock.side_effect = [completed(stdout=f"connected to {SERIAL}\n"), completed(stdout="device\n")]
        assert connect_device(SERIAL) is None
        assert run_mock.call_args_list == [
            expected_call(["adb", "connect", SERIAL], ADB_TIMEOUT_SECONDS),
            expected_call(["adb", "-s", SERIAL, "get-state"], ADB_TIMEOUT_SECONDS),
        ]

    def test_returns_none_when_device_was_already_connected(self, run_mock: MagicMock) -> None:
        run_mock.side_effect = [completed(stdout=f"already connected to {SERIAL}\n"), completed(stdout="device\n")]
        assert connect_device(SERIAL) is None
        assert run_mock.call_count == 2


class TestReadDeviceProperty:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            read_device_property(serial, "ro.product.model")
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            read_device_property(serial, "ro.product.model")
        run_mock.assert_not_called()

    @pytest.mark.parametrize("property_name", (None, 5, b"ro.product.model", ["ro.product.model"], True), ids=repr)
    def test_rejects_property_name_of_wrong_type(self, run_mock: MagicMock, property_name: object) -> None:
        with pytest.raises(TypeError, match="property_name.*str.*received"):
            read_device_property(SERIAL, property_name)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "property_name",
        (
            "",
            "ro product",
            "ro.product.model; rm -rf /",
            "ro.product.model && reboot",
            "$(reboot)",
            "`reboot`",
            "ro.product.model|cat",
            "ro.product.model\n",
            "../etc",
            "-x",
            "ro.pröduct",
        ),
        ids=repr,
    )
    def test_rejects_property_name_of_wrong_shape(self, run_mock: MagicMock, property_name: str) -> None:
        with pytest.raises(ValueError, match="property_name.*letters, digits.*received"):
            read_device_property(SERIAL, property_name)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("original_error", adb_cannot_be_run_errors(60))
    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock: MagicMock, original_error: Exception) -> None:
        run_mock.side_effect = original_error
        with pytest.raises(AdbError, match="ro.product.model.*192.168.77.14:5555") as context:
            read_device_property(SERIAL, "ro.product.model")
        assert context.value.__cause__.__cause__ is original_error  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_getprop_exits_non_zero(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stderr="error: device offline\n", returncode=1)
        with pytest.raises(AdbError, match="getprop ro.product.model.*exit status 1.*device offline"):
            read_device_property(SERIAL, "ro.product.model")

    def test_returns_stripped_value(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout="Videostrong VS-X1\r\n")
        assert read_device_property(SERIAL, "ro.product.model") == "Videostrong VS-X1"
        assert run_mock.call_args_list == [
            expected_call(["adb", "-s", SERIAL, "shell", "getprop", "ro.product.model"], ADB_TIMEOUT_SECONDS)
        ]

    def test_returns_empty_string_when_property_is_unset(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout="\n")
        assert read_device_property(SERIAL, "persist.example_unset.value") == ""

    def test_returns_replacement_characters_when_device_output_is_not_utf8(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed()
        run_mock.return_value.stdout = b"model\xff\xfe\n"
        assert read_device_property(SERIAL, "ro.product.model") == "model��"


class TestListPackageBasePaths:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            list_package_base_paths(serial)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            list_package_base_paths(serial)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("original_error", adb_cannot_be_run_errors(60))
    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock: MagicMock, original_error: Exception) -> None:
        run_mock.side_effect = original_error
        with pytest.raises(AdbError, match="pm list packages.*192.168.77.14:5555") as context:
            list_package_base_paths(SERIAL)
        assert context.value.__cause__.__cause__ is original_error  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_pm_exits_non_zero(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stderr="cmd: Can't find service: package\n", returncode=20)
        with pytest.raises(AdbError, match="pm list packages.*exit status 20.*Can't find service"):
            list_package_base_paths(SERIAL)

    @pytest.mark.parametrize(
        "malformed_line", ("garbage", "package:", "packages:/x.apk=com.example", "package:com.example"), ids=repr
    )
    def test_raises_adb_error_when_a_line_is_malformed(self, run_mock: MagicMock, malformed_line: str) -> None:
        run_mock.return_value = completed(stdout=f"package:/a.apk=com.ok\n{malformed_line}\n")
        with pytest.raises(AdbError, match="malformed package line"):
            list_package_base_paths(SERIAL)

    @pytest.mark.parametrize(
        "invalid_name",
        (
            "../../etc/evil",
            "com.example/evil",
            "..",
            "com..example",
            ".com.example",
            "com.example.",
            "com example",
            "com.example;reboot",
            "-com.example",
            "com.exämple",
            "com.example\x00",
            "",
        ),
        ids=repr,
    )
    def test_raises_adb_error_when_a_package_name_is_invalid(self, run_mock: MagicMock, invalid_name: str) -> None:
        invalid_line = f"package:/system/app/Foo.apk={invalid_name}"
        run_mock.return_value = completed(stdout=f"package:/a.apk=com.ok\n{invalid_line}\n")
        with pytest.raises(AdbError, match="invalid package name") as context:
            list_package_base_paths(SERIAL)
        assert repr(invalid_line) in str(context.value)

    def test_raises_adb_error_when_a_package_is_listed_twice(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(
            stdout="package:/a.apk=com.example\npackage:/b.apk=com.other\npackage:/c.apk=com.example\n"
        )
        with pytest.raises(AdbError, match="com.example.*twice"):
            list_package_base_paths(SERIAL)

    @pytest.mark.parametrize("empty_output", ("", "\n", "\r\n\r\n"), ids=repr)
    def test_raises_adb_error_when_result_is_empty(self, run_mock: MagicMock, empty_output: str) -> None:
        run_mock.return_value = completed(stdout=empty_output)
        with pytest.raises(AdbError, match="no packages"):
            list_package_base_paths(SERIAL)

    def test_returns_base_paths_in_device_order_split_at_the_last_equals_sign_with_one_adb_call(
        self, run_mock: MagicMock
    ) -> None:
        run_mock.return_value = completed(
            stdout=(
                "package:/data/app/~~abc==/com.oemservice-xyz==/base.apk=com.oemservice\r\n\r\n"
                "package:/system/app/Example/Example.apk=com.example\n"
                "package:/system/framework/framework-res.apk=android\n"
                "package:/x=y/base.apk=com.under_score.app_2\n"
            )
        )
        assert list_package_base_paths(SERIAL) == {
            "com.oemservice": "/data/app/~~abc==/com.oemservice-xyz==/base.apk",
            "com.example": "/system/app/Example/Example.apk",
            "android": "/system/framework/framework-res.apk",
            "com.under_score.app_2": "/x=y/base.apk",
        }
        assert run_mock.call_args_list == [
            expected_call(["adb", "-s", SERIAL, "shell", "pm", "list", "packages", "-f", "-u"], ADB_TIMEOUT_SECONDS)
        ]


class TestReadPackageApkPaths:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            read_package_apk_paths(serial, "com.example")
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            read_package_apk_paths(serial, "com.example")
        run_mock.assert_not_called()

    @pytest.mark.parametrize("package_name", (None, 5, b"com.example", ["com.example"]), ids=repr)
    def test_rejects_package_name_of_wrong_type(self, run_mock: MagicMock, package_name: object) -> None:
        with pytest.raises(TypeError, match="package_name.*str"):
            read_package_apk_paths(SERIAL, package_name)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "package_name", ("", "-a", "com.example;reboot", "com example", "../x", "com.example\n", "$(id)"), ids=repr
    )
    def test_rejects_package_name_that_could_carry_syntax_or_an_option(
        self, run_mock: MagicMock, package_name: str
    ) -> None:
        with pytest.raises(ValueError, match="package_name.*received"):
            read_package_apk_paths(SERIAL, package_name)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("original_error", adb_cannot_be_run_errors(60))
    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock: MagicMock, original_error: Exception) -> None:
        run_mock.side_effect = original_error
        with pytest.raises(AdbError, match="pm path com.example.*192.168.77.14:5555") as context:
            read_package_apk_paths(SERIAL, "com.example")
        assert context.value.__cause__.__cause__ is original_error  # ty: ignore[missing-union-attribute]

    @pytest.mark.parametrize("adb_message", ("error: device offline", "adb: device 'x' not found"), ids=repr)
    def test_raises_adb_error_when_adb_itself_reports_a_failure(self, run_mock: MagicMock, adb_message: str) -> None:
        run_mock.return_value = completed(stderr=f"{adb_message}\n", returncode=1)
        with pytest.raises(AdbError, match="adb itself failed.*pm path"):
            read_package_apk_paths(SERIAL, "com.example")

    def test_a_package_without_a_path_is_a_problem_and_not_an_error(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(returncode=1)
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        assert apk_paths == []
        assert len(problems) == 1
        assert "exit status 1" in problems[0]
        run_mock.return_value = completed(stdout="\n")
        assert read_package_apk_paths(SERIAL, "com.example") == ([], ["'pm path' printed no APK path"])

    def test_a_failed_pm_path_is_a_problem_with_the_exit_status_and_the_message(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stderr="Failure [not found]\n", returncode=1)
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        assert apk_paths == []
        assert re.search("exit status 1.*Failure", problems[0])

    @pytest.mark.parametrize(
        "malformed_line",
        ("garbage", "package:", "package:data/x.apk", "package:-f", "package: /x.apk", "/x.apk"),
        ids=repr,
    )
    def test_a_malformed_line_is_a_problem_and_the_good_lines_are_kept(
        self, run_mock: MagicMock, malformed_line: str
    ) -> None:
        run_mock.return_value = completed(stdout=f"package:/data/app/base.apk\n{malformed_line}\n")
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        assert apk_paths == ["/data/app/base.apk"]
        assert len(problems) == 1
        assert repr(malformed_line) in problems[0]

    def test_a_path_with_a_nul_character_is_a_problem(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout="package:/data/app/a\x00b.apk\n")
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        assert apk_paths == []
        assert "malformed line" in problems[0]

    def test_returns_the_base_and_every_split_path_once_in_device_order(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(
            stdout=(
                "package:/data/app/~~abc==/com.example-xyz==/base.apk\r\n"
                "package:/data/app/~~abc==/com.example-xyz==/split_config.arm64_v8a.apk\n"
                "\n"
                "package:/data/app/~~abc==/com.example-xyz==/base.apk\n"
                "package:/data/app/~~abc==/com.example-xyz==/split_feature.apk\n"
            )
        )
        assert read_package_apk_paths(SERIAL, "com.example") == (
            [
                "/data/app/~~abc==/com.example-xyz==/base.apk",
                "/data/app/~~abc==/com.example-xyz==/split_config.arm64_v8a.apk",
                "/data/app/~~abc==/com.example-xyz==/split_feature.apk",
            ],
            [],
        )
        assert run_mock.call_args_list == [
            expected_call(["adb", "-s", SERIAL, "shell", "pm", "path", "com.example"], ADB_TIMEOUT_SECONDS)
        ]

    def test_paths_over_the_limit_are_not_taken_and_are_one_problem_with_their_count(self, run_mock: MagicMock) -> None:
        extra_count = 5
        lines = [f"package:/data/app/{number}/base.apk\n" for number in range(MAX_APK_PATHS_PER_PACKAGE + extra_count)]
        run_mock.return_value = completed(stdout="".join(lines + lines))
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        assert apk_paths == [line[len("package:") : -1] for line in lines[:MAX_APK_PATHS_PER_PACKAGE]]
        assert len(problems) == 1
        assert re.search(f"{extra_count} more APK paths.*{MAX_APK_PATHS_PER_PACKAGE}", problems[0])


class TestListPackageApkPaths:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            list_package_apk_paths(serial)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            list_package_apk_paths(serial)
        run_mock.assert_not_called()

    def test_an_error_of_the_package_list_is_not_hidden(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stderr="cmd: Can't find service: package\n", returncode=20)
        with pytest.raises(AdbError, match="pm list packages.*exit status 20"):
            list_package_apk_paths(SERIAL)

    def test_a_package_name_the_device_made_invalid_never_reaches_pm_path(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout="package:/a.apk=com.ok\npackage:/b.apk=com.x;reboot\n")
        with pytest.raises(AdbError, match="invalid package name"):
            list_package_apk_paths(SERIAL)
        assert run_mock.call_count == 1

    def test_a_timeout_or_an_adb_style_stderr_line_of_one_package_is_its_problem_and_the_scan_goes_on(
        self, run_mock: MagicMock
    ) -> None:
        run_mock.side_effect = [
            completed(
                stdout="package:/a.apk=com.a\npackage:/b.apk=com.b\npackage:/c.apk=com.c\npackage:/d.apk=com.d\n"
            ),
            completed(stdout="package:/a.apk\n"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=60),
            completed(stderr="error: made up by the device\n", returncode=1),
            completed(stdout="package:/d.apk\npackage:/d_split.apk\n"),
        ]
        apk_paths_by_package, package_problems = list_package_apk_paths(SERIAL)
        assert apk_paths_by_package == {
            "com.a": ["/a.apk"],
            "com.b": ["/b.apk"],
            "com.c": ["/c.apk"],
            "com.d": ["/d.apk", "/d_split.apk"],
        }
        assert [package_name for package_name, _ in package_problems] == ["com.b", "com.c"]
        assert re.search("pm path com.b.*timed out", package_problems[0][1])
        assert re.search("adb itself failed.*pm path com.c", package_problems[1][1])

    def test_the_scan_stops_when_consecutive_failures_and_the_device_is_no_longer_usable(
        self, run_mock: MagicMock
    ) -> None:
        names = [f"com.p{number}" for number in range(5)]
        run_mock.side_effect = [
            completed(stdout="".join(f"package:/{name}.apk={name}\n" for name in names)),
            *[subprocess.TimeoutExpired(cmd=["adb"], timeout=60)] * 3,
            completed(stdout="no devices\n", returncode=0),
        ]
        with pytest.raises(AdbError, match="adb connect"):
            list_package_apk_paths(SERIAL)
        assert run_mock.call_count == 5

    def test_the_base_path_is_still_listed_when_pm_path_fails_for_the_package(self, run_mock: MagicMock) -> None:
        run_mock.side_effect = [
            completed(stdout="package:/system/app/Gone/Gone.apk=com.gone\n"),
            completed(returncode=1),
        ]
        apk_paths_by_package, package_problems = list_package_apk_paths(SERIAL)
        assert apk_paths_by_package == {"com.gone": ["/system/app/Gone/Gone.apk"]}
        assert [package_name for package_name, _ in package_problems] == ["com.gone"]
        assert "exit status 1" in package_problems[0][1]

    def test_a_malformed_base_path_is_a_problem_and_the_split_paths_are_kept(self, run_mock: MagicMock) -> None:
        run_mock.side_effect = [
            completed(stdout="package:relative/base.apk=com.bad\n"),
            completed(stdout="package:/data/app/bad/split.apk\n"),
        ]
        apk_paths_by_package, package_problems = list_package_apk_paths(SERIAL)
        assert apk_paths_by_package == {"com.bad": ["/data/app/bad/split.apk"]}
        assert [package_name for package_name, _ in package_problems] == ["com.bad"]
        assert "'relative/base.apk'" in package_problems[0][1]

    def test_every_package_is_a_key_with_the_base_path_first_and_each_path_once(self, run_mock: MagicMock) -> None:
        run_mock.side_effect = [
            completed(
                stdout=(
                    "package:/system/app/Base/Base.apk=com.base\n"
                    "package:/system/app/Gone/Gone.apk=com.gone\n"
                    "package:/data/app/s/base.apk=com.split\n"
                )
            ),
            completed(stdout="package:/system/app/Base/Base.apk\n"),
            completed(returncode=1),
            completed(stdout="package:/data/app/s/split_a.apk\npackage:/data/app/s/base.apk\n"),
        ]
        apk_paths_by_package, package_problems = list_package_apk_paths(SERIAL)
        assert apk_paths_by_package == {
            "com.base": ["/system/app/Base/Base.apk"],
            "com.gone": ["/system/app/Gone/Gone.apk"],
            "com.split": ["/data/app/s/base.apk", "/data/app/s/split_a.apk"],
        }
        assert [package_name for package_name, _ in package_problems] == ["com.gone"]
        assert [item.args[0][-3:] for item in run_mock.call_args_list[1:]] == [
            ["pm", "path", "com.base"],
            ["pm", "path", "com.gone"],
            ["pm", "path", "com.split"],
        ]


class TestPullFile:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            pull_file(serial, "/system/app/Foo.apk", Path("Foo.apk"))
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            pull_file(serial, "/system/app/Foo.apk", Path("Foo.apk"))
        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "device_path", (None, 5, b"/system/app/Foo.apk", Path("/system/app/Foo.apk"), ["/system"], True), ids=repr
    )
    def test_rejects_device_path_of_wrong_type(self, run_mock: MagicMock, device_path: object) -> None:
        with pytest.raises(TypeError, match="device_path.*str.*received"):
            pull_file(SERIAL, device_path, Path("Foo.apk"))  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "device_path", ("", "system/app/Foo.apk", "./Foo.apk", "-a", "--help", " /system/app/Foo.apk"), ids=repr
    )
    def test_rejects_device_path_that_is_not_absolute(self, run_mock: MagicMock, device_path: str) -> None:
        with pytest.raises(ValueError, match="device_path.*absolute.*received"):
            pull_file(SERIAL, device_path, Path("Foo.apk"))
        run_mock.assert_not_called()

    def test_raises_adb_error_when_device_path_contains_a_nul_byte(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed()
        device_path = "/data/app/evil\x00.apk"
        with pytest.raises(AdbError, match="NUL") as context:
            pull_file(SERIAL, device_path, Path("Foo.apk"))
        assert repr(device_path) in str(context.value)
        assert SERIAL in str(context.value)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("host_path", (None, 5, "Foo.apk", b"Foo.apk", ["Foo.apk"]), ids=repr)
    def test_rejects_host_path_of_wrong_type(self, run_mock: MagicMock, host_path: object) -> None:
        with pytest.raises(TypeError, match="host_path.*Path.*received"):
            pull_file(SERIAL, "/system/app/Foo.apk", host_path)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize("original_error", adb_cannot_be_run_errors(600))
    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock: MagicMock, original_error: Exception) -> None:
        run_mock.side_effect = original_error
        with pytest.raises(AdbError, match="pull /system/app/Foo.apk.*192.168.77.14:5555") as context:
            pull_file(SERIAL, "/system/app/Foo.apk", Path("Foo.apk"))
        assert context.value.__cause__.__cause__ is original_error  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_pull_exits_non_zero(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(
            stderr="adb: error: failed to stat remote object '/system/app/Foo.apk': No such file or directory\n",
            returncode=1,
        )
        with pytest.raises(AdbError, match="pull /system/app/Foo.apk.*exit status 1.*No such file"):
            pull_file(SERIAL, "/system/app/Foo.apk", Path("Foo.apk"))

    def test_raises_adb_error_when_host_file_is_missing_after_pull(self, run_mock: MagicMock, tmp_path: Path) -> None:
        run_mock.return_value = completed(stdout="1 file pulled\n")
        host_path = tmp_path / "Foo.apk"
        with pytest.raises(AdbError, match="pull /system/app/Foo.apk.*Foo.apk does not exist"):
            pull_file(SERIAL, "/system/app/Foo.apk", host_path)

    def test_returns_none_when_file_is_pulled(self, run_mock: MagicMock, tmp_path: Path) -> None:
        host_path = tmp_path / "Xcpe.apk"

        def create_host_file(*_arguments: object, **_keywords: object) -> subprocess.CompletedProcess[bytes]:
            host_path.write_bytes(b"apk")
            return completed(stdout="1 file pulled, 0 skipped.\n")

        run_mock.side_effect = create_host_file
        device_path = "/data/app/~~abc==/com.example-xyz==/base.apk"
        assert pull_file(SERIAL, device_path, host_path) is None
        assert run_mock.call_args_list == [
            expected_call(["adb", "-s", SERIAL, "pull", device_path, str(host_path)], PULL_TIMEOUT_SECONDS)
        ]


class TestDeviceHasCommand:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            device_has_command(serial, "sha256sum")
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            device_has_command(serial, "sha256sum")
        run_mock.assert_not_called()

    @pytest.mark.parametrize("command_name", (None, 5, b"sha256sum", ["sha256sum"], True), ids=repr)
    def test_rejects_command_name_of_wrong_type(self, run_mock: MagicMock, command_name: object) -> None:
        with pytest.raises(TypeError, match="command_name.*str.*received"):
            device_has_command(SERIAL, command_name)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "command_name",
        (
            "",
            "sha256sum; rm -rf /",
            "sha256sum && reboot",
            "$(reboot)",
            "`reboot`",
            "sha256sum|cat",
            "sha 256sum",
            "SHA256SUM",
            "sha256-sum",
            "sha256sum.",
            "sha256sum\n",
            "-v",
            "/system/bin/sha256sum",
        ),
        ids=repr,
    )
    def test_rejects_command_name_of_wrong_shape(self, run_mock: MagicMock, command_name: str) -> None:
        with pytest.raises(ValueError, match="command_name.*lower-case letters, digits.*received"):
            device_has_command(SERIAL, command_name)
        run_mock.assert_not_called()

    @pytest.mark.parametrize("original_error", adb_cannot_be_run_errors(60))
    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock: MagicMock, original_error: Exception) -> None:
        run_mock.side_effect = original_error
        with pytest.raises(AdbError, match="command -v sha256sum.*192.168.77.14:5555") as context:
            device_has_command(SERIAL, "sha256sum")
        assert context.value.__cause__.__cause__ is original_error  # ty: ignore[missing-union-attribute]

    def test_returns_true_when_command_exists(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(stdout="/system/bin/sha256sum\n")
        assert device_has_command(SERIAL, "sha256sum") is True
        assert run_mock.call_args_list == [
            expected_call(["adb", "-s", SERIAL, "shell", "command", "-v", "sha256sum"], ADB_TIMEOUT_SECONDS)
        ]

    @pytest.mark.parametrize(
        ("result", "expected_fragment"),
        (
            (completed(stderr=f"error: device '{SERIAL}' not found\n", returncode=1), "not found"),
            (completed(stderr="error: device offline\n", returncode=1), "device offline"),
            (completed(stderr="adb: error: connection reset\n", returncode=255), "connection reset"),
            (completed(stderr="error: closed\n", returncode=0), "closed"),
            (completed(stdout="/system/bin/sha256sum\n", returncode=1), "/system/bin/sha256sum"),
            (completed(returncode=0), "exit status 0"),
            (completed(stdout="\n", returncode=0), "exit status 0"),
        ),
        ids=(
            "device_not_found",
            "device_offline",
            "connection_reset",
            "closed_with_exit_zero",
            "path_with_failure_status",
            "empty_with_exit_zero",
            "blank_line_with_exit_zero",
        ),
    )
    def test_raises_adb_error_when_result_is_not_a_clear_answer(
        self, run_mock: MagicMock, result: subprocess.CompletedProcess[bytes], expected_fragment: str
    ) -> None:
        run_mock.return_value = result
        with pytest.raises(AdbError, match="command -v sha256sum.*192.168.77.14:5555.*exit status") as context:
            device_has_command(SERIAL, "sha256sum")
        assert expected_fragment in str(context.value)

    @pytest.mark.parametrize("returncode", (1, 127), ids=repr)
    def test_returns_false_when_command_is_missing(self, run_mock: MagicMock, returncode: int) -> None:
        run_mock.return_value = completed(returncode=returncode)
        assert device_has_command(SERIAL, "sha256sum") is False


class TestHashDeviceFiles:
    @pytest.mark.parametrize("serial", WRONG_TYPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_type(self, run_mock: MagicMock, serial: Any) -> None:
        with pytest.raises(TypeError, match="serial.*str.*received"):
            hash_device_files(serial, ("/system",))
        run_mock.assert_not_called()

    @pytest.mark.parametrize("serial", WRONG_SHAPE_SERIALS, ids=repr)
    def test_rejects_serial_of_wrong_shape(self, run_mock: MagicMock, serial: str) -> None:
        with pytest.raises(ValueError, match="serial.*host:port.*received"):
            hash_device_files(serial, ("/system",))
        run_mock.assert_not_called()

    @pytest.mark.parametrize("directories", (None, "/system", ["/system"], {"/system"}, b"/system", 5), ids=repr)
    def test_rejects_directories_of_wrong_type(self, run_mock: MagicMock, directories: object) -> None:
        with pytest.raises(TypeError, match="directories.*tuple.*received"):
            hash_device_files(SERIAL, directories)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "directories",
        (("/system", 5), (None,), (b"/system",), (Path("/system"),), ("/system", ["/vendor"])),
        ids=repr,
    )
    def test_rejects_directory_elements_of_wrong_type(self, run_mock: MagicMock, directories: object) -> None:
        with pytest.raises(TypeError, match="directories.*every element.*str.*received"):
            hash_device_files(SERIAL, directories)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_empty_directories(self, run_mock: MagicMock) -> None:
        with pytest.raises(ValueError, match="directories.*at least one"):
            hash_device_files(SERIAL, ())
        run_mock.assert_not_called()

    @pytest.mark.parametrize(
        "directory",
        (
            "",
            "/",
            "system",
            "./system",
            "/system; rm -rf /",
            "/system && reboot",
            "/system | cat",
            "/system $(reboot)",
            "$(reboot)",
            "`reboot`",
            "/sys tem",
            "/system\n",
            "/system'",
            '/system"',
            "/system*",
            "/sys\ttem",
            "/systém",
            "-delete",
        ),
        ids=repr,
    )
    def test_rejects_directories_of_wrong_shape(self, run_mock: MagicMock, directory: str) -> None:
        with pytest.raises(ValueError, match="directories.*absolute.*letters, digits.*received"):
            hash_device_files(SERIAL, ("/system", directory))
        run_mock.assert_not_called()

    @pytest.mark.parametrize("original_error", adb_cannot_be_run_errors(1800))
    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock: MagicMock, original_error: Exception) -> None:
        run_mock.side_effect = original_error
        with pytest.raises(AdbError, match="sha256sum.*192.168.77.14:5555") as context:
            hash_device_files(SERIAL, ("/system",))
        assert context.value.__cause__.__cause__ is original_error  # ty: ignore[missing-union-attribute]

    @pytest.mark.parametrize(
        "result",
        (
            completed(stderr="find: '/system': Permission denied\n", returncode=1),
            completed(returncode=1),
            completed(),
            completed(stdout="\n"),
        ),
        ids=("stderr_with_failure_status", "failure_status_only", "empty", "blank_line"),
    )
    def test_raises_adb_error_when_there_is_no_stdout(
        self, run_mock: MagicMock, result: subprocess.CompletedProcess[bytes]
    ) -> None:
        run_mock.return_value = result
        with pytest.raises(AdbError, match="192.168.77.14:5555 produced no output"):
            hash_device_files(SERIAL, ("/system",))

    @pytest.mark.parametrize(
        ("result", "failure_line"),
        (
            (
                completed(stdout=f"{SHA256_ONE}  /system/bin/sh\n", stderr="error: device offline\n", returncode=1),
                "error: device offline",
            ),
            (
                completed(
                    stdout=f"{SHA256_ONE}  /system/bin/sh\n",
                    stderr="find: '/odm/lost+found': Permission denied\nadb: error: connection reset\n",
                    returncode=1,
                ),
                "adb: error: connection reset",
            ),
            (
                completed(stderr=f"error: device '{SERIAL}' not found\n", returncode=1),
                f"error: device '{SERIAL}' not found",
            ),
        ),
        ids=("device_offline", "connection_reset_after_find_error", "device_not_found"),
    )
    def test_raises_adb_error_when_adb_itself_fails(
        self, run_mock: MagicMock, result: subprocess.CompletedProcess[bytes], failure_line: str
    ) -> None:
        run_mock.return_value = result
        with pytest.raises(AdbError, match="adb itself failed.*192.168.77.14:5555") as context:
            hash_device_files(SERIAL, ("/system",))
        assert repr(failure_line) in str(context.value)

    def test_returns_every_hash_when_a_path_is_repeated(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(
            stdout=(
                f"{SHA256_KNOWN_BAD}  /system/app/evil.apk\n"
                f"{SHA256_ONE}  /system/bin/sh\n"
                f"{SHA256_TWO}  /system/app/evil.apk\n"
            )
        )
        hashes, problems = hash_device_files(SERIAL, ("/system",))
        assert hashes == [
            (SHA256_KNOWN_BAD, "/system/app/evil.apk"),
            (SHA256_ONE, "/system/bin/sh"),
            (SHA256_TWO, "/system/app/evil.apk"),
        ]
        assert problems == []

    def test_returns_hashes_and_problems_for_mixed_output(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(
            stdout=(
                f"{SHA256_ONE}  /system/bin/sh\n"
                "this line is garbage\n"
                f"{SHA256_TWO}  /system/priv-app/Xcpe/Xcpe=1.apk\n"
                f"{'A' * 64}  /system/uppercase-hash\n"
                f"{'b' * 63}  /system/short-hash\n"
                f"{'b' * 64} /system/one-space\n"
                f"{'b' * 64}  \n"
                "\n"
            ),
            stderr=(
                "find: '/system_ext': No such file or directory\nfind: '/data/local/tmp/private': Permission denied\n\n"
            ),
            returncode=1,
        )
        hashes, problems = hash_device_files(SERIAL, ("/system", "/system_ext"))
        assert hashes == [
            (SHA256_ONE, "/system/bin/sh"),
            (SHA256_TWO, "/system/priv-app/Xcpe/Xcpe=1.apk"),
        ]
        assert problems == [
            "this line is garbage",
            f"{'A' * 64}  /system/uppercase-hash",
            f"{'b' * 63}  /system/short-hash",
            f"{'b' * 64} /system/one-space",
            f"{'b' * 64}  ",
            "find: '/system_ext': No such file or directory",
            "find: '/data/local/tmp/private': Permission denied",
        ]

    def test_returns_hashes_without_problems_for_clean_output(self, run_mock: MagicMock) -> None:
        run_mock.return_value = completed(
            stdout=f"{SHA256_ONE}  /system/bin/sh\r\n{SHA256_TWO}  /vendor/lib/my file.so\r\n"
        )
        hashes, problems = hash_device_files(SERIAL, SWEEP_DIRECTORIES)
        assert hashes == [(SHA256_ONE, "/system/bin/sh"), (SHA256_TWO, "/vendor/lib/my file.so")]
        assert problems == []
        assert run_mock.call_args_list == [
            expected_call(
                [
                    "adb",
                    "-s",
                    SERIAL,
                    "shell",
                    "find",
                    *SWEEP_DIRECTORIES,
                    "-type",
                    "f",
                    "-exec",
                    "sha256sum",
                    "{}",
                    "+",
                ],
                SWEEP_TIMEOUT_SECONDS,
            )
        ]
