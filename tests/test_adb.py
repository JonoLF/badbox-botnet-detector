import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest.mock import call, patch

from videostrong_botnet_detector.adb import (
    ADB_TIMEOUT_SECONDS,
    MAX_APK_PATHS_PER_PACKAGE,
    PULL_TIMEOUT_SECONDS,
    SWEEP_DIRECTORIES,
    SWEEP_TIMEOUT_SECONDS,
    AdbError,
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
RUN_TARGET = "videostrong_botnet_detector.adb.subprocess.run"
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


@patch(RUN_TARGET)
class RunAdbCommandTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS[1:]:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                run_adb_command(serial, ["shell"], 5)
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                run_adb_command(serial, ["shell"], 5)
        run_mock.assert_not_called()

    def test_rejects_arguments_of_wrong_type(self, run_mock) -> None:
        for arguments in (None, "shell", ("shell",), {"shell"}, b"shell"):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(TypeError, "arguments.*list.*received"):
                run_adb_command(SERIAL, arguments, 5)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_argument_elements_of_wrong_type(self, run_mock) -> None:
        for arguments in (["shell", 1], [None], [b"shell"], ["shell", ["getprop"]]):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(TypeError, "arguments.*every element.*str"):
                run_adb_command(SERIAL, arguments, 5)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_arguments_containing_a_nul_byte(self, run_mock) -> None:
        for arguments in (["pull", "/system/app/a\x00b.apk"], ["\x00"], ["shell", "ls", "x\x00"]):
            with self.subTest(arguments=arguments), self.assertRaisesRegex(ValueError, "arguments.*NUL.*received"):
                run_adb_command(SERIAL, arguments, 5)
        run_mock.assert_not_called()

    def test_rejects_empty_arguments(self, run_mock) -> None:
        with self.assertRaisesRegex(ValueError, "arguments.*at least one"):
            run_adb_command(SERIAL, [], 5)
        run_mock.assert_not_called()

    def test_rejects_timeout_of_wrong_type(self, run_mock) -> None:
        for timeout_seconds in (None, "5", b"5", [5], True, False):
            with (
                self.subTest(timeout_seconds=timeout_seconds),
                self.assertRaisesRegex(TypeError, "timeout_seconds.*int or float.*received"),
            ):
                run_adb_command(SERIAL, ["shell"], timeout_seconds)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_timeout_that_is_not_positive(self, run_mock) -> None:
        for timeout_seconds in (0, -1, 0.0, -0.5, float("nan")):
            with (
                self.subTest(timeout_seconds=timeout_seconds),
                self.assertRaisesRegex(ValueError, "timeout_seconds.*greater than zero.*received"),
            ):
                run_adb_command(SERIAL, ["shell"], timeout_seconds)
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_is_not_installed(self, run_mock) -> None:
        original_error = FileNotFoundError(2, "No such file or directory: 'adb'")
        run_mock.side_effect = original_error
        with self.assertRaisesRegex(AdbError, "not installed.*PATH.*adb -s 192.168.77.14:5555 get-state") as context:
            run_adb_command(SERIAL, ["get-state"], 5)
        self.assertIs(context.exception.__cause__, original_error)

    def test_raises_adb_error_when_command_times_out(self, run_mock) -> None:
        original_error = subprocess.TimeoutExpired(cmd=["adb"], timeout=5)
        run_mock.side_effect = original_error
        expected_message = "timed out after 5 seconds.*adb -s 192.168.77.14:5555 get-state"
        with self.assertRaisesRegex(AdbError, expected_message) as context:
            run_adb_command(SERIAL, ["get-state"], 5)
        self.assertIs(context.exception.__cause__, original_error)

    def test_raises_adb_error_when_operating_system_refuses_to_run_adb(self, run_mock) -> None:
        original_error = PermissionError(13, "Permission denied")
        run_mock.side_effect = original_error
        expected_message = "Could not run adb.*PermissionError.*adb -s 192.168.77.14:5555 get-state"
        with self.assertRaisesRegex(AdbError, expected_message) as context:
            run_adb_command(SERIAL, ["get-state"], 5)
        self.assertIs(context.exception.__cause__, original_error)

    def test_returns_completed_process_for_serial_command(self, run_mock) -> None:
        run_mock.return_value = completed(stdout="device\n")
        result = run_adb_command(SERIAL, ["get-state"], 5)
        self.assertIs(result, run_mock.return_value)
        self.assertEqual(run_mock.call_args_list, [expected_call(["adb", "-s", SERIAL, "get-state"], 5)])

    def test_returns_completed_process_without_serial_for_connect(self, run_mock) -> None:
        run_mock.return_value = completed(stdout=f"connected to {SERIAL}\n")
        result = run_adb_command(None, ["connect", SERIAL], 2.5)
        self.assertIs(result, run_mock.return_value)
        self.assertEqual(run_mock.call_args_list, [expected_call(["adb", "connect", SERIAL], 2.5)])

    def test_returns_completed_process_without_raising_for_non_zero_exit(self, run_mock) -> None:
        run_mock.return_value = completed(stderr="error: closed\n", returncode=1)
        result = run_adb_command(SERIAL, ["shell", "false"], 5)
        self.assertEqual(result.returncode, 1)
        self.assertEqual(result.stderr, b"error: closed\n")


@patch(RUN_TARGET)
class ConnectDeviceTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                connect_device(serial)
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                connect_device(serial)
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock) -> None:
        for original_error in (
            FileNotFoundError(2, "adb"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=60),
            PermissionError(13, "Permission denied"),
        ):
            run_mock.side_effect = original_error
            with (
                self.subTest(error=original_error),
                self.assertRaisesRegex(AdbError, "adb connect 192.168.77.14:5555") as context,
            ):
                connect_device(SERIAL)
            self.assertIsInstance(context.exception.__cause__, AdbError)
            self.assertIs(context.exception.__cause__.__cause__, original_error)  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_get_state_cannot_be_run(self, run_mock) -> None:
        original_error = subprocess.TimeoutExpired(cmd=["adb"], timeout=60)
        run_mock.side_effect = [completed(stdout=f"connected to {SERIAL}\n"), original_error]
        with self.assertRaisesRegex(AdbError, "get-state.*192.168.77.14:5555") as context:
            connect_device(SERIAL)
        self.assertIs(context.exception.__cause__.__cause__, original_error)  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_connect_prints_failure_with_exit_zero(self, run_mock) -> None:
        failure_output = f"failed to connect to '{SERIAL}': Connection refused\n"
        run_mock.return_value = completed(stdout=failure_output, returncode=0)
        with self.assertRaisesRegex(AdbError, "failed to connect to '192.168.77.14:5555': Connection refused"):
            connect_device(SERIAL)
        self.assertEqual(run_mock.call_count, 1)

    def test_raises_adb_error_when_connect_exits_non_zero(self, run_mock) -> None:
        run_mock.return_value = completed(stderr="error: protocol fault\n", returncode=1)
        with self.assertRaisesRegex(AdbError, "adb connect.*exit status 1.*protocol fault"):
            connect_device(SERIAL)

    def test_raises_adb_error_when_connect_prints_nothing(self, run_mock) -> None:
        run_mock.return_value = completed()
        with self.assertRaisesRegex(AdbError, "adb connect.*did not report.*connected"):
            connect_device(SERIAL)

    def test_raises_adb_error_when_connect_fails_to_authenticate(self, run_mock) -> None:
        run_mock.return_value = completed(stdout=f"failed to authenticate to {SERIAL}\n")
        with self.assertRaisesRegex(AdbError, "authenticate.*accept.*debugging.*television"):
            connect_device(SERIAL)

    def test_raises_adb_error_when_device_is_unauthorised(self, run_mock) -> None:
        run_mock.side_effect = [
            completed(stdout=f"connected to {SERIAL}\n"),
            completed(stderr="error: device unauthorized.\nThis adbd's $ADB_VENDOR_KEYS is not set\n", returncode=1),
        ]
        with self.assertRaisesRegex(AdbError, "unauthorised.*accept.*debugging.*television"):
            connect_device(SERIAL)

    def test_raises_adb_error_when_device_is_offline(self, run_mock) -> None:
        run_mock.side_effect = [
            completed(stdout=f"connected to {SERIAL}\n"),
            completed(stderr="error: device offline\n", returncode=1),
        ]
        with self.assertRaisesRegex(AdbError, "offline.*reconnect"):
            connect_device(SERIAL)

    def test_raises_adb_error_when_get_state_reports_unexpected_state(self, run_mock) -> None:
        for state_result in (
            completed(stdout="bootloader\n"),
            completed(stdout="recovery\n"),
            completed(stdout=""),
            completed(stderr=f"error: device '{SERIAL}' not found\n", returncode=1),
            completed(stdout="device\n", returncode=1),
        ):
            run_mock.side_effect = [completed(stdout=f"connected to {SERIAL}\n"), state_result]
            with (
                self.subTest(state_result=state_result),
                self.assertRaisesRegex(AdbError, "192.168.77.14:5555.*get-state.*expected 'device'"),
            ):
                connect_device(SERIAL)

    def test_returns_none_when_device_is_connected_and_authorised(self, run_mock) -> None:
        run_mock.side_effect = [completed(stdout=f"connected to {SERIAL}\n"), completed(stdout="device\n")]
        self.assertIsNone(connect_device(SERIAL))
        self.assertEqual(
            run_mock.call_args_list,
            [
                expected_call(["adb", "connect", SERIAL], ADB_TIMEOUT_SECONDS),
                expected_call(["adb", "-s", SERIAL, "get-state"], ADB_TIMEOUT_SECONDS),
            ],
        )

    def test_returns_none_when_device_was_already_connected(self, run_mock) -> None:
        run_mock.side_effect = [completed(stdout=f"already connected to {SERIAL}\n"), completed(stdout="device\n")]
        self.assertIsNone(connect_device(SERIAL))
        self.assertEqual(run_mock.call_count, 2)


@patch(RUN_TARGET)
class ReadDevicePropertyTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                read_device_property(serial, "ro.product.model")
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                read_device_property(serial, "ro.product.model")
        run_mock.assert_not_called()

    def test_rejects_property_name_of_wrong_type(self, run_mock) -> None:
        for property_name in (None, 5, b"ro.product.model", ["ro.product.model"], True):
            with (
                self.subTest(property_name=property_name),
                self.assertRaisesRegex(TypeError, "property_name.*str.*received"),
            ):
                read_device_property(SERIAL, property_name)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_property_name_of_wrong_shape(self, run_mock) -> None:
        for property_name in (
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
        ):
            with (
                self.subTest(property_name=property_name),
                self.assertRaisesRegex(ValueError, "property_name.*letters, digits.*received"),
            ):
                read_device_property(SERIAL, property_name)
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock) -> None:
        for original_error in (
            FileNotFoundError(2, "adb"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=60),
            PermissionError(13, "Permission denied"),
        ):
            run_mock.side_effect = original_error
            with (
                self.subTest(error=original_error),
                self.assertRaisesRegex(AdbError, "ro.product.model.*192.168.77.14:5555") as context,
            ):
                read_device_property(SERIAL, "ro.product.model")
            self.assertIs(context.exception.__cause__.__cause__, original_error)  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_getprop_exits_non_zero(self, run_mock) -> None:
        run_mock.return_value = completed(stderr="error: device offline\n", returncode=1)
        with self.assertRaisesRegex(AdbError, "getprop ro.product.model.*exit status 1.*device offline"):
            read_device_property(SERIAL, "ro.product.model")

    def test_returns_stripped_value(self, run_mock) -> None:
        run_mock.return_value = completed(stdout="Videostrong VS-X1\r\n")
        self.assertEqual(read_device_property(SERIAL, "ro.product.model"), "Videostrong VS-X1")
        self.assertEqual(
            run_mock.call_args_list,
            [expected_call(["adb", "-s", SERIAL, "shell", "getprop", "ro.product.model"], ADB_TIMEOUT_SECONDS)],
        )

    def test_returns_empty_string_when_property_is_unset(self, run_mock) -> None:
        run_mock.return_value = completed(stdout="\n")
        self.assertEqual(read_device_property(SERIAL, "persist.example_unset.value"), "")

    def test_returns_replacement_characters_when_device_output_is_not_utf8(self, run_mock) -> None:
        run_mock.return_value = completed()
        run_mock.return_value.stdout = b"model\xff\xfe\n"
        self.assertEqual(read_device_property(SERIAL, "ro.product.model"), "model��")


@patch(RUN_TARGET)
class ListPackageBasePathsTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                list_package_base_paths(serial)
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                list_package_base_paths(serial)
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock) -> None:
        for original_error in (
            FileNotFoundError(2, "adb"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=60),
            PermissionError(13, "Permission denied"),
        ):
            run_mock.side_effect = original_error
            with (
                self.subTest(error=original_error),
                self.assertRaisesRegex(AdbError, "pm list packages.*192.168.77.14:5555") as context,
            ):
                list_package_base_paths(SERIAL)
            self.assertIs(context.exception.__cause__.__cause__, original_error)  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_pm_exits_non_zero(self, run_mock) -> None:
        run_mock.return_value = completed(stderr="cmd: Can't find service: package\n", returncode=20)
        with self.assertRaisesRegex(AdbError, "pm list packages.*exit status 20.*Can't find service"):
            list_package_base_paths(SERIAL)

    def test_raises_adb_error_when_a_line_is_malformed(self, run_mock) -> None:
        for malformed_line in ("garbage", "package:", "packages:/x.apk=com.example", "package:com.example"):
            run_mock.return_value = completed(stdout=f"package:/a.apk=com.ok\n{malformed_line}\n")
            with (
                self.subTest(malformed_line=malformed_line),
                self.assertRaisesRegex(AdbError, "malformed package line"),
            ):
                list_package_base_paths(SERIAL)

    def test_raises_adb_error_when_a_package_name_is_invalid(self, run_mock) -> None:
        for invalid_name in (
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
        ):
            invalid_line = f"package:/system/app/Foo.apk={invalid_name}"
            run_mock.return_value = completed(stdout=f"package:/a.apk=com.ok\n{invalid_line}\n")
            with (
                self.subTest(invalid_name=invalid_name),
                self.assertRaisesRegex(AdbError, "invalid package name") as context,
            ):
                list_package_base_paths(SERIAL)
            self.assertIn(repr(invalid_line), str(context.exception))

    def test_raises_adb_error_when_a_package_is_listed_twice(self, run_mock) -> None:
        run_mock.return_value = completed(
            stdout="package:/a.apk=com.example\npackage:/b.apk=com.other\npackage:/c.apk=com.example\n"
        )
        with self.assertRaisesRegex(AdbError, "com.example.*twice"):
            list_package_base_paths(SERIAL)

    def test_raises_adb_error_when_result_is_empty(self, run_mock) -> None:
        for empty_output in ("", "\n", "\r\n\r\n"):
            run_mock.return_value = completed(stdout=empty_output)
            with self.subTest(empty_output=empty_output), self.assertRaisesRegex(AdbError, "no packages"):
                list_package_base_paths(SERIAL)

    def test_returns_base_paths_in_device_order_split_at_the_last_equals_sign_with_one_adb_call(self, run_mock) -> None:
        run_mock.return_value = completed(
            stdout=(
                "package:/data/app/~~abc==/com.oemservice-xyz==/base.apk=com.oemservice\r\n\r\n"
                "package:/system/app/Example/Example.apk=com.example\n"
                "package:/system/framework/framework-res.apk=android\n"
                "package:/x=y/base.apk=com.under_score.app_2\n"
            )
        )
        self.assertEqual(
            list_package_base_paths(SERIAL),
            {
                "com.oemservice": "/data/app/~~abc==/com.oemservice-xyz==/base.apk",
                "com.example": "/system/app/Example/Example.apk",
                "android": "/system/framework/framework-res.apk",
                "com.under_score.app_2": "/x=y/base.apk",
            },
        )
        self.assertEqual(
            run_mock.call_args_list,
            [expected_call(["adb", "-s", SERIAL, "shell", "pm", "list", "packages", "-f", "-u"], ADB_TIMEOUT_SECONDS)],
        )


@patch(RUN_TARGET)
class ReadPackageApkPathsTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                read_package_apk_paths(serial, "com.example")
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                read_package_apk_paths(serial, "com.example")
        run_mock.assert_not_called()

    def test_rejects_package_name_of_wrong_type(self, run_mock) -> None:
        for package_name in (None, 5, b"com.example", ["com.example"]):
            with self.subTest(package_name=package_name), self.assertRaisesRegex(TypeError, "package_name.*str"):
                read_package_apk_paths(SERIAL, package_name)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_package_name_that_could_carry_syntax_or_an_option(self, run_mock) -> None:
        for package_name in ("", "-a", "com.example;reboot", "com example", "../x", "com.example\n", "$(id)"):
            with self.subTest(package_name=package_name), self.assertRaisesRegex(ValueError, "package_name.*received"):
                read_package_apk_paths(SERIAL, package_name)
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock) -> None:
        for original_error in (
            FileNotFoundError(2, "adb"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=60),
            PermissionError(13, "Permission denied"),
        ):
            run_mock.side_effect = original_error
            with (
                self.subTest(error=original_error),
                self.assertRaisesRegex(AdbError, "pm path com.example.*192.168.77.14:5555") as context,
            ):
                read_package_apk_paths(SERIAL, "com.example")
            self.assertIs(context.exception.__cause__.__cause__, original_error)  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_adb_itself_reports_a_failure(self, run_mock) -> None:
        for adb_message in ("error: device offline", "adb: device 'x' not found"):
            run_mock.return_value = completed(stderr=f"{adb_message}\n", returncode=1)
            with self.subTest(adb_message=adb_message), self.assertRaisesRegex(AdbError, "adb itself failed.*pm path"):
                read_package_apk_paths(SERIAL, "com.example")

    def test_a_package_without_a_path_is_a_problem_and_not_an_error(self, run_mock) -> None:
        run_mock.return_value = completed(returncode=1)
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        self.assertEqual(apk_paths, [])
        self.assertEqual(len(problems), 1)
        self.assertIn("exit status 1", problems[0])
        run_mock.return_value = completed(stdout="\n")
        self.assertEqual(read_package_apk_paths(SERIAL, "com.example"), ([], ["'pm path' printed no APK path"]))

    def test_a_failed_pm_path_is_a_problem_with_the_exit_status_and_the_message(self, run_mock) -> None:
        run_mock.return_value = completed(stderr="Failure [not found]\n", returncode=1)
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        self.assertEqual(apk_paths, [])
        self.assertRegex(problems[0], "exit status 1.*Failure")

    def test_a_malformed_line_is_a_problem_and_the_good_lines_are_kept(self, run_mock) -> None:
        for malformed_line in ("garbage", "package:", "package:data/x.apk", "package:-f", "package: /x.apk", "/x.apk"):
            run_mock.return_value = completed(stdout=f"package:/data/app/base.apk\n{malformed_line}\n")
            with self.subTest(malformed_line=malformed_line):
                apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
                self.assertEqual(apk_paths, ["/data/app/base.apk"])
                self.assertEqual(len(problems), 1)
                self.assertIn(repr(malformed_line), problems[0])

    def test_a_path_with_a_nul_character_is_a_problem(self, run_mock) -> None:
        run_mock.return_value = completed(stdout="package:/data/app/a\x00b.apk\n")
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        self.assertEqual(apk_paths, [])
        self.assertIn("malformed line", problems[0])

    def test_returns_the_base_and_every_split_path_once_in_device_order(self, run_mock) -> None:
        run_mock.return_value = completed(
            stdout=(
                "package:/data/app/~~abc==/com.example-xyz==/base.apk\r\n"
                "package:/data/app/~~abc==/com.example-xyz==/split_config.arm64_v8a.apk\n"
                "\n"
                "package:/data/app/~~abc==/com.example-xyz==/base.apk\n"
                "package:/data/app/~~abc==/com.example-xyz==/split_feature.apk\n"
            )
        )
        self.assertEqual(
            read_package_apk_paths(SERIAL, "com.example"),
            (
                [
                    "/data/app/~~abc==/com.example-xyz==/base.apk",
                    "/data/app/~~abc==/com.example-xyz==/split_config.arm64_v8a.apk",
                    "/data/app/~~abc==/com.example-xyz==/split_feature.apk",
                ],
                [],
            ),
        )
        self.assertEqual(
            run_mock.call_args_list,
            [expected_call(["adb", "-s", SERIAL, "shell", "pm", "path", "com.example"], ADB_TIMEOUT_SECONDS)],
        )

    def test_paths_over_the_limit_are_not_taken_and_are_one_problem_with_their_count(self, run_mock) -> None:
        extra_count = 5
        lines = [f"package:/data/app/{number}/base.apk\n" for number in range(MAX_APK_PATHS_PER_PACKAGE + extra_count)]
        run_mock.return_value = completed(stdout="".join(lines + lines))
        apk_paths, problems = read_package_apk_paths(SERIAL, "com.example")
        self.assertEqual(apk_paths, [line[len("package:") : -1] for line in lines[:MAX_APK_PATHS_PER_PACKAGE]])
        self.assertEqual(len(problems), 1)
        self.assertRegex(problems[0], f"{extra_count} more APK paths.*{MAX_APK_PATHS_PER_PACKAGE}")


@patch(RUN_TARGET)
class ListPackageApkPathsTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                list_package_apk_paths(serial)
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                list_package_apk_paths(serial)
        run_mock.assert_not_called()

    def test_an_error_of_the_package_list_is_not_hidden(self, run_mock) -> None:
        run_mock.return_value = completed(stderr="cmd: Can't find service: package\n", returncode=20)
        with self.assertRaisesRegex(AdbError, "pm list packages.*exit status 20"):
            list_package_apk_paths(SERIAL)

    def test_a_package_name_the_device_made_invalid_never_reaches_pm_path(self, run_mock) -> None:
        run_mock.return_value = completed(stdout="package:/a.apk=com.ok\npackage:/b.apk=com.x;reboot\n")
        with self.assertRaisesRegex(AdbError, "invalid package name"):
            list_package_apk_paths(SERIAL)
        self.assertEqual(run_mock.call_count, 1)

    def test_a_timeout_or_an_adb_style_stderr_line_of_one_package_is_its_problem_and_the_scan_goes_on(
        self, run_mock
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
        self.assertEqual(
            apk_paths_by_package,
            {"com.a": ["/a.apk"], "com.b": ["/b.apk"], "com.c": ["/c.apk"], "com.d": ["/d.apk", "/d_split.apk"]},
        )
        self.assertEqual([package_name for package_name, _ in package_problems], ["com.b", "com.c"])
        self.assertRegex(package_problems[0][1], "pm path com.b.*timed out")
        self.assertRegex(package_problems[1][1], "adb itself failed.*pm path com.c")

    def test_the_scan_stops_when_consecutive_failures_and_the_device_is_no_longer_usable(self, run_mock) -> None:
        names = [f"com.p{number}" for number in range(5)]
        run_mock.side_effect = [
            completed(stdout="".join(f"package:/{name}.apk={name}\n" for name in names)),
            *[subprocess.TimeoutExpired(cmd=["adb"], timeout=60)] * 3,
            completed(stdout="no devices\n", returncode=0),
        ]
        with self.assertRaisesRegex(AdbError, "adb connect"):
            list_package_apk_paths(SERIAL)
        self.assertEqual(run_mock.call_count, 5)

    def test_the_base_path_is_still_listed_when_pm_path_fails_for_the_package(self, run_mock) -> None:
        run_mock.side_effect = [
            completed(stdout="package:/system/app/Gone/Gone.apk=com.gone\n"),
            completed(returncode=1),
        ]
        apk_paths_by_package, package_problems = list_package_apk_paths(SERIAL)
        self.assertEqual(apk_paths_by_package, {"com.gone": ["/system/app/Gone/Gone.apk"]})
        self.assertEqual([package_name for package_name, _ in package_problems], ["com.gone"])
        self.assertIn("exit status 1", package_problems[0][1])

    def test_a_malformed_base_path_is_a_problem_and_the_split_paths_are_kept(self, run_mock) -> None:
        run_mock.side_effect = [
            completed(stdout="package:relative/base.apk=com.bad\n"),
            completed(stdout="package:/data/app/bad/split.apk\n"),
        ]
        apk_paths_by_package, package_problems = list_package_apk_paths(SERIAL)
        self.assertEqual(apk_paths_by_package, {"com.bad": ["/data/app/bad/split.apk"]})
        self.assertEqual([package_name for package_name, _ in package_problems], ["com.bad"])
        self.assertIn("'relative/base.apk'", package_problems[0][1])

    def test_every_package_is_a_key_with_the_base_path_first_and_each_path_once(self, run_mock) -> None:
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
        self.assertEqual(
            apk_paths_by_package,
            {
                "com.base": ["/system/app/Base/Base.apk"],
                "com.gone": ["/system/app/Gone/Gone.apk"],
                "com.split": ["/data/app/s/base.apk", "/data/app/s/split_a.apk"],
            },
        )
        self.assertEqual([package_name for package_name, _ in package_problems], ["com.gone"])
        self.assertEqual(
            [item.args[0][-3:] for item in run_mock.call_args_list[1:]],
            [["pm", "path", "com.base"], ["pm", "path", "com.gone"], ["pm", "path", "com.split"]],
        )


@patch(RUN_TARGET)
class PullFileTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                pull_file(serial, "/system/app/Foo.apk", Path("Foo.apk"))
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                pull_file(serial, "/system/app/Foo.apk", Path("Foo.apk"))
        run_mock.assert_not_called()

    def test_rejects_device_path_of_wrong_type(self, run_mock) -> None:
        for device_path in (None, 5, b"/system/app/Foo.apk", Path("/system/app/Foo.apk"), ["/system"], True):
            with self.subTest(device_path=device_path), self.assertRaisesRegex(TypeError, "device_path.*str.*received"):
                pull_file(SERIAL, device_path, Path("Foo.apk"))  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_device_path_that_is_not_absolute(self, run_mock) -> None:
        for device_path in ("", "system/app/Foo.apk", "./Foo.apk", "-a", "--help", " /system/app/Foo.apk"):
            with (
                self.subTest(device_path=device_path),
                self.assertRaisesRegex(ValueError, "device_path.*absolute.*received"),
            ):
                pull_file(SERIAL, device_path, Path("Foo.apk"))
        run_mock.assert_not_called()

    def test_raises_adb_error_when_device_path_contains_a_nul_byte(self, run_mock) -> None:
        run_mock.return_value = completed()
        device_path = "/data/app/evil\x00.apk"
        with self.assertRaisesRegex(AdbError, "NUL") as context:
            pull_file(SERIAL, device_path, Path("Foo.apk"))
        self.assertIn(repr(device_path), str(context.exception))
        self.assertIn(SERIAL, str(context.exception))
        run_mock.assert_not_called()

    def test_rejects_host_path_of_wrong_type(self, run_mock) -> None:
        for host_path in (None, 5, "Foo.apk", b"Foo.apk", ["Foo.apk"]):
            with self.subTest(host_path=host_path), self.assertRaisesRegex(TypeError, "host_path.*Path.*received"):
                pull_file(SERIAL, "/system/app/Foo.apk", host_path)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock) -> None:
        for original_error in (
            FileNotFoundError(2, "adb"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=600),
            PermissionError(13, "Permission denied"),
        ):
            run_mock.side_effect = original_error
            with (
                self.subTest(error=original_error),
                self.assertRaisesRegex(AdbError, "pull /system/app/Foo.apk.*192.168.77.14:5555") as context,
            ):
                pull_file(SERIAL, "/system/app/Foo.apk", Path("Foo.apk"))
            self.assertIs(context.exception.__cause__.__cause__, original_error)  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_pull_exits_non_zero(self, run_mock) -> None:
        run_mock.return_value = completed(
            stderr="adb: error: failed to stat remote object '/system/app/Foo.apk': No such file or directory\n",
            returncode=1,
        )
        with self.assertRaisesRegex(AdbError, "pull /system/app/Foo.apk.*exit status 1.*No such file"):
            pull_file(SERIAL, "/system/app/Foo.apk", Path("Foo.apk"))

    def test_raises_adb_error_when_host_file_is_missing_after_pull(self, run_mock) -> None:
        run_mock.return_value = completed(stdout="1 file pulled\n")
        with tempfile.TemporaryDirectory() as temporary_directory:
            host_path = Path(temporary_directory) / "Foo.apk"
            with self.assertRaisesRegex(AdbError, "pull /system/app/Foo.apk.*Foo.apk does not exist"):
                pull_file(SERIAL, "/system/app/Foo.apk", host_path)

    def test_returns_none_when_file_is_pulled(self, run_mock) -> None:
        with tempfile.TemporaryDirectory() as temporary_directory:
            host_path = Path(temporary_directory) / "Xcpe.apk"

            def create_host_file(*_arguments: object, **_keywords: object) -> subprocess.CompletedProcess[bytes]:
                host_path.write_bytes(b"apk")
                return completed(stdout="1 file pulled, 0 skipped.\n")

            run_mock.side_effect = create_host_file
            device_path = "/data/app/~~abc==/com.example-xyz==/base.apk"
            self.assertIsNone(pull_file(SERIAL, device_path, host_path))
            self.assertEqual(
                run_mock.call_args_list,
                [expected_call(["adb", "-s", SERIAL, "pull", device_path, str(host_path)], PULL_TIMEOUT_SECONDS)],
            )


@patch(RUN_TARGET)
class DeviceHasCommandTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                device_has_command(serial, "sha256sum")
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                device_has_command(serial, "sha256sum")
        run_mock.assert_not_called()

    def test_rejects_command_name_of_wrong_type(self, run_mock) -> None:
        for command_name in (None, 5, b"sha256sum", ["sha256sum"], True):
            with (
                self.subTest(command_name=command_name),
                self.assertRaisesRegex(TypeError, "command_name.*str.*received"),
            ):
                device_has_command(SERIAL, command_name)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_command_name_of_wrong_shape(self, run_mock) -> None:
        for command_name in (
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
        ):
            with (
                self.subTest(command_name=command_name),
                self.assertRaisesRegex(ValueError, "command_name.*lower-case letters, digits.*received"),
            ):
                device_has_command(SERIAL, command_name)
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock) -> None:
        for original_error in (
            FileNotFoundError(2, "adb"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=60),
            PermissionError(13, "Permission denied"),
        ):
            run_mock.side_effect = original_error
            with (
                self.subTest(error=original_error),
                self.assertRaisesRegex(AdbError, "command -v sha256sum.*192.168.77.14:5555") as context,
            ):
                device_has_command(SERIAL, "sha256sum")
            self.assertIs(context.exception.__cause__.__cause__, original_error)  # ty: ignore[missing-union-attribute]

    def test_returns_true_when_command_exists(self, run_mock) -> None:
        run_mock.return_value = completed(stdout="/system/bin/sha256sum\n")
        self.assertIs(device_has_command(SERIAL, "sha256sum"), True)
        self.assertEqual(
            run_mock.call_args_list,
            [expected_call(["adb", "-s", SERIAL, "shell", "command", "-v", "sha256sum"], ADB_TIMEOUT_SECONDS)],
        )

    def test_raises_adb_error_when_result_is_not_a_clear_answer(self, run_mock) -> None:
        for result, expected_fragment in (
            (completed(stderr=f"error: device '{SERIAL}' not found\n", returncode=1), "not found"),
            (completed(stderr="error: device offline\n", returncode=1), "device offline"),
            (completed(stderr="adb: error: connection reset\n", returncode=255), "connection reset"),
            (completed(stderr="error: closed\n", returncode=0), "closed"),
            (completed(stdout="/system/bin/sha256sum\n", returncode=1), "/system/bin/sha256sum"),
            (completed(returncode=0), "exit status 0"),
            (completed(stdout="\n", returncode=0), "exit status 0"),
        ):
            run_mock.return_value = result
            with (
                self.subTest(result=result),
                self.assertRaisesRegex(AdbError, "command -v sha256sum.*192.168.77.14:5555.*exit status") as context,
            ):
                device_has_command(SERIAL, "sha256sum")
            self.assertIn(expected_fragment, str(context.exception))

    def test_returns_false_when_command_is_missing(self, run_mock) -> None:
        for returncode in (1, 127):
            run_mock.return_value = completed(returncode=returncode)
            with self.subTest(returncode=returncode):
                self.assertIs(device_has_command(SERIAL, "sha256sum"), False)


@patch(RUN_TARGET)
class HashDeviceFilesTest(unittest.TestCase):
    def test_rejects_serial_of_wrong_type(self, run_mock) -> None:
        for serial in WRONG_TYPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(TypeError, "serial.*str.*received"):
                hash_device_files(serial, ("/system",))
        run_mock.assert_not_called()

    def test_rejects_serial_of_wrong_shape(self, run_mock) -> None:
        for serial in WRONG_SHAPE_SERIALS:
            with self.subTest(serial=serial), self.assertRaisesRegex(ValueError, "serial.*host:port.*received"):
                hash_device_files(serial, ("/system",))
        run_mock.assert_not_called()

    def test_rejects_directories_of_wrong_type(self, run_mock) -> None:
        for directories in (None, "/system", ["/system"], {"/system"}, b"/system", 5):
            with (
                self.subTest(directories=directories),
                self.assertRaisesRegex(TypeError, "directories.*tuple.*received"),
            ):
                hash_device_files(SERIAL, directories)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_directory_elements_of_wrong_type(self, run_mock) -> None:
        for directories in (("/system", 5), (None,), (b"/system",), (Path("/system"),), ("/system", ["/vendor"])):
            with (
                self.subTest(directories=directories),
                self.assertRaisesRegex(TypeError, "directories.*every element.*str.*received"),
            ):
                hash_device_files(SERIAL, directories)  # ty: ignore[invalid-argument-type]
        run_mock.assert_not_called()

    def test_rejects_empty_directories(self, run_mock) -> None:
        with self.assertRaisesRegex(ValueError, "directories.*at least one"):
            hash_device_files(SERIAL, ())
        run_mock.assert_not_called()

    def test_rejects_directories_of_wrong_shape(self, run_mock) -> None:
        for directory in (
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
        ):
            with (
                self.subTest(directory=directory),
                self.assertRaisesRegex(ValueError, "directories.*absolute.*letters, digits.*received"),
            ):
                hash_device_files(SERIAL, ("/system", directory))
        run_mock.assert_not_called()

    def test_raises_adb_error_when_adb_cannot_be_run(self, run_mock) -> None:
        for original_error in (
            FileNotFoundError(2, "adb"),
            subprocess.TimeoutExpired(cmd=["adb"], timeout=1800),
            PermissionError(13, "Permission denied"),
        ):
            run_mock.side_effect = original_error
            with (
                self.subTest(error=original_error),
                self.assertRaisesRegex(AdbError, "sha256sum.*192.168.77.14:5555") as context,
            ):
                hash_device_files(SERIAL, ("/system",))
            self.assertIs(context.exception.__cause__.__cause__, original_error)  # ty: ignore[missing-union-attribute]

    def test_raises_adb_error_when_there_is_no_stdout(self, run_mock) -> None:
        for result in (
            completed(stderr="find: '/system': Permission denied\n", returncode=1),
            completed(returncode=1),
            completed(),
            completed(stdout="\n"),
        ):
            run_mock.return_value = result
            with self.subTest(result=result), self.assertRaisesRegex(AdbError, "192.168.77.14:5555 produced no output"):
                hash_device_files(SERIAL, ("/system",))

    def test_raises_adb_error_when_adb_itself_fails(self, run_mock) -> None:
        for result, failure_line in (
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
        ):
            run_mock.return_value = result
            with (
                self.subTest(result=result),
                self.assertRaisesRegex(AdbError, "adb itself failed.*192.168.77.14:5555") as context,
            ):
                hash_device_files(SERIAL, ("/system",))
            self.assertIn(repr(failure_line), str(context.exception))

    def test_returns_every_hash_when_a_path_is_repeated(self, run_mock) -> None:
        run_mock.return_value = completed(
            stdout=(
                f"{SHA256_KNOWN_BAD}  /system/app/evil.apk\n"
                f"{SHA256_ONE}  /system/bin/sh\n"
                f"{SHA256_TWO}  /system/app/evil.apk\n"
            )
        )
        hashes, problems = hash_device_files(SERIAL, ("/system",))
        self.assertEqual(
            hashes,
            [
                (SHA256_KNOWN_BAD, "/system/app/evil.apk"),
                (SHA256_ONE, "/system/bin/sh"),
                (SHA256_TWO, "/system/app/evil.apk"),
            ],
        )
        self.assertEqual(problems, [])

    def test_returns_hashes_and_problems_for_mixed_output(self, run_mock) -> None:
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
        self.assertEqual(
            hashes,
            [
                (SHA256_ONE, "/system/bin/sh"),
                (SHA256_TWO, "/system/priv-app/Xcpe/Xcpe=1.apk"),
            ],
        )
        self.assertEqual(
            problems,
            [
                "this line is garbage",
                f"{'A' * 64}  /system/uppercase-hash",
                f"{'b' * 63}  /system/short-hash",
                f"{'b' * 64} /system/one-space",
                f"{'b' * 64}  ",
                "find: '/system_ext': No such file or directory",
                "find: '/data/local/tmp/private': Permission denied",
            ],
        )

    def test_returns_hashes_without_problems_for_clean_output(self, run_mock) -> None:
        run_mock.return_value = completed(
            stdout=f"{SHA256_ONE}  /system/bin/sh\r\n{SHA256_TWO}  /vendor/lib/my file.so\r\n"
        )
        hashes, problems = hash_device_files(SERIAL, SWEEP_DIRECTORIES)
        self.assertEqual(hashes, [(SHA256_ONE, "/system/bin/sh"), (SHA256_TWO, "/vendor/lib/my file.so")])
        self.assertEqual(problems, [])
        self.assertEqual(
            run_mock.call_args_list,
            [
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
            ],
        )


if __name__ == "__main__":
    unittest.main()
