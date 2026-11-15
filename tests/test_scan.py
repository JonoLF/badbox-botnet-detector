import contextlib
import dataclasses
import hashlib
import io
import tempfile
import threading
import unittest
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any
from unittest import mock

from videostrong_botnet_detector import scan
from videostrong_botnet_detector.adb import AdbError
from videostrong_botnet_detector.apk import ApkFormatError
from videostrong_botnet_detector.indicators import (
    CertificateFingerprint,
    CertificateTarget,
    FileObservable,
    Indicators,
    NetworkObservable,
    NetworkObservableKind,
    SdkIdentifier,
)
from videostrong_botnet_detector.network import (
    NetworkCaptureError,
    NetworkMatch,
    NetworkObservation,
    ObservationKind,
)
from videostrong_botnet_detector.scan import (
    COVERAGE_LIMITS,
    Finding,
    FindingKind,
    ScanAbortedError,
    ScanResult,
    UncheckedItem,
    add_network_check,
    check_apk,
    check_device_file_hashes,
    check_installed_packages,
    check_network_capture,
    check_ota_certificates,
    escape_text,
    exit_status_for,
    format_conclusion_section,
    format_coverage_limits_section,
    format_coverage_section,
    format_device_section,
    format_findings_section,
    format_indicator_section,
    format_network_section,
    format_report,
    format_unchecked_section,
    raise_if_aborted,
    scan_device,
)

# Every adb function that scan.py calls is patched, so no test starts a process or touches a device.
SERIAL = "192.168.77.14:5555"
NON_STRING_VALUES: tuple[Any, ...] = (None, 123, True, b"bytes", ["list"], object())
NON_PATH_VALUES: tuple[Any, ...] = (None, 123, "path", b"path", ["path"], object())
NON_INDICATORS_VALUES: tuple[Any, ...] = (None, 123, "indicators", [], {}, object())

BAD_APK_BYTES = b"the bad apk"
BAD_APK_SHA256 = hashlib.sha256(BAD_APK_BYTES).hexdigest()
BAD_ENTRY_BYTES = b"bad entry bytes"
BAD_ENTRY_SHA256 = hashlib.sha256(BAD_ENTRY_BYTES).hexdigest()
BAD_CERTIFICATE = b"bad signer certificate"
BAD_CERTIFICATE_SHA256 = hashlib.sha256(BAD_CERTIFICATE).hexdigest()
BAD_OTA_DER = b"bad ota certificate"
BAD_OTA_SHA256 = hashlib.sha256(BAD_OTA_DER).hexdigest()
BAD_OTA_PEM = "-----BEGIN CERTIFICATE-----\nYmFkIG90YSBjZXJ0aWZpY2F0ZQ==\n-----END CERTIFICATE-----\n"
SWEPT_SHA256 = "e" * 64
SDK_IDENTIFIER = "bad-sdk-key-123"
PACKAGE_NAME = "com.oemservice"
INSTALLED_APK_PATH = "/system/priv-app/Xcpe/Xcpe.apk"

INDICATORS = Indicators(
    file_observables=(
        FileObservable(PACKAGE_NAME, "1.2.0", "2025", "f" * 64, "x.cpe MQTT backdoor"),
        FileObservable("bad.apk", "1", "2025", BAD_APK_SHA256, "bad apk file"),
        FileObservable("bad.bin", "2", "2025", BAD_ENTRY_SHA256, "bad entry file"),
        FileObservable("swept.bin", "3", "2025", SWEPT_SHA256, "swept file"),
    ),
    certificate_fingerprints=(
        CertificateFingerprint("Yoka app signer", CertificateTarget.APK_SIGNER, BAD_CERTIFICATE_SHA256, "signer row"),
        CertificateFingerprint("OTA ZIP cert", CertificateTarget.OTA, BAD_OTA_SHA256, "ota row"),
        CertificateFingerprint("Backup router TLS", CertificateTarget.SERVER_TLS, "1" * 64, "tls row"),
    ),
    sdk_identifiers=(SdkIdentifier("Bad SDK", SDK_IDENTIFIER),),
    package_names=frozenset({PACKAGE_NAME}),
    network_observables=(
        NetworkObservable("Nexus", NetworkObservableKind.DOMAIN, "bad.example", "domain row", "bad.example", None),
    ),
)
NO_INDICATORS = Indicators((), (), (), frozenset(), ())

DNS_OBSERVATION = NetworkObservation(
    ObservationKind.DNS_QUERY, "2026-11-15 10:00:00.000001", "192.168.77.14", "192.168.77.1", 53, "bad.example", "A"
)
TCP_OBSERVATION = NetworkObservation(
    ObservationKind.TCP_CONNECTION, "2026-11-15 11:00:00.000001", "192.168.77.14", "121.4.8.146", 22345, None, None
)
PRIVATE_UDP_OBSERVATION = NetworkObservation(
    ObservationKind.UDP_PACKET, "2026-11-15 09:00:00.000001", "192.168.77.14", "192.168.77.1", 123, None, None
)
DNS_MATCH = NetworkMatch(DNS_OBSERVATION, INDICATORS.network_observables[0])
REAL_START = datetime(2026, 11, 15, 8, 0, 0, tzinfo=timezone(timedelta(hours=2)))
REAL_END = REAL_START + timedelta(hours=2)


def zip_bytes(entries: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)
    return buffer.getvalue()


def pull_writing(content: bytes):
    def pull(serial: str, device_path: str, host_path: Path) -> None:
        host_path.write_bytes(content)

    return pull


def make_result(**overrides: Any) -> ScanResult:
    values: dict[str, Any] = {
        "device_serial": SERIAL,
        "device_model": "model",
        "android_version": "12",
        "build_fingerprint": "fingerprint",
        "indicators": INDICATORS,
        "package_count": 0,
        "apk_file_count": 0,
        "apk_entry_count": 0,
        "swept_file_count": 0,
        "signer_certificate_count": 0,
        "ota_certificate_count": 0,
        "findings": (),
        "unchecked_items": (),
        "coverage_limits": COVERAGE_LIMITS,
        "capture_path": None,
        "capture_period": None,
        "dns_query_count": 0,
        "connection_attempt_count": 0,
        "queried_names": (),
        "destinations": (),
        "external_destinations": (),
        "network_matches": (),
        "unclassified_capture_line_count": 0,
    }
    values.update(overrides)
    return ScanResult(**values)


class CheckInstalledPackagesTest(unittest.TestCase):
    def test_wrong_type_of_package_apk_paths_raises_type_error(self) -> None:
        for value in (None, [], "text", {"a"}, (("a", ["/b"]),)):
            with self.subTest(value=value), self.assertRaises(TypeError):
                check_installed_packages(value, INDICATORS)  # ty: ignore[invalid-argument-type]

    def test_non_string_key_or_non_list_of_strings_raises_type_error(self) -> None:
        for value in ({1: ["/a"]}, {"a": "/a"}, {"a": None}, {"a": ("/a",)}, {"a": [1]}, {"a": ["/a", None]}):
            with self.subTest(value=value), self.assertRaises(TypeError):
                check_installed_packages(value, INDICATORS)  # ty: ignore[invalid-argument-type]

    def test_wrong_type_of_indicators_raises_type_error(self) -> None:
        for value in NON_INDICATORS_VALUES:
            with self.subTest(value=value), self.assertRaises(TypeError):
                check_installed_packages({}, value)

    def test_published_package_name_gives_a_finding_labelled_weaker_than_a_hash(self) -> None:
        findings = check_installed_packages({PACKAGE_NAME: [INSTALLED_APK_PATH], "com.other": ["/x.apk"]}, INDICATORS)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].kind, FindingKind.PACKAGE_NAME)
        self.assertEqual(findings[0].indicator_value, PACKAGE_NAME)
        self.assertIn(INSTALLED_APK_PATH, findings[0].location)
        self.assertIn("weaker evidence than a file hash match", findings[0].description)
        self.assertIn("x.cpe MQTT backdoor", findings[0].description)

    def test_no_matching_package_gives_no_finding(self) -> None:
        self.assertEqual(check_installed_packages({"com.other": ["/x.apk"]}, INDICATORS), [])

    def test_the_location_of_a_finding_names_the_package_and_every_apk_path_including_splits(self) -> None:
        findings = check_installed_packages({PACKAGE_NAME: [INSTALLED_APK_PATH, "/data/app/split_a.apk"]}, INDICATORS)
        self.assertEqual(findings[0].location, f"package {PACKAGE_NAME} at {INSTALLED_APK_PATH}, /data/app/split_a.apk")

    def test_a_package_whose_paths_could_not_be_read_still_gives_a_finding(self) -> None:
        findings = check_installed_packages({PACKAGE_NAME: [], "com.other": []}, INDICATORS)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, f"package {PACKAGE_NAME} at no APK path could be read")


class CheckApkTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.host_apk_path = Path(self.directory.name) / "apk_0.apk"

    def run_check(self, indicators: Indicators = INDICATORS) -> tuple[list[Finding], list[UncheckedItem], int, int]:
        return check_apk(SERIAL, PACKAGE_NAME, INSTALLED_APK_PATH, indicators, self.host_apk_path)

    def test_wrong_argument_types_raise_type_error(self) -> None:
        good = (SERIAL, PACKAGE_NAME, INSTALLED_APK_PATH, INDICATORS, self.host_apk_path)
        wrong_values = (NON_STRING_VALUES, NON_STRING_VALUES, NON_STRING_VALUES, NON_INDICATORS_VALUES, NON_PATH_VALUES)
        for position, values in enumerate(wrong_values):
            for value in values:
                arguments = list(good)
                arguments[position] = value
                with (
                    self.subTest(position=position, value=value),
                    mock.patch.object(scan.adb, "pull_file") as pull_file,
                    self.assertRaises(TypeError),
                ):
                    check_apk(*arguments)  # ty: ignore[invalid-argument-type]
                pull_file.assert_not_called()

    def test_failed_pull_is_recorded_as_unchecked(self) -> None:
        with mock.patch.object(scan.adb, "pull_file", side_effect=AdbError("no such file")):
            findings, unchecked_items, entry_count, certificate_count = self.run_check()
        self.assertEqual((findings, entry_count, certificate_count), ([], 0, 0))
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("no such file", unchecked_items[0].cause)

    def test_unreadable_zip_is_unchecked_but_the_file_hash_and_signers_still_run(self) -> None:
        with (
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(BAD_APK_BYTES)),
            mock.patch.object(scan.apk, "read_signer_certificates", side_effect=ApkFormatError("not a zip")),
        ):
            findings, unchecked_items, entry_count, _ = self.run_check()
        self.assertEqual([finding.kind for finding in findings], [FindingKind.FILE_HASH])
        self.assertEqual(entry_count, 0)
        self.assertEqual(len(unchecked_items), 2)
        self.assertTrue(any("ZIP archive" in item.cause for item in unchecked_items))
        self.assertTrue(any("not a zip" in item.cause for item in unchecked_items))

    def test_unreadable_entry_is_unchecked_and_the_next_entry_is_still_read(self) -> None:
        content = zip_bytes({"first.bin": b"first", "second.bin": BAD_ENTRY_BYTES})
        original_open = zipfile.ZipFile.open

        def open_failing_on_first(archive: zipfile.ZipFile, entry: Any, *arguments: Any, **keywords: Any) -> Any:
            if getattr(entry, "filename", entry) == "first.bin":
                raise zipfile.BadZipFile("bad CRC")
            return original_open(archive, entry, *arguments, **keywords)

        with (
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)),
            mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), [])),
            mock.patch.object(zipfile.ZipFile, "open", open_failing_on_first),
        ):
            findings, unchecked_items, entry_count, _ = self.run_check()
        self.assertEqual(entry_count, 1)
        self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("bad CRC", unchecked_items[0].cause)

    def test_zip_error_that_is_not_a_bad_zip_file_error_is_unchecked_and_the_other_checks_still_run(self) -> None:
        for error in (
            UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
            ValueError("negative seek value"),
        ):
            with (
                self.subTest(error=error),
                mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(BAD_APK_BYTES)),
                mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), [])) as read_signers,
                mock.patch.object(scan.zipfile, "ZipFile", side_effect=error),
            ):
                findings, unchecked_items, entry_count, _ = self.run_check()
            read_signers.assert_called_once()
            self.assertEqual([finding.kind for finding in findings], [FindingKind.FILE_HASH])
            self.assertEqual(entry_count, 0)
            self.assertEqual(len(unchecked_items), 1)
            self.assertIn("ZIP archive", unchecked_items[0].cause)

    def test_entry_that_fails_with_a_value_error_or_memory_error_is_unchecked_and_the_next_entry_is_read(self) -> None:
        content = zip_bytes({"first.bin": b"first", "second.bin": BAD_ENTRY_BYTES})
        original_open = zipfile.ZipFile.open
        for error in (ValueError("negative seek value"), MemoryError("too big")):

            def open_failing_on_first(
                archive: zipfile.ZipFile, entry: Any, *arguments: Any, failure: Exception = error, **keywords: Any
            ) -> Any:
                if getattr(entry, "filename", entry) == "first.bin":
                    raise failure
                return original_open(archive, entry, *arguments, **keywords)

            with (
                self.subTest(error=error),
                mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)),
                mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), [])),
                mock.patch.object(zipfile.ZipFile, "open", open_failing_on_first),
            ):
                findings, unchecked_items, entry_count, _ = self.run_check()
            self.assertEqual(entry_count, 1)
            self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])
            self.assertEqual(len(unchecked_items), 1)
            self.assertIn("first.bin", unchecked_items[0].subject)

    def test_an_entry_is_read_in_chunks_and_an_identifier_across_a_chunk_boundary_is_found(self) -> None:
        identifier_bytes = SDK_IDENTIFIER.encode("ascii")
        for encoded in (identifier_bytes, SDK_IDENTIFIER.encode("utf-16-le")):
            content = zip_bytes({"classes.dex": b"xxxxxxx" + encoded + b"yyyyy"})
            with (
                self.subTest(encoded=encoded),
                mock.patch.object(scan, "ENTRY_CHUNK_BYTES", 4),
                mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)),
                mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), [])),
                mock.patch.object(
                    zipfile.ZipFile, "read", side_effect=AssertionError("an entry must not be read whole")
                ),
            ):
                findings, unchecked_items, _, _ = self.run_check()
            self.assertEqual([finding.kind for finding in findings], [FindingKind.SDK_IDENTIFIER])
            self.assertEqual(unchecked_items, [])

    def test_the_hash_of_an_entry_read_in_chunks_is_the_hash_of_the_whole_entry(self) -> None:
        content = zip_bytes({"bad.bin": BAD_ENTRY_BYTES})
        with (
            mock.patch.object(scan, "ENTRY_CHUNK_BYTES", 3),
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)),
            mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), [])),
        ):
            findings, _, _, _ = self.run_check()
        self.assertEqual([finding.indicator_value for finding in findings], [BAD_ENTRY_SHA256])

    def test_a_directory_entry_that_carries_data_is_read_and_an_empty_one_is_skipped(self) -> None:
        content = zip_bytes({"assets/payload.bin/": BAD_ENTRY_BYTES, "empty/": b""})
        with (
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)),
            mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), [])),
        ):
            findings, unchecked_items, entry_count, _ = self.run_check()
        self.assertEqual((entry_count, unchecked_items), (1, []))
        self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])

    def test_signer_problems_are_recorded_as_unchecked(self) -> None:
        with (
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(zip_bytes({"a": b"a"}))),
            mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), ["v1 block damaged"])),
        ):
            _, unchecked_items, _, _ = self.run_check()
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("v1 block damaged", unchecked_items[0].cause)

    def test_every_kind_of_match_is_found_and_the_copy_is_deleted(self) -> None:
        content = zip_bytes({"dir/": b"", "bad.bin": BAD_ENTRY_BYTES, "classes.dex": b"xx" + SDK_IDENTIFIER.encode()})
        with (
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)) as pull_file,
            mock.patch.object(
                scan.apk, "read_signer_certificates", return_value=(frozenset({BAD_CERTIFICATE}), [])
            ) as read_signers,
        ):
            findings, unchecked_items, entry_count, certificate_count = self.run_check()
        pull_file.assert_called_once_with(SERIAL, INSTALLED_APK_PATH, self.host_apk_path)
        read_signers.assert_called_once_with(self.host_apk_path)
        self.assertEqual(unchecked_items, [])
        self.assertEqual((entry_count, certificate_count), (2, 1))
        self.assertEqual(
            sorted(finding.kind.name for finding in findings),
            ["APK_ENTRY_HASH", "APK_SIGNER_CERTIFICATE", "SDK_IDENTIFIER"],
        )
        signer_finding = next(finding for finding in findings if finding.kind is FindingKind.APK_SIGNER_CERTIFICATE)
        self.assertEqual(signer_finding.indicator_value, BAD_CERTIFICATE_SHA256)
        self.assertIn("Yoka app signer", signer_finding.description)
        self.assertFalse(self.host_apk_path.exists())

    def test_apk_file_hash_match_is_a_finding(self) -> None:
        with (
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(BAD_APK_BYTES)),
            mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), [])),
        ):
            findings, _, _, _ = self.run_check()
        self.assertEqual(findings[0].kind, FindingKind.FILE_HASH)
        self.assertEqual(findings[0].indicator_value, BAD_APK_SHA256)
        self.assertIn("bad apk file", findings[0].description)

    def test_clean_apk_gives_no_findings(self) -> None:
        with (
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(zip_bytes({"a": b"clean"}))),
            mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset({b"other"}), [])),
        ):
            result = self.run_check()
        self.assertEqual(result, ([], [], 1, 1))


def encrypted_zip_bytes(entry_name: str) -> bytes:
    """Return a ZIP archive whose one entry carries the encryption flag, so reading it asks for a password."""
    content = bytearray(zip_bytes({entry_name: b"secret"}))
    # ZipFile resets the flags when it writes, so the encryption bit is set in both headers afterwards.
    content[6] |= 0x1
    central_header_start = content.index(b"PK\x01\x02")
    content[central_header_start + 8] |= 0x1
    return bytes(content)


class CheckNestedArchivesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.host_apk_path = Path(self.directory.name) / "apk_0.apk"

    def run_check(self, content: bytes, **limits: int) -> tuple[list[Finding], list[UncheckedItem], int, int]:
        with contextlib.ExitStack() as stack:
            for name, value in limits.items():
                stack.enter_context(mock.patch.object(scan, name, value))
            stack.enter_context(mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)))
            stack.enter_context(mock.patch.object(scan.apk, "read_signer_certificates", return_value=(frozenset(), [])))
            return check_apk(SERIAL, PACKAGE_NAME, INSTALLED_APK_PATH, INDICATORS, self.host_apk_path)

    def test_an_entry_of_a_nested_archive_is_hashed_and_its_location_shows_the_whole_path(self) -> None:
        content = zip_bytes({"lib/inner.jar": zip_bytes({"deep/bad.bin": BAD_ENTRY_BYTES})})
        findings, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual(unchecked_items, [])
        self.assertEqual(entry_count, 2)
        self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])
        self.assertEqual(
            findings[0].location,
            f"{PACKAGE_NAME} ({INSTALLED_APK_PATH}) entry 'lib/inner.jar' entry 'deep/bad.bin'",
        )

    def test_an_sdk_identifier_in_a_nested_archive_is_found_also_across_a_chunk_boundary(self) -> None:
        content = zip_bytes({"a.zip": zip_bytes({"classes.dex": b"xxxxxxx" + SDK_IDENTIFIER.encode() + b"yy"})})
        findings, unchecked_items, _, _ = self.run_check(content, ENTRY_CHUNK_BYTES=4)
        self.assertEqual(unchecked_items, [])
        # A stored archive shows the identifier in the outer entry as well.
        self.assertEqual([finding.kind for finding in findings], [FindingKind.SDK_IDENTIFIER] * 2)
        self.assertTrue(any("entry 'a.zip' entry 'classes.dex'" in finding.location for finding in findings))

    def test_a_nested_archive_is_recognised_by_content_whatever_its_name(self) -> None:
        content = zip_bytes({"res/raw/blob.dat": zip_bytes({"bad.bin": BAD_ENTRY_BYTES})})
        findings, _, entry_count, _ = self.run_check(content)
        self.assertEqual(entry_count, 2)
        self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])

    def test_archives_nested_several_levels_deep_are_checked(self) -> None:
        innermost = zip_bytes({"bad.bin": BAD_ENTRY_BYTES})
        content = zip_bytes({"one.jar": zip_bytes({"two.aar": zip_bytes({"three.apk": innermost})})})
        findings, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual(unchecked_items, [])
        self.assertEqual(entry_count, 4)
        expected_path = "entry 'one.jar' entry 'two.aar' entry 'three.apk' entry 'bad.bin'"
        self.assertTrue(findings[0].location.endswith(expected_path))

    def test_an_archive_nested_deeper_than_the_limit_is_unchecked_and_the_scan_continues(self) -> None:
        one = zip_bytes({"two.jar": zip_bytes({"bad.bin": BAD_ENTRY_BYTES}), "ok.txt": b"ok"})
        content = zip_bytes({"one.jar": one, "bad.bin": BAD_ENTRY_BYTES})
        findings, unchecked_items, entry_count, _ = self.run_check(content, NESTED_ARCHIVE_MAXIMUM_DEPTH=1)
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("entry 'one.jar' entry 'two.jar'", unchecked_items[0].subject)
        self.assertIn("depth", unchecked_items[0].cause)
        # one.jar, two.jar, ok.txt and bad.bin; the content of two.jar is not read.
        self.assertEqual(entry_count, 4)
        self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])

    def test_an_archive_that_holds_itself_stops_at_the_depth_limit(self) -> None:
        level = zip_bytes({"leaf.bin": b"leaf"})
        for _ in range(scan.NESTED_ARCHIVE_MAXIMUM_DEPTH + 3):
            level = zip_bytes({"again.zip": level})
        _, unchecked_items, _, _ = self.run_check(level)
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("depth", unchecked_items[0].cause)

    def test_a_zip_bomb_stops_at_the_size_limit_and_is_recorded_with_its_location(self) -> None:
        bomb = zip_bytes({"zeros.bin": bytes(50_000)})
        content = zip_bytes({"bomb.jar": bomb, "after.txt": b"after"})
        limits = {"APK_TOTAL_MAXIMUM_BYTES": 10_000, "ENTRY_CHUNK_BYTES": 1000}
        findings, unchecked_items, _, _ = self.run_check(content, **limits)
        self.assertEqual(findings, [])
        self.assertTrue(unchecked_items)
        self.assertTrue(any("bomb.jar" in item.subject for item in unchecked_items))
        self.assertTrue(all("size" in item.cause for item in unchecked_items))

    def test_the_size_limit_covers_everything_read_for_one_apk_and_the_next_apk_starts_afresh(self) -> None:
        content = zip_bytes({"a.bin": bytes(300), "b.bin": bytes(300), "c.bin": bytes(300)})
        _, unchecked_items, entry_count, _ = self.run_check(content, APK_TOTAL_MAXIMUM_BYTES=500)
        self.assertEqual(entry_count, 1)
        self.assertTrue(unchecked_items)
        _, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual((entry_count, unchecked_items), (3, []))

    def test_a_damaged_nested_archive_is_unchecked_with_its_location_and_the_next_entry_is_read(self) -> None:
        damaged = zip_bytes({"x": b"x" * 100})[:-10]
        content = zip_bytes({"broken.jar": damaged, "no_name_hint.dat": damaged, "bad.bin": BAD_ENTRY_BYTES})
        findings, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual(entry_count, 3)
        self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])
        self.assertEqual(len(unchecked_items), 2)
        self.assertIn("entry 'broken.jar'", unchecked_items[0].subject)
        self.assertIn("entry 'no_name_hint.dat'", unchecked_items[1].subject)
        self.assertTrue(all("nested archive" in item.cause for item in unchecked_items))

    def test_an_entry_without_the_zip_signature_is_an_ordinary_file_whatever_its_name_is(self) -> None:
        names = ("named.jar", "named.zip", "named.apk", "named.aar", "NAMED.JAR")
        content = zip_bytes({name: b"not an archive at all" for name in names} | {"bad.bin": BAD_ENTRY_BYTES})
        findings, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual(unchecked_items, [])
        self.assertEqual(entry_count, len(names) + 1)
        self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])

    def test_an_entry_with_an_archive_name_but_no_signature_is_still_hashed_and_searched(self) -> None:
        almost_archive_bytes = zip_bytes({"x": b"x"})[1:]
        content = zip_bytes(
            {
                "payload.jar": BAD_ENTRY_BYTES,
                "sdk.zip": b"xx" + SDK_IDENTIFIER.encode() + b"yy",
                "second.apk": almost_archive_bytes,
            }
        )
        findings, unchecked_items, entry_count, _ = self.run_check(content, ENTRY_CHUNK_BYTES=4)
        self.assertEqual(unchecked_items, [])
        self.assertEqual(entry_count, 3)
        self.assertEqual(
            sorted((finding.kind.value, finding.location.rsplit(" ", 1)[-1]) for finding in findings),
            [("apk_entry_hash", "'payload.jar'"), ("sdk_identifier", "'sdk.zip'")],
        )

    def test_a_plain_entry_with_an_archive_name_below_the_depth_limit_is_not_recorded_as_too_deep(self) -> None:
        content = zip_bytes({"plain.jar": b"not an archive at all"})
        _, unchecked_items, entry_count, _ = self.run_check(content, NESTED_ARCHIVE_MAXIMUM_DEPTH=0)
        self.assertEqual((unchecked_items, entry_count), ([], 1))

    def test_an_entry_with_the_signature_that_is_not_an_archive_is_unchecked_and_still_hashed(self) -> None:
        content = zip_bytes({"data.txt": b"PK\x03\x04 but nothing else", "bad.bin": BAD_ENTRY_BYTES})
        findings, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual(entry_count, 2)
        self.assertEqual([finding.kind for finding in findings], [FindingKind.APK_ENTRY_HASH])
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("entry 'data.txt'", unchecked_items[0].subject)
        self.assertIn("could not open the nested archive", unchecked_items[0].cause)

    def test_an_entry_with_the_signature_at_a_deeper_level_is_found_by_content_alone(self) -> None:
        content = zip_bytes({"a.bin": zip_bytes({"b.bin": zip_bytes({"bad.bin": BAD_ENTRY_BYTES})})})
        findings, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual((unchecked_items, entry_count), ([], 3))
        self.assertEqual(len(findings), 1)

    def test_an_encrypted_entry_inside_a_nested_archive_is_unchecked_and_the_others_are_read(self) -> None:
        inner = zip_bytes({"ok.txt": b"ok"})
        content = zip_bytes({"locked.jar": encrypted_zip_bytes("secret.bin"), "plain.jar": inner})
        _, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual(entry_count, 3)
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("entry 'locked.jar' entry 'secret.bin'", unchecked_items[0].subject)

    def test_control_characters_in_nested_names_do_not_reach_the_report_raw(self) -> None:
        content = zip_bytes({"\x1b[2Jouter.jar": zip_bytes({"\x1b]0;inner\x07.bin": BAD_ENTRY_BYTES})})
        findings, _, _, _ = self.run_check(content)
        self.assertEqual(len(findings), 1)
        self.assertNotIn("\x1b", findings[0].location)
        report_text = "\n".join(format_findings_section(make_result(findings=tuple(findings))))
        self.assertNotIn("\x1b", report_text)
        self.assertNotIn("\x07", report_text)

    def test_a_nested_archive_is_never_read_whole_and_its_temporary_copy_is_closed(self) -> None:
        content = zip_bytes({"a.jar": zip_bytes({"bad.bin": BAD_ENTRY_BYTES})})
        with mock.patch.object(zipfile.ZipFile, "read", side_effect=AssertionError("an entry must not be read whole")):
            # The chunk must hold the 4 bytes of the signature, because the first chunk decides.
            findings, unchecked_items, _, _ = self.run_check(content, ENTRY_CHUNK_BYTES=5)
        self.assertEqual(unchecked_items, [])
        self.assertEqual(len(findings), 1)

    def test_a_nested_archive_that_fails_while_it_is_read_is_closed_and_unchecked(self) -> None:
        content = zip_bytes({"a.jar": zip_bytes({"x": b"x"}), "b.txt": b"b"})
        original_open = zipfile.ZipFile.open

        def open_failing_on_a(archive: zipfile.ZipFile, entry: Any, *arguments: Any, **keywords: Any) -> Any:
            if getattr(entry, "filename", entry) == "a.jar":
                raise MemoryError("too big")
            return original_open(archive, entry, *arguments, **keywords)

        with mock.patch.object(zipfile.ZipFile, "open", open_failing_on_a):
            _, unchecked_items, entry_count, _ = self.run_check(content)
        self.assertEqual(entry_count, 1)
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("a.jar", unchecked_items[0].subject)


class CheckOtaCertificatesTest(unittest.TestCase):
    def setUp(self) -> None:
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.host_archive_path = Path(self.directory.name) / "otacerts.zip"

    def run_check(self) -> tuple[list[Finding], list[UncheckedItem], int]:
        return check_ota_certificates(SERIAL, INDICATORS, self.host_archive_path)

    def test_wrong_argument_types_raise_type_error(self) -> None:
        for value in NON_STRING_VALUES:
            with self.subTest(serial=value), self.assertRaises(TypeError):
                check_ota_certificates(value, INDICATORS, self.host_archive_path)
        for value in NON_INDICATORS_VALUES:
            with self.subTest(indicators=value), self.assertRaises(TypeError):
                check_ota_certificates(SERIAL, value, self.host_archive_path)
        for value in NON_PATH_VALUES:
            with self.subTest(path=value), self.assertRaises(TypeError):
                check_ota_certificates(SERIAL, INDICATORS, value)

    def test_failed_pull_is_recorded_as_unchecked(self) -> None:
        with mock.patch.object(scan.adb, "pull_file", side_effect=AdbError("denied")):
            findings, unchecked_items, certificate_count = self.run_check()
        self.assertEqual((findings, certificate_count), ([], 0))
        self.assertIn("denied", unchecked_items[0].cause)

    def test_archive_that_is_not_a_zip_is_unchecked(self) -> None:
        with mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(b"not a zip")):
            findings, unchecked_items, certificate_count = self.run_check()
        self.assertEqual((findings, certificate_count), ([], 0))
        self.assertIn("could not open the archive", unchecked_items[0].cause)

    def test_entry_that_is_not_pem_is_unchecked_and_the_next_entry_is_still_read(self) -> None:
        content = zip_bytes({"broken": b"no pem here", "good": BAD_OTA_PEM.encode()})
        with mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)):
            findings, unchecked_items, certificate_count = self.run_check()
        self.assertEqual(certificate_count, 1)
        self.assertEqual(len(findings), 1)
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("broken", unchecked_items[0].subject)

    def test_archive_that_fails_to_open_with_a_value_error_is_unchecked(self) -> None:
        with (
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(b"x")),
            mock.patch.object(scan.zipfile, "ZipFile", side_effect=ValueError("negative seek value")),
        ):
            findings, unchecked_items, certificate_count = self.run_check()
        self.assertEqual((findings, certificate_count), ([], 0))
        self.assertIn("could not open the archive", unchecked_items[0].cause)
        self.assertFalse(self.host_archive_path.exists())

    def test_entry_that_is_too_large_or_fails_to_read_is_unchecked_and_the_next_entry_is_still_read(self) -> None:
        content = zip_bytes({"huge": b"A" * 100, "good": BAD_OTA_PEM.encode()})
        with (
            mock.patch.object(scan, "OTA_ENTRY_MAXIMUM_BYTES", len(BAD_OTA_PEM)),
            mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)),
        ):
            findings, unchecked_items, certificate_count = self.run_check()
        self.assertEqual((len(findings), certificate_count), (1, 1))
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("huge", unchecked_items[0].subject)

    def test_every_certificate_of_an_entry_is_compared_and_text_outside_the_blocks_is_unchecked(self) -> None:
        other_pem = "-----BEGIN CERTIFICATE-----\nb3RoZXI=\n-----END CERTIFICATE-----\n"
        content = zip_bytes(
            {"both.pem": (other_pem + BAD_OTA_PEM).encode(), "extra.pem": (BAD_OTA_PEM + "junk\n").encode()}
        )
        with mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)):
            findings, unchecked_items, certificate_count = self.run_check()
        self.assertEqual(certificate_count, 3)
        self.assertEqual([finding.indicator_value for finding in findings], [BAD_OTA_SHA256, BAD_OTA_SHA256])
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("extra.pem", unchecked_items[0].subject)
        self.assertIn("outside", unchecked_items[0].cause)

    def test_a_directory_entry_that_carries_data_is_read(self) -> None:
        content = zip_bytes({"dir/": b"", "ota.pem/": BAD_OTA_PEM.encode()})
        with mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)):
            findings, unchecked_items, certificate_count = self.run_check()
        self.assertEqual((len(findings), unchecked_items, certificate_count), (1, [], 1))

    def test_published_ota_certificate_is_a_finding_and_the_copy_is_deleted(self) -> None:
        content = zip_bytes({"ota.pem": BAD_OTA_PEM.encode()})
        with mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(content)) as pull_file:
            findings, unchecked_items, certificate_count = self.run_check()
        pull_file.assert_called_once_with(SERIAL, scan.OTA_CERTIFICATES_DEVICE_PATH, self.host_archive_path)
        self.assertEqual((unchecked_items, certificate_count), ([], 1))
        self.assertEqual(findings[0].kind, FindingKind.OTA_CERTIFICATE)
        self.assertEqual(findings[0].indicator_value, BAD_OTA_SHA256)
        self.assertIn("OTA ZIP cert", findings[0].description)
        self.assertFalse(self.host_archive_path.exists())

    def test_other_certificate_gives_no_finding(self) -> None:
        other_pem = "-----BEGIN CERTIFICATE-----\nb3RoZXI=\n-----END CERTIFICATE-----\n"
        with mock.patch.object(scan.adb, "pull_file", side_effect=pull_writing(zip_bytes({"o": other_pem.encode()}))):
            self.assertEqual(self.run_check(), ([], [], 1))


class CheckDeviceFileHashesTest(unittest.TestCase):
    def test_wrong_argument_types_raise_type_error(self) -> None:
        for value in NON_STRING_VALUES:
            with self.subTest(serial=value), self.assertRaises(TypeError):
                check_device_file_hashes(value, INDICATORS)
        for value in NON_INDICATORS_VALUES:
            with self.subTest(indicators=value), self.assertRaises(TypeError):
                check_device_file_hashes(SERIAL, value)

    def test_missing_hash_command_is_one_unchecked_item_and_no_sweep_runs(self) -> None:
        with (
            mock.patch.object(scan.adb, "device_has_command", return_value=False),
            mock.patch.object(scan.adb, "hash_device_files") as hash_device_files,
        ):
            findings, unchecked_items, swept_file_count = check_device_file_hashes(SERIAL, INDICATORS)
        hash_device_files.assert_not_called()
        self.assertEqual((findings, swept_file_count), ([], 0))
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("sha256sum", unchecked_items[0].cause)

    def test_adb_failure_on_the_command_check_or_the_sweep_is_unchecked(self) -> None:
        with mock.patch.object(scan.adb, "device_has_command", side_effect=AdbError("offline")):
            _, unchecked_items, _ = check_device_file_hashes(SERIAL, INDICATORS)
        self.assertIn("offline", unchecked_items[0].cause)
        with (
            mock.patch.object(scan.adb, "device_has_command", return_value=True),
            mock.patch.object(scan.adb, "hash_device_files", side_effect=AdbError("sweep died")),
        ):
            _, unchecked_items, swept_file_count = check_device_file_hashes(SERIAL, INDICATORS)
        self.assertIn("sweep died", unchecked_items[0].cause)
        self.assertEqual(swept_file_count, 0)

    def test_matching_hash_is_a_finding_and_sweep_problems_are_unchecked(self) -> None:
        hashes_with_paths = [(SWEPT_SHA256, "/system/bin/swept"), ("0" * 64, "/system/bin/clean")]
        with (
            mock.patch.object(scan.adb, "device_has_command", return_value=True),
            mock.patch.object(
                scan.adb, "hash_device_files", return_value=(hashes_with_paths, ["find: /vendor/x: denied"])
            ) as hash_device_files,
        ):
            findings, unchecked_items, swept_file_count = check_device_file_hashes(SERIAL, INDICATORS)
        hash_device_files.assert_called_once_with(SERIAL, scan.adb.SWEEP_DIRECTORIES)
        self.assertEqual(swept_file_count, 2)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].location, "/system/bin/swept")
        self.assertIn("swept file", findings[0].description)
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("find: /vendor/x: denied", unchecked_items[0].cause)


class CheckNetworkCaptureTest(unittest.TestCase):
    CAPTURE_PATH = Path("capture.log")

    def test_wrong_argument_types_raise_type_error(self) -> None:
        for value in NON_PATH_VALUES:
            with self.subTest(path=value), self.assertRaises(TypeError):
                check_network_capture(value, INDICATORS)
        for value in NON_INDICATORS_VALUES:
            with self.subTest(indicators=value), self.assertRaises(TypeError):
                check_network_capture(self.CAPTURE_PATH, value)

    def test_unreadable_capture_is_unchecked(self) -> None:
        with mock.patch.object(scan.network, "read_capture", side_effect=NetworkCaptureError("no file")):
            findings, unchecked_items, observations, matches, unclassified = check_network_capture(
                self.CAPTURE_PATH, INDICATORS
            )
        self.assertEqual((findings, observations, matches, unclassified), ([], (), (), 0))
        self.assertIn("no file", unchecked_items[0].cause)
        self.assertTrue(unchecked_items[0].cause.startswith(scan.CAPTURE_UNREADABLE_CAUSE_PREFIX))

    def test_a_capture_without_one_classified_packet_is_unchecked(self) -> None:
        with mock.patch.object(scan.network, "read_capture", return_value=((), 4)):
            findings, unchecked_items, observations, _, unclassified = check_network_capture(
                self.CAPTURE_PATH, INDICATORS
            )
        self.assertEqual((findings, observations, unclassified), ([], (), 4))
        self.assertEqual(len(unchecked_items), 1)
        self.assertIn("no classified packet", unchecked_items[0].cause)
        self.assertFalse(unchecked_items[0].cause.startswith(scan.CAPTURE_UNREADABLE_CAUSE_PREFIX))

    def test_unexpected_error_from_the_parser_is_not_hidden(self) -> None:
        with (
            mock.patch.object(scan.network, "read_capture", side_effect=RuntimeError("parser crashed")),
            self.assertRaises(RuntimeError),
        ):
            check_network_capture(self.CAPTURE_PATH, INDICATORS)

    def test_match_gives_a_finding_with_the_observable_and_its_context(self) -> None:
        with mock.patch.object(
            scan.network, "read_capture", return_value=((DNS_OBSERVATION, TCP_OBSERVATION), 3)
        ) as read_capture:
            findings, unchecked_items, observations, matches, unclassified = check_network_capture(
                self.CAPTURE_PATH, INDICATORS
            )
        read_capture.assert_called_once_with(self.CAPTURE_PATH)
        self.assertEqual(unchecked_items, [])
        self.assertEqual((observations, matches, unclassified), ((DNS_OBSERVATION, TCP_OBSERVATION), (DNS_MATCH,), 3))
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].kind, FindingKind.NETWORK)
        self.assertEqual(findings[0].indicator_value, "bad.example")
        self.assertIn("bad.example", findings[0].location)
        self.assertIn("domain row", findings[0].description)


class ScanDeviceTest(unittest.TestCase):
    PROPERTIES = {
        "ro.product.model": "LEAP-S1",
        "ro.build.version.release": "12",
        "ro.build.fingerprint": "build/fingerprint",
    }

    def test_wrong_argument_types_raise_type_error(self) -> None:
        with mock.patch.object(scan.adb, "connect_device") as connect_device:
            for value in NON_STRING_VALUES:
                with self.subTest(serial=value), self.assertRaises(TypeError):
                    scan_device(value, INDICATORS, 0)
            for value in NON_INDICATORS_VALUES:
                with self.subTest(indicators=value), self.assertRaises(TypeError):
                    scan_device(SERIAL, value, 0)
            for value in (None, "0", 1.5, True):
                with self.subTest(bar_position=value), self.assertRaises(TypeError):
                    scan_device(SERIAL, INDICATORS, value)  # ty: ignore[invalid-argument-type]
            with self.assertRaises(ValueError):
                scan_device(SERIAL, INDICATORS, -1)
        connect_device.assert_not_called()

    def test_connection_and_listing_errors_are_not_hidden(self) -> None:
        with (
            mock.patch.object(scan.adb, "connect_device", side_effect=AdbError("refused")),
            self.assertRaises(AdbError),
        ):
            scan_device(SERIAL, INDICATORS, 0)
        with (
            mock.patch.object(scan.adb, "connect_device"),
            mock.patch.object(scan.adb, "read_device_property", return_value="x"),
            mock.patch.object(scan.adb, "list_package_apk_paths", side_effect=AdbError("no pm")),
            self.assertRaises(AdbError),
        ):
            scan_device(SERIAL, INDICATORS, 0)

    def test_bar_is_closed_when_a_check_fails(self) -> None:
        with (
            mock.patch.object(scan.adb, "connect_device"),
            mock.patch.object(scan.adb, "read_device_property", return_value="x"),
            mock.patch.object(scan.adb, "list_package_apk_paths", return_value=({"com.good": ["/a.apk"]}, [])),
            mock.patch.object(scan, "check_apk", return_value=([], [], 0, 0)),
            mock.patch.object(scan, "check_ota_certificates", return_value=([], [], 0)),
            mock.patch.object(scan, "check_device_file_hashes", side_effect=RuntimeError("crashed")),
            mock.patch.object(scan, "tqdm") as fake_tqdm,
            self.assertRaises(RuntimeError),
        ):
            scan_device(SERIAL, INDICATORS, 0)
        fake_tqdm.return_value.close.assert_called_once_with()

    def test_a_check_of_one_apk_that_fails_is_unchecked_and_the_next_package_is_still_checked(self) -> None:
        def fake_check_apk(serial: str, package_name: str, device_apk_path: str, indicators: Indicators, host: Path):
            if package_name == "com.a":
                raise ValueError("negative seek value")
            return [Finding(FindingKind.FILE_HASH, "loc", "hash", "desc")], [], 1, 0

        with (
            mock.patch.object(scan.adb, "connect_device"),
            mock.patch.object(scan.adb, "read_device_property", return_value="x"),
            mock.patch.object(
                scan.adb, "list_package_apk_paths", return_value=({"com.a": ["/a.apk"], "com.b": ["/b.apk"]}, [])
            ),
            mock.patch.object(scan, "check_apk", side_effect=fake_check_apk),
            mock.patch.object(scan, "check_ota_certificates", return_value=([], [], 0)),
            mock.patch.object(scan, "check_device_file_hashes", return_value=([], [], 0)),
            mock.patch.object(scan, "tqdm") as fake_tqdm,
        ):
            result = scan_device(SERIAL, INDICATORS, 0)
        self.assertEqual(len(result.findings), 1)
        self.assertEqual(len(result.unchecked_items), 1)
        self.assertIn("com.a", result.unchecked_items[0].subject)
        self.assertIn("/a.apk", result.unchecked_items[0].subject)
        self.assertIn("negative seek value", result.unchecked_items[0].cause)
        self.assertEqual((result.apk_file_count, result.apk_entry_count), (1, 1))
        self.assertEqual(fake_tqdm.return_value.update.call_count, 4)

    def run_scan(self, bar_position: int = 0) -> tuple[ScanResult, mock.MagicMock]:
        package_apk_paths = {
            PACKAGE_NAME: [INSTALLED_APK_PATH],
            "com.good": ["/system/app/Good.apk"],
            "com.split": ["/data/app/s/base.apk", "/data/app/s/split_a.apk"],
            "com.gone": [],
        }
        package_problems = [("com.gone", "'pm path' printed no APK path")]
        apk_names: list[str] = []
        checked_files: list[tuple[str, str]] = []

        def fake_check_apk(serial: str, package_name: str, device_apk_path: str, indicators: Indicators, host: Path):
            apk_names.append(host.name)
            checked_files.append((package_name, device_apk_path))
            if package_name == "com.good":
                return [], [UncheckedItem("com.good", "pull failed")], 0, 0
            return [Finding(FindingKind.FILE_HASH, "loc", "hash", "desc")], [], 4, 2

        with (
            mock.patch.object(scan.adb, "connect_device") as connect_device,
            mock.patch.object(scan.adb, "read_device_property", side_effect=lambda _, name: self.PROPERTIES[name]),
            mock.patch.object(scan.adb, "list_package_apk_paths", return_value=(package_apk_paths, package_problems)),
            mock.patch.object(scan, "check_apk", side_effect=fake_check_apk),
            mock.patch.object(scan, "check_ota_certificates", return_value=([], [], 1)),
            mock.patch.object(scan, "check_device_file_hashes", return_value=([], [], 7)),
            mock.patch.object(scan, "check_network_capture") as check_network,
            mock.patch.object(scan, "tqdm") as fake_tqdm,
        ):
            result = scan_device(SERIAL, INDICATORS, bar_position)
        connect_device.assert_called_once_with(SERIAL)
        check_network.assert_not_called()
        # The host names must be chosen by the scan and never come from the package names or paths of the device.
        self.assertEqual(apk_names, ["apk_0.apk", "apk_1.apk", "apk_2.apk", "apk_3.apk"])
        # Every file of every package is checked, a split as well as a base; a package with no path has no file.
        self.assertEqual(
            checked_files,
            [
                ("com.good", "/system/app/Good.apk"),
                (PACKAGE_NAME, INSTALLED_APK_PATH),
                ("com.split", "/data/app/s/base.apk"),
                ("com.split", "/data/app/s/split_a.apk"),
            ],
        )
        return result, fake_tqdm

    def test_result_has_no_network_part(self) -> None:
        result, _ = self.run_scan()
        self.assertEqual((result.device_model, result.android_version), ("LEAP-S1", "12"))
        self.assertEqual(result.build_fingerprint, "build/fingerprint")
        self.assertEqual(result.package_count, 4)
        self.assertEqual(result.apk_listed_file_count, 4)
        self.assertEqual((result.apk_file_count, result.apk_entry_count, result.signer_certificate_count), (3, 12, 6))
        self.assertEqual((result.swept_file_count, result.ota_certificate_count), (7, 1))
        finding_kinds = [finding.kind for finding in result.findings]
        self.assertEqual(finding_kinds, [FindingKind.PACKAGE_NAME] + [FindingKind.FILE_HASH] * 3)
        self.assertEqual(
            result.unchecked_items,
            (
                UncheckedItem(
                    "com.gone (pm path)",
                    "the APK paths could not be read completely: 'pm path' printed no APK path",
                ),
                UncheckedItem("com.good", "pull failed"),
            ),
        )
        self.assertEqual(result.coverage_limits, COVERAGE_LIMITS)
        self.assertIsNone(result.capture_path)
        self.assertIsNone(result.capture_period)
        self.assertEqual((result.dns_query_count, result.connection_attempt_count), (0, 0))
        self.assertEqual((result.destinations, result.external_destinations), ((), ()))

    def test_bar_counts_one_step_per_apk_file_plus_the_ota_check_and_the_sweep(self) -> None:
        _, fake_tqdm = self.run_scan(bar_position=3)
        fake_tqdm.assert_called_once_with(total=6, position=3, desc="Device checks", unit="step")
        bar = fake_tqdm.return_value
        self.assertEqual(bar.update.call_count, 6)
        postfixes = [call.args[0] for call in bar.set_postfix_str.call_args_list]
        self.assertEqual(
            postfixes, ["com.good", PACKAGE_NAME, "com.split", "com.split", "OTA certificates", "partition sweep"]
        )
        bar.close.assert_called_once_with()


class RaiseIfAbortedTest(unittest.TestCase):
    def test_a_value_that_is_not_an_event_or_none_raises_type_error(self) -> None:
        for value in (0, 1, True, "event", b"event", [], object()):
            with self.subTest(value=value), self.assertRaises(TypeError):
                raise_if_aborted(value)  # ty: ignore[invalid-argument-type]

    def test_a_signal_that_cannot_be_read_is_not_hidden(self) -> None:
        signal = mock.MagicMock(spec=threading.Event)
        signal.is_set.side_effect = RuntimeError("broken signal")
        with self.assertRaises(RuntimeError):
            raise_if_aborted(signal)

    def test_no_signal_and_an_unset_signal_do_nothing_and_a_set_signal_raises_the_abort_error(self) -> None:
        raise_if_aborted(None)
        raise_if_aborted(threading.Event())
        signal = threading.Event()
        signal.set()
        with self.assertRaises(ScanAbortedError):
            raise_if_aborted(signal)

    def test_the_abort_error_is_not_an_adb_error(self) -> None:
        self.assertFalse(issubclass(ScanAbortedError, AdbError))


class ScanDeviceAbortTest(unittest.TestCase):
    def setUp(self) -> None:
        self.abort_signal = threading.Event()
        self.host_paths: list[Path] = []
        self.check_apk_calls: list[str] = []
        self.on_check_apk = lambda package_name: None
        self.on_ota = lambda: None

        def fake_check_apk(serial: str, package_name: str, device_apk_path: str, indicators: Indicators, host: Path):
            self.host_paths.append(host)
            self.check_apk_calls.append(package_name)
            host.write_bytes(b"copy")
            self.on_check_apk(package_name)
            return [Finding(FindingKind.FILE_HASH, "loc", "hash", "desc")], [], 1, 0

        def fake_check_ota(serial: str, indicators: Indicators, host: Path):
            self.on_ota()
            return [], [], 1

        patchers = {
            "connect_device": mock.patch.object(scan.adb, "connect_device"),
            "read_device_property": mock.patch.object(scan.adb, "read_device_property", return_value="x"),
            "list_package_apk_paths": mock.patch.object(
                scan.adb, "list_package_apk_paths", return_value=({"com.a": ["/a.apk"], "com.b": ["/b.apk"]}, [])
            ),
            "check_apk": mock.patch.object(scan, "check_apk", side_effect=fake_check_apk),
            "check_ota_certificates": mock.patch.object(scan, "check_ota_certificates", side_effect=fake_check_ota),
            "check_device_file_hashes": mock.patch.object(scan, "check_device_file_hashes", return_value=([], [], 3)),
            "tqdm": mock.patch.object(scan, "tqdm"),
        }
        self.fakes = {name: patcher.start() for name, patcher in patchers.items()}
        self.addCleanup(mock.patch.stopall)

    def scan(self, **keywords: Any) -> ScanResult:
        return scan_device(SERIAL, INDICATORS, 0, **keywords)

    def test_a_signal_that_is_not_an_event_or_none_raises_type_error_before_the_device_is_touched(self) -> None:
        for value in (0, 1, True, "event", [], object()):
            with self.subTest(value=value), self.assertRaises(TypeError):
                self.scan(abort_signal=value)
        self.fakes["connect_device"].assert_not_called()

    def test_a_signal_that_is_set_before_the_first_apk_stops_before_any_apk_and_makes_no_bar(self) -> None:
        self.abort_signal.set()
        with self.assertRaises(ScanAbortedError):
            self.scan(abort_signal=self.abort_signal)
        self.assertEqual(self.check_apk_calls, [])
        self.fakes["check_ota_certificates"].assert_not_called()
        self.fakes["check_device_file_hashes"].assert_not_called()
        self.fakes["tqdm"].assert_not_called()

    def test_a_signal_that_is_set_before_the_call_stops_before_any_adb_work(self) -> None:
        self.abort_signal.set()
        with self.assertRaises(ScanAbortedError):
            self.scan(abort_signal=self.abort_signal)
        self.fakes["connect_device"].assert_not_called()
        self.fakes["read_device_property"].assert_not_called()
        self.fakes["list_package_apk_paths"].assert_not_called()

    def test_a_signal_set_during_the_last_apk_stops_before_the_ota_check(self) -> None:
        self.on_check_apk = lambda package_name: self.abort_signal.set() if package_name == "com.b" else None
        with self.assertRaises(ScanAbortedError):
            self.scan(abort_signal=self.abort_signal)
        self.assertEqual(self.check_apk_calls, ["com.a", "com.b"])
        self.fakes["check_ota_certificates"].assert_not_called()
        self.fakes["check_device_file_hashes"].assert_not_called()
        self.fakes["tqdm"].return_value.close.assert_called_once_with()
        self.assertFalse(self.host_paths[0].parent.exists())

    def test_an_aborted_scan_keeps_the_findings_that_it_already_made(self) -> None:
        self.on_check_apk = lambda package_name: self.abort_signal.set()
        with self.assertRaises(ScanAbortedError) as raised:
            self.scan(abort_signal=self.abort_signal)
        self.assertEqual(raised.exception.findings, (Finding(FindingKind.FILE_HASH, "loc", "hash", "desc"),))

    def test_a_scan_that_is_aborted_before_any_work_has_no_findings(self) -> None:
        self.abort_signal.set()
        with self.assertRaises(ScanAbortedError) as raised:
            self.scan(abort_signal=self.abort_signal)
        self.assertEqual(raised.exception.findings, ())

    def test_a_signal_set_during_an_apk_stops_before_the_next_apk_and_removes_the_temporary_directory(self) -> None:
        self.on_check_apk = lambda package_name: self.abort_signal.set()
        with self.assertRaises(ScanAbortedError):
            self.scan(abort_signal=self.abort_signal)
        self.assertEqual(self.check_apk_calls, ["com.a"])
        self.fakes["check_ota_certificates"].assert_not_called()
        self.fakes["check_device_file_hashes"].assert_not_called()
        self.fakes["tqdm"].return_value.close.assert_called_once_with()
        self.assertFalse(self.host_paths[0].parent.exists())

    def test_a_signal_that_is_set_during_the_ota_check_stops_before_the_sweep(self) -> None:
        self.on_ota = self.abort_signal.set
        with self.assertRaises(ScanAbortedError):
            self.scan(abort_signal=self.abort_signal)
        self.assertEqual(self.check_apk_calls, ["com.a", "com.b"])
        self.fakes["check_device_file_hashes"].assert_not_called()
        self.fakes["tqdm"].return_value.close.assert_called_once_with()
        self.assertFalse(self.host_paths[0].parent.exists())

    def test_an_error_of_a_check_is_still_raised_as_itself_when_a_signal_is_given(self) -> None:
        self.fakes["check_device_file_hashes"].side_effect = RuntimeError("crashed")
        with self.assertRaises(RuntimeError):
            self.scan(abort_signal=self.abort_signal)
        self.fakes["tqdm"].return_value.close.assert_called_once_with()

    def test_a_signal_that_is_never_set_gives_the_complete_result(self) -> None:
        result = self.scan(abort_signal=self.abort_signal)
        self.assertEqual(self.check_apk_calls, ["com.a", "com.b"])
        self.assertEqual((len(result.findings), result.apk_file_count, result.swept_file_count), (2, 2, 3))
        self.assertEqual(result.ota_certificate_count, 1)

    def test_no_signal_gives_the_same_complete_result(self) -> None:
        result = self.scan()
        self.assertEqual((len(result.findings), result.apk_file_count, result.swept_file_count), (2, 2, 3))


class AddNetworkCheckTest(unittest.TestCase):
    CAPTURE_PATH = Path("capture.log")
    OBSERVATIONS = (DNS_OBSERVATION, TCP_OBSERVATION, PRIVATE_UDP_OBSERVATION)

    def test_wrong_argument_types_raise_type_error(self) -> None:
        for value in (None, 0, "result", [], object()):
            with self.subTest(device_result=value), self.assertRaises(TypeError):
                add_network_check(value, self.CAPTURE_PATH)  # ty: ignore[invalid-argument-type]
        for value in NON_PATH_VALUES:
            with self.subTest(capture_path=value), self.assertRaises(TypeError):
                add_network_check(make_result(), value)
        for value in (None, 1, "yes"):
            with self.subTest(completed=value), self.assertRaises(TypeError):
                add_network_check(make_result(), self.CAPTURE_PATH, value)  # ty: ignore[invalid-argument-type]

    def test_a_result_that_already_has_a_network_part_is_refused(self) -> None:
        with self.assertRaises(ValueError):
            add_network_check(make_result(capture_path=Path("first.log")), self.CAPTURE_PATH)

    def test_unexpected_error_of_the_check_is_not_hidden(self) -> None:
        with (
            mock.patch.object(scan, "check_network_capture", side_effect=RuntimeError("crashed")),
            self.assertRaises(RuntimeError),
        ):
            add_network_check(make_result(), self.CAPTURE_PATH)

    def add(self, capture_completed_full_period: bool = True) -> ScanResult:
        capture_finding = Finding(FindingKind.NETWORK, "loc", "bad.example", "domain row")
        device_result = make_result(
            findings=(Finding(FindingKind.FILE_HASH, "a", "b", "c"),), unchecked_items=(UncheckedItem("x", "y"),)
        )
        with mock.patch.object(
            scan, "check_network_capture", return_value=([capture_finding], [], self.OBSERVATIONS, (DNS_MATCH,), 5)
        ) as check_network:
            result = add_network_check(device_result, self.CAPTURE_PATH, capture_completed_full_period)
        check_network.assert_called_once_with(self.CAPTURE_PATH, INDICATORS)
        self.assertEqual(result.findings[0], device_result.findings[0])
        self.assertEqual(result.findings[1], capture_finding)
        return result

    def test_network_part_is_added_and_the_device_part_is_kept(self) -> None:
        result = self.add()
        self.assertEqual(result.device_model, "model")
        self.assertEqual(result.capture_path, self.CAPTURE_PATH)
        self.assertEqual(result.capture_period, (PRIVATE_UDP_OBSERVATION.timestamp, TCP_OBSERVATION.timestamp))
        self.assertEqual((result.dns_query_count, result.connection_attempt_count), (1, 2))
        self.assertEqual(result.queried_names, ("bad.example",))
        self.assertEqual(result.network_matches, (DNS_MATCH,))
        self.assertEqual(result.unclassified_capture_line_count, 5)
        self.assertEqual(result.unchecked_items, (UncheckedItem("x", "y"),))

    def test_other_packets_are_not_counted_as_connection_attempts(self) -> None:
        other_packet = dataclasses.replace(TCP_OBSERVATION, kind=ObservationKind.OTHER_PACKET)
        with mock.patch.object(
            scan, "check_network_capture", return_value=([], [], (DNS_OBSERVATION, other_packet), (), 0)
        ):
            result = add_network_check(make_result(), self.CAPTURE_PATH)
        self.assertEqual((result.dns_query_count, result.connection_attempt_count), (1, 0))
        self.assertIn("121.4.8.146:22345", result.destinations)

    def test_an_unreadable_capture_is_recorded_as_not_read(self) -> None:
        with mock.patch.object(scan.network, "read_capture", side_effect=NetworkCaptureError("no file")):
            unreadable = add_network_check(make_result(), self.CAPTURE_PATH)
        self.assertFalse(unreadable.capture_readable)
        self.assertEqual(len(unreadable.unchecked_items), 1)
        with mock.patch.object(scan.network, "read_capture", return_value=((), 0)):
            empty = add_network_check(make_result(), self.CAPTURE_PATH)
        self.assertTrue(empty.capture_readable)
        self.assertTrue(self.add().capture_readable)

    def test_every_destination_is_kept_and_the_external_ones_are_marked(self) -> None:
        result = self.add()
        self.assertEqual(result.destinations, ("121.4.8.146:22345", "192.168.77.1:123", "192.168.77.1:53"))
        self.assertEqual(result.external_destinations, ("121.4.8.146:22345",))

    def test_the_real_capture_period_is_kept_when_given(self) -> None:
        with mock.patch.object(scan, "check_network_capture", return_value=([], [], self.OBSERVATIONS, (), 0)):
            result = add_network_check(make_result(), self.CAPTURE_PATH, True, REAL_START, REAL_END)
        self.assertEqual((result.capture_start_time, result.capture_end_time), (REAL_START, REAL_END))
        self.assertEqual(result.capture_period, (PRIVATE_UDP_OBSERVATION.timestamp, TCP_OBSERVATION.timestamp))
        unknown = self.add()
        self.assertEqual((unknown.capture_start_time, unknown.capture_end_time), (None, None))

    def test_a_bad_real_capture_period_is_refused(self) -> None:
        naive_start = REAL_START.replace(tzinfo=None)
        cases: tuple[tuple[Any, Any, type[Exception]], ...] = (
            (REAL_START, None, ValueError),
            (None, REAL_END, ValueError),
            ("2026-11-15", REAL_END, TypeError),
            (REAL_START, 5, TypeError),
            (naive_start, REAL_END, ValueError),
            (REAL_END, REAL_START, ValueError),
        )
        for start, end, error_type in cases:
            with self.subTest(start=start, end=end), self.assertRaises(error_type):
                add_network_check(make_result(), self.CAPTURE_PATH, True, start, end)  # ty: ignore[invalid-argument-type]

    def test_a_capture_that_ended_early_is_an_unchecked_item(self) -> None:
        result = self.add(capture_completed_full_period=False)
        self.assertEqual(result.unchecked_items[0], UncheckedItem("x", "y"))
        self.assertEqual(result.unchecked_items[1].subject, str(self.CAPTURE_PATH))
        self.assertIn("ended before its full period", result.unchecked_items[1].cause)
        self.assertEqual(len(result.unchecked_items), 2)
        self.assertEqual(len(self.add().unchecked_items), 1)


class ExitStatusForTest(unittest.TestCase):
    def test_wrong_type_raises_type_error(self) -> None:
        for value in (None, 0, "result", [], object()):
            with self.subTest(value=value), self.assertRaises(TypeError):
                exit_status_for(value)  # ty: ignore[invalid-argument-type]

    def test_clean_scan_is_zero_and_coverage_limits_do_not_change_it(self) -> None:
        self.assertEqual(exit_status_for(make_result()), 0)
        self.assertGreater(len(make_result().coverage_limits), 0)

    def test_finding_is_one(self) -> None:
        result = make_result(findings=(Finding(FindingKind.PACKAGE_NAME, "a", "b", "c"),))
        self.assertEqual(exit_status_for(result), 1)

    def test_unchecked_item_is_two(self) -> None:
        self.assertEqual(exit_status_for(make_result(unchecked_items=(UncheckedItem("a", "b"),))), 2)

    def test_finding_with_an_unchecked_item_is_one(self) -> None:
        result = make_result(
            findings=(Finding(FindingKind.NETWORK, "a", "b", "c"),), unchecked_items=(UncheckedItem("a", "b"),)
        )
        self.assertEqual(exit_status_for(result), 1)


SECTION_FORMATTERS = (
    format_device_section,
    format_indicator_section,
    format_coverage_section,
    format_findings_section,
    format_network_section,
    format_unchecked_section,
    format_coverage_limits_section,
    format_conclusion_section,
    format_report,
)


class EscapeTextTest(unittest.TestCase):
    def test_non_string_raises_type_error(self) -> None:
        for value in NON_STRING_VALUES:
            with self.subTest(value=value), self.assertRaises(TypeError):
                escape_text(value)

    def test_control_characters_are_written_as_escapes(self) -> None:
        self.assertEqual(escape_text("a\nb\x1b[31m\r\x00"), "a\\nb\\x1b[31m\\r\\x00")

    def test_printable_text_is_unchanged(self) -> None:
        self.assertEqual(escape_text("com.example app-1 é"), "com.example app-1 é")


class FormatReportArgumentTest(unittest.TestCase):
    def test_every_formatter_rejects_a_value_that_is_not_a_scan_result(self) -> None:
        for formatter in SECTION_FORMATTERS:
            for value in (None, 0, "result", [], object()):
                with self.subTest(formatter=formatter.__name__, value=value), self.assertRaises(TypeError):
                    formatter(value)  # ty: ignore[invalid-argument-type]


class FormatReportInternalErrorTest(unittest.TestCase):
    def test_error_of_exit_status_for_is_not_hidden(self) -> None:
        with mock.patch.object(scan, "exit_status_for", side_effect=RuntimeError("broken")):
            with self.assertRaises(RuntimeError):
                format_report(make_result())

    def test_a_hostile_text_cannot_inject_a_line(self) -> None:
        result = make_result(
            device_model="model\nException: fake",
            findings=(Finding(FindingKind.FILE_HASH, "entry 'a\x1b[2Jb'", "v\r", "d"),),
            unchecked_items=(UncheckedItem("s\nfake", "c"),),
        )
        report = format_report(result)
        self.assertNotIn("\x1b", report)
        self.assertNotIn("\r", report)
        self.assertNotIn("\nException: fake", report)
        self.assertNotIn("\nfake", report)


class FormatReportOutputTest(unittest.TestCase):
    def test_sections_appear_in_the_required_order(self) -> None:
        report = format_report(make_result())
        headings = [
            "Device\n",
            "Indicator set\n",
            "Coverage of each check\n",
            "Findings (0)\n",
            "Network\n",
            "Not checked (0)\n",
            "Coverage limits\n",
            "Conclusion\n",
        ]
        positions = [report.index(heading) for heading in headings]
        self.assertEqual(positions, sorted(positions))

    def test_device_and_indicator_summary(self) -> None:
        report = format_report(make_result(device_model="Box 9", android_version="12", build_fingerprint="fp/1"))
        for text in (SERIAL, "Box 9", "Android version: 12", "fp/1", "synthient_readme.md"):
            self.assertIn(text, report)
        self.assertIn("File observables: 4 rows", report)
        self.assertIn("Certificate fingerprints: 3 rows", report)
        self.assertIn("SDK identifiers: 1 rows", report)
        self.assertIn("Network observables: 1 rows", report)

    def test_coverage_counts(self) -> None:
        lines = format_coverage_section(
            make_result(
                package_count=5,
                apk_listed_file_count=6,
                apk_file_count=4,
                apk_entry_count=300,
                swept_file_count=900,
                signer_certificate_count=6,
                ota_certificate_count=2,
            )
        )
        self.assertEqual(
            lines[1:],
            [
                "  Installed packages: 5",
                "  APK files listed, base and split: 6",
                "  APK files checked completely: 4",
                "  APK entries hashed: 300",
                "  Files swept on the device: 900",
                "  APK signer certificates compared: 6",
                "  OTA certificates compared: 2",
            ],
        )

    def test_findings_are_grouped_by_kind_and_package_name_is_labelled_weaker(self) -> None:
        result = make_result(
            findings=(
                Finding(FindingKind.NETWORK, "net location", "bad.example", "Nexus: domain row"),
                Finding(FindingKind.PACKAGE_NAME, "package com.oemservice", "com.oemservice", "weak description"),
                Finding(FindingKind.FILE_HASH, "file location", "f" * 64, "hash description"),
                Finding(FindingKind.FILE_HASH, "second file", "e" * 64, "second description"),
            )
        )
        text = "\n".join(format_findings_section(result))
        self.assertIn("Findings (4)", text)
        self.assertIn("  file_hash (2)", text)
        self.assertIn("  package_name (1)", text)
        self.assertIn("  network (1)", text)
        self.assertLess(text.index("package_name (1)"), text.index("file_hash (2)"))
        self.assertLess(text.index("file_hash (2)"), text.index("network (1)"))
        self.assertIn(scan.PACKAGE_NAME_MATCH_LABEL, text)
        for expected in ("Location: file location", "Indicator value: " + "f" * 64, "Description: hash description"):
            self.assertIn(expected, text)

    def test_no_findings_says_none(self) -> None:
        self.assertEqual(format_findings_section(make_result()), ["Findings (0)", "  None."])

    def test_label_is_absent_when_there_is_no_package_name_finding(self) -> None:
        result = make_result(findings=(Finding(FindingKind.FILE_HASH, "a", "b", "c"),))
        self.assertNotIn(scan.PACKAGE_NAME_MATCH_LABEL, "\n".join(format_findings_section(result)))

    def test_network_section_without_a_capture(self) -> None:
        self.assertIn("No capture was supplied", "\n".join(format_network_section(make_result())))

    def test_network_section_with_a_capture(self) -> None:
        observation = NetworkObservation(
            ObservationKind.DNS_QUERY, "12:00:01", "10.0.0.2", "8.8.8.8", 53, "bad.example", "A"
        )
        result = make_result(
            capture_path=Path("/captures/box.txt"),
            capture_period=("12:00:01", "12:30:00"),
            dns_query_count=7,
            connection_attempt_count=3,
            queried_names=("bad.example", "good.example"),
            destinations=("1.2.3.4:443", "10.0.0.2:53"),
            external_destinations=("1.2.3.4:443",),
            network_matches=(NetworkMatch(observation, INDICATORS.network_observables[0]),),
            unclassified_capture_line_count=2,
        )
        text = "\n".join(format_network_section(result))
        for expected in (
            "Capture: /captures/box.txt",
            "Capture period: not known",
            "Packet times: 12:00:01 to 12:30:00",
            "real length of the capture is not known",
            "DNS queries: 7",
            "Connection attempts: 3",
            "were not classified: 2",
            "    bad.example",
            "    good.example",
            "    1.2.3.4:443 (external)",
            "    10.0.0.2:53 (local)",
            "(2, of which 1 external)",
            "Nexus: bad.example",
            "Context: domain row",
        ):
            self.assertIn(expected, text)

    def test_network_section_with_a_real_period_shows_it_beside_the_packet_times(self) -> None:
        result = make_result(
            capture_path=Path("/c.txt"),
            capture_period=("12:00:01", "12:30:00"),
            capture_start_time=REAL_START,
            capture_end_time=REAL_END,
        )
        text = "\n".join(format_network_section(result))
        self.assertIn("Capture period: 2026-11-15 08:00:00+02:00 to 2026-11-15 10:00:00+02:00 (length 2:00:00)", text)
        self.assertIn("First and last recorded packet: 12:00:01 to 12:30:00", text)
        self.assertNotIn("is not known", text)

    def test_network_section_with_a_real_period_and_no_packets(self) -> None:
        result = make_result(capture_path=Path("/c.txt"), capture_start_time=REAL_START, capture_end_time=REAL_END)
        text = "\n".join(format_network_section(result))
        self.assertIn("(length 2:00:00)", text)
        self.assertIn("First and last recorded packet: none", text)

    def test_network_section_with_an_empty_capture_has_no_period(self) -> None:
        text = "\n".join(format_network_section(make_result(capture_path=Path("/c.txt"))))
        self.assertIn("Capture period: not available", text)

    def test_an_unreadable_capture_is_not_reported_as_an_empty_one(self) -> None:
        result = make_result(capture_path=Path("/c.txt"), capture_readable=False)
        network_text = "\n".join(format_network_section(result))
        self.assertIn("Capture: /c.txt", network_text)
        self.assertIn("could not be read", network_text)
        self.assertNotIn("DNS queries: 0", network_text)
        self.assertNotIn("holds no classified packets", network_text)
        conclusion_text = "\n".join(format_conclusion_section(result))
        self.assertIn("could not be read", conclusion_text)
        self.assertNotIn("holds no classified packets", conclusion_text)

    def test_the_coverage_limits_name_ipv6_and_no_longer_say_split_apks_or_nested_archives_are_skipped(self) -> None:
        text = " ".join(COVERAGE_LIMITS)
        self.assertIn("IPv6", text)
        for removed in ("split APKs", "nested archives"):
            self.assertNotIn(removed, text)

    def test_unchecked_items_show_subject_and_cause(self) -> None:
        result = make_result(unchecked_items=(UncheckedItem("subject x", "cause y"),))
        text = "\n".join(format_unchecked_section(result))
        self.assertIn("Not checked (1)", text)
        self.assertIn("subject x", text)
        self.assertIn("Cause: cause y", text)
        self.assertIn("None.", "\n".join(format_unchecked_section(make_result())))

    def test_coverage_limits_are_all_listed(self) -> None:
        text = "\n".join(format_coverage_limits_section(make_result()))
        for limit in COVERAGE_LIMITS:
            self.assertIn(limit, text)

    def test_conclusion_says_what_the_network_check_covered(self) -> None:
        not_checked = "\n".join(format_conclusion_section(make_result()))
        self.assertIn("network indicators were not checked", not_checked)
        checked = "\n".join(
            format_conclusion_section(make_result(capture_path=Path("/c.log"), capture_period=("12:00:01", "14:00:00")))
        )
        self.assertIn("packet times 12:00:01 to 14:00:00", checked)
        self.assertIn("real length of the capture is not known", checked)
        self.assertIn("No network match inside that period is NOT evidence that the box is clean", checked)
        self.assertNotIn("were not checked", checked)
        real = "\n".join(
            format_conclusion_section(
                make_result(
                    capture_path=Path("/c.log"),
                    capture_period=("12:00:01", "12:30:00"),
                    capture_start_time=REAL_START,
                    capture_end_time=REAL_END,
                )
            )
        )
        self.assertIn("capture period 2026-11-15 08:00:00+02:00 to 2026-11-15 10:00:00+02:00 (length 2:00:00)", real)
        self.assertIn("first and last recorded packet were at 12:00:01 and 12:30:00", real)
        self.assertIn("No network match inside that period is NOT evidence that the box is clean", real)
        self.assertNotIn("is not known", real)
        empty = "\n".join(format_conclusion_section(make_result(capture_path=Path("/c.log"))))
        self.assertIn("NOT evidence that the box is clean", empty)

    def test_conclusion_for_each_exit_status(self) -> None:
        finding = Finding(FindingKind.NETWORK, "a", "b", "c")
        unchecked = UncheckedItem("a", "b")
        cases = (
            (make_result(), "No finding, and every check that was run completed.", 0),
            (make_result(unchecked_items=(unchecked,)), "not cleared", 2),
            (make_result(findings=(finding,)), "1 finding(s) match", 1),
            (make_result(findings=(finding,), unchecked_items=(unchecked,)), "also not checked", 1),
        )
        for result, expected_text, expected_status in cases:
            with self.subTest(status=expected_status, text=expected_text):
                text = "\n".join(format_conclusion_section(result))
                self.assertIn(expected_text, text)
                self.assertIn(f"Exit status: {expected_status}", text)


if __name__ == "__main__":
    unittest.main()
