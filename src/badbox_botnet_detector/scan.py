"""Compare one Android TV box, and optionally a capture of its network traffic, with the published indicators."""

import dataclasses
import hashlib
import re
import ssl
import tempfile
import threading
import time
import zipfile
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import BinaryIO

from tqdm import tqdm

from badbox_botnet_detector import adb, apk, capture, network
from badbox_botnet_detector.indicators import (
    INDICATORS_FILE_DESCRIPTION,
    CertificateFingerprint,
    CertificateTarget,
    FileObservable,
    Indicators,
)

OTA_CERTIFICATES_DEVICE_PATH = "/system/etc/security/otacerts.zip"
HASH_COMMAND_NAME = "sha256sum"
MODEL_PROPERTY_NAME = "ro.product.model"
ANDROID_VERSION_PROPERTY_NAME = "ro.build.version.release"
BUILD_FINGERPRINT_PROPERTY_NAME = "ro.build.fingerprint"
# The OTA certificate check and the partition sweep are the two steps that are not one APK.
EXTRA_PROGRESS_STEP_COUNT = 2
CAPTURE_UNREADABLE_CAUSE_PREFIX = "could not read the capture"
CAPTURE_ENDED_EARLY_CAUSE = "the capture ended before its full period, so the network check covers only part of it"
PACKAGE_NAME_MATCH_LABEL = "Package name match only, weaker evidence than a file hash match."

EXIT_STATUS_CLEAN = 0
EXIT_STATUS_FINDING = 1
EXIT_STATUS_INCOMPLETE = 2

COVERAGE_LIMITS = (
    "The TLS fingerprints of the two Synthient servers cannot be checked: they appear only in what a server sends.",
    "The private data of applications is not readable over adb without root, so it is not checked.",
    "URL paths cannot be read from a capture of DNS queries and connection attempts, so they are not checked.",
    "Lookups of github.com and raw.githubusercontent.com are ignored because many unrelated projects use them.",
    "Only IPv4 packets are read from a capture, so IPv6 traffic is not checked.",
)

ENTRY_CHUNK_BYTES = 1024 * 1024
ZIP_LOCAL_HEADER_MAGIC = b"PK\x03\x04"
# The APK itself is depth 0, so an archive inside it is depth 1.
NESTED_ARCHIVE_MAXIMUM_DEPTH = 4
# Counts every uncompressed byte read from the entries of one APK, nested ones included; it stops a zip bomb.
APK_TOTAL_MAXIMUM_BYTES = 2 * 1024**3
# A certificate in PEM form is about 2 KB, so a larger entry of otacerts.zip is not a certificate.
OTA_ENTRY_MAXIMUM_BYTES = 1024 * 1024
# Each connect attempt can show the prompt again, so the interval leaves time to accept it.
AUTHORISATION_RETRY_INTERVAL_SECONDS = 10.0
AUTHORISATION_WAIT_LIMIT_SECONDS = 600.0
PERMISSION_DENIED_SUFFIX = "Permission denied"
PERMISSION_DENIED_EXAMPLE_COUNT = 5
REPORT_TITLE = "# BADBOX botnet detector report"
MARKDOWN_SPECIAL_CHARACTER_PATTERN = re.compile(r"[\\`*_\[\]<>&|~!#]")
PEM_CERTIFICATE_BLOCK_PATTERN = re.compile(r"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", re.DOTALL)


class FindingKind(Enum):
    """What kind of indicator a finding matched."""

    PACKAGE_NAME = "package_name"
    FILE_HASH = "file_hash"
    APK_ENTRY_HASH = "apk_entry_hash"
    APK_SIGNER_CERTIFICATE = "apk_signer_certificate"
    OTA_CERTIFICATE = "ota_certificate"
    SDK_IDENTIFIER = "sdk_identifier"
    NETWORK = "network"


@dataclass(frozen=True)
class Finding:
    """One match with a published indicator."""

    kind: FindingKind
    location: str
    indicator_value: str
    description: str


class ArchiveLimitError(Exception):
    """Reading an entry would pass the size limit for one APK."""


class ScanAbortedError(Exception):
    """The abort signal was set, so the device scan stopped before it was complete. It is not a device failure.

    findings holds what the scan found before it stopped, so that an abort does not hide a finding.
    """

    def __init__(self, message: str, findings: tuple[Finding, ...] = ()) -> None:
        super().__init__(message)
        self.findings = findings


@dataclass
class ByteBudget:
    """The number of uncompressed bytes that may still be read for one APK."""

    remaining_bytes: int

    def consume(self, byte_count: int) -> None:
        if byte_count > self.remaining_bytes:
            self.remaining_bytes = 0
            raise ArchiveLimitError(f"the size limit of {APK_TOTAL_MAXIMUM_BYTES} bytes for one APK was reached")
        self.remaining_bytes -= byte_count


@dataclass(frozen=True)
class EntryReadResult:
    """What reading one archive entry gave; archive_copy is an open temporary file the caller must close."""

    sha256: str
    identifiers: list[str]
    looks_like_archive: bool
    archive_copy: BinaryIO | None


@dataclass(frozen=True)
class UncheckedItem:
    """Something that the scan could not check, and why."""

    subject: str
    cause: str


@dataclass(frozen=True)
class ScanResult:
    """Everything that the scan found out, and everything that it could not check."""

    device_serial: str
    device_model: str
    android_version: str
    build_fingerprint: str
    indicators: Indicators
    package_count: int
    apk_file_count: int
    apk_entry_count: int
    swept_file_count: int
    signer_certificate_count: int
    ota_certificate_count: int
    findings: tuple[Finding, ...]
    unchecked_items: tuple[UncheckedItem, ...]
    coverage_limits: tuple[str, ...]
    capture_path: Path | None
    capture_period: tuple[str, str] | None
    dns_query_count: int
    connection_attempt_count: int
    queried_names: tuple[str, ...]
    destinations: tuple[str, ...]
    external_destinations: tuple[str, ...]
    network_matches: tuple[network.NetworkMatch, ...]
    unclassified_capture_line_count: int
    capture_readable: bool = True
    capture_start_time: datetime | None = None
    capture_end_time: datetime | None = None
    apk_listed_file_count: int = 0
    unreadable_sweep_problems: tuple[str, ...] = ()


def require_serial(serial: object) -> None:
    if not isinstance(serial, str):
        raise TypeError(f"serial must be a str of the form 'host:port', got {type(serial).__name__}: {serial!r}")


def require_indicators(indicators: object) -> None:
    if not isinstance(indicators, Indicators):
        raise TypeError(f"indicators must be an Indicators, got {type(indicators).__name__}: {indicators!r}")


def require_path(name: str, value: object) -> None:
    if not isinstance(value, Path):
        raise TypeError(f"{name} must be a pathlib.Path, got {type(value).__name__}: {value!r}")


def require_abort_signal(abort_signal: object) -> None:
    if not isinstance(abort_signal, (threading.Event, type(None))):
        raise TypeError(
            f"abort_signal must be a threading.Event or None, got {type(abort_signal).__name__}: {abort_signal!r}"
        )


def raise_if_aborted(abort_signal: threading.Event | None) -> None:
    """Raise ScanAbortedError when the abort signal is set. No signal means that the scan cannot be aborted."""
    require_abort_signal(abort_signal)
    if abort_signal is not None and abort_signal.is_set():
        raise ScanAbortedError("the device scan was aborted before it was complete")


def index_file_observables_by_hash(indicators: Indicators) -> dict[str, list[FileObservable]]:
    """Group the published file observables by SHA-256, because one hash can be listed more than once."""
    require_indicators(indicators)
    observables_by_hash: dict[str, list[FileObservable]] = {}
    for observable in indicators.file_observables:
        observables_by_hash.setdefault(observable.sha256, []).append(observable)
    return observables_by_hash


def index_certificate_fingerprints(
    indicators: Indicators, target: CertificateTarget
) -> dict[str, list[CertificateFingerprint]]:
    """Group the published fingerprints for one target by SHA-256."""
    require_indicators(indicators)
    if not isinstance(target, CertificateTarget):
        raise TypeError(f"target must be a CertificateTarget, got {type(target).__name__}: {target!r}")
    fingerprints_by_hash: dict[str, list[CertificateFingerprint]] = {}
    for fingerprint in indicators.certificate_fingerprints:
        if fingerprint.target is target:
            fingerprints_by_hash.setdefault(fingerprint.sha256, []).append(fingerprint)
    return fingerprints_by_hash


def file_hash_findings(
    kind: FindingKind, location: str, sha256: str, observables_by_hash: dict[str, list[FileObservable]]
) -> list[Finding]:
    return [
        Finding(kind, location, sha256, f"{observable.filename} {observable.version}: {observable.description}")
        for observable in observables_by_hash.get(sha256, [])
    ]


def certificate_findings(
    kind: FindingKind, location: str, sha256: str, fingerprints_by_hash: dict[str, list[CertificateFingerprint]]
) -> list[Finding]:
    return [
        Finding(kind, location, sha256, f"{fingerprint.role}: {fingerprint.context}")
        for fingerprint in fingerprints_by_hash.get(sha256, [])
    ]


def check_installed_packages(package_apk_paths: dict[str, list[str]], indicators: Indicators) -> list[Finding]:
    """Return a finding for each installed package whose name is a published package name.

    package_apk_paths maps every installed package name to its APK paths, which can be none.
    """
    if not isinstance(package_apk_paths, dict):
        raise TypeError(f"package_apk_paths must be a dict, got {type(package_apk_paths).__name__}")
    for package_name, apk_paths in package_apk_paths.items():
        if (
            not isinstance(package_name, str)
            or not isinstance(apk_paths, list)
            or not all(isinstance(apk_path, str) for apk_path in apk_paths)
        ):
            raise TypeError(f"package_apk_paths must map str to list of str, got {package_name!r}: {apk_paths!r}")
    require_indicators(indicators)

    findings: list[Finding] = []
    for package_name in sorted(package_apk_paths):
        if package_name not in indicators.package_names:
            continue
        # Many published rows share one description, so each description appears one time.
        descriptions = "; ".join(
            dict.fromkeys(
                observable.description
                for observable in indicators.file_observables
                if observable.filename == package_name
            )
        )
        apk_paths_text = ", ".join(package_apk_paths[package_name]) or "no APK path could be read"
        findings.append(
            Finding(
                FindingKind.PACKAGE_NAME,
                f"package {package_name} at {apk_paths_text}",
                package_name,
                f"{PACKAGE_NAME_MATCH_LABEL} {descriptions}",
            )
        )
    return findings


def is_empty_directory_entry(entry: zipfile.ZipInfo) -> bool:
    """Return whether an entry is a directory with no data; a name that ends in '/' can still carry data."""
    return entry.is_dir() and entry.file_size == 0 and entry.compress_size == 0


def read_entry(
    archive: zipfile.ZipFile,
    entry: zipfile.ZipInfo,
    identifiers: tuple[str, ...],
    byte_budget: ByteBudget,
    keep_archive_copy: bool,
) -> EntryReadResult:
    """Hash an entry and search it for identifiers, reading it in chunks so no entry is held whole.

    An entry that starts with the ZIP local-file signature is a nested archive, whatever its name is. It is also copied
    to a temporary file when keep_archive_copy is true; the file lives on disk so that memory use does not grow with a
    nested archive.
    """
    digest = hashlib.sha256()
    found_identifiers: list[str] = []
    # An identifier can start in one chunk and end in the next, and UTF-16LE doubles its length.
    overlap_byte_count = 2 * max((len(identifier) for identifier in identifiers), default=0)
    previous_tail = b""
    is_first_chunk = True
    looks_like_archive = False
    archive_copy: BinaryIO | None = None
    try:
        with archive.open(entry) as entry_file:
            while chunk := entry_file.read(ENTRY_CHUNK_BYTES):
                byte_budget.consume(len(chunk))
                if is_first_chunk:
                    is_first_chunk = False
                    looks_like_archive = chunk.startswith(ZIP_LOCAL_HEADER_MAGIC)
                    if looks_like_archive and keep_archive_copy:
                        archive_copy = tempfile.TemporaryFile()
                if archive_copy is not None:
                    archive_copy.write(chunk)
                digest.update(chunk)
                window = previous_tail + chunk
                for identifier in apk.find_identifiers(window, identifiers):
                    if identifier not in found_identifiers:
                        found_identifiers.append(identifier)
                previous_tail = window[-overlap_byte_count:] if overlap_byte_count > 0 else b""
    except BaseException:
        if archive_copy is not None:
            archive_copy.close()
        raise
    return EntryReadResult(digest.hexdigest(), found_identifiers, looks_like_archive, archive_copy)


def check_archive_entries(
    archive: zipfile.ZipFile,
    archive_location: str,
    archive_depth: int,
    indicators: Indicators,
    observables_by_hash: dict[str, list[FileObservable]],
    byte_budget: ByteBudget,
) -> tuple[list[Finding], list[UncheckedItem], int]:
    """Check every entry of an archive, and recursively every archive inside it. Return (findings, unchecked, entries).

    archive_location is the text that names the archive, so a finding in a nested entry shows the whole path.
    """
    identifiers = tuple(sdk_identifier.identifier for sdk_identifier in indicators.sdk_identifiers)
    sdk_names = {sdk_identifier.identifier: sdk_identifier.sdk for sdk_identifier in indicators.sdk_identifiers}
    findings: list[Finding] = []
    unchecked_items: list[UncheckedItem] = []
    entry_count = 0
    may_open_nested_archives = archive_depth < NESTED_ARCHIVE_MAXIMUM_DEPTH
    # infolist, not namelist: entries that share a name are all read, so none can hide.
    for entry in archive.infolist():
        if is_empty_directory_entry(entry):
            continue
        if byte_budget.remaining_bytes <= 0:
            unchecked_items.append(
                UncheckedItem(
                    archive_location,
                    f"the size limit of {APK_TOTAL_MAXIMUM_BYTES} bytes for one APK was reached, "
                    "so the remaining entries were not read",
                )
            )
            break
        entry_location = f"{archive_location} entry {entry.filename!r}"
        # A hostile archive can raise many kinds of error (ValueError, MemoryError, OSError); none may stop the scan.
        try:
            entry_read = read_entry(archive, entry, identifiers, byte_budget, may_open_nested_archives)
        except ArchiveLimitError as error:
            unchecked_items.append(UncheckedItem(entry_location, f"could not read the entry: {error}"))
            continue
        except Exception as error:
            unchecked_items.append(UncheckedItem(entry_location, f"could not read the entry: {error!r}"))
            continue
        entry_count += 1
        findings.extend(
            file_hash_findings(FindingKind.APK_ENTRY_HASH, entry_location, entry_read.sha256, observables_by_hash)
        )
        for identifier in entry_read.identifiers:
            sdk_description = f"SDK identifier of {sdk_names[identifier]}"
            findings.append(Finding(FindingKind.SDK_IDENTIFIER, entry_location, identifier, sdk_description))

        if entry_read.looks_like_archive and not may_open_nested_archives:
            unchecked_items.append(
                UncheckedItem(
                    entry_location,
                    f"the nested archive is deeper than the depth limit of {NESTED_ARCHIVE_MAXIMUM_DEPTH}, "
                    "so its entries were not read",
                )
            )
        if entry_read.archive_copy is None:
            continue
        with entry_read.archive_copy:
            try:
                nested_archive = zipfile.ZipFile(entry_read.archive_copy)
            except Exception as error:
                unchecked_items.append(UncheckedItem(entry_location, f"could not open the nested archive: {error!r}"))
                continue
            with nested_archive:
                nested_findings, nested_unchecked_items, nested_entry_count = check_archive_entries(
                    nested_archive, entry_location, archive_depth + 1, indicators, observables_by_hash, byte_budget
                )
        findings.extend(nested_findings)
        unchecked_items.extend(nested_unchecked_items)
        entry_count += nested_entry_count
    return findings, unchecked_items, entry_count


def check_apk(
    serial: str, package_name: str, device_apk_path: str, indicators: Indicators, host_apk_path: Path
) -> tuple[list[Finding], list[UncheckedItem], int, int]:
    """Pull one APK once to host_apk_path and run every APK check on that copy.

    Return (findings, unchecked items, entries hashed, signer certificates compared). The copy is deleted at the end.
    host_apk_path must be chosen by the caller and not taken from the device.
    """
    require_serial(serial)
    if not isinstance(package_name, str):
        raise TypeError(f"package_name must be a str, got {type(package_name).__name__}: {package_name!r}")
    if not isinstance(device_apk_path, str):
        raise TypeError(f"device_apk_path must be a str, got {type(device_apk_path).__name__}: {device_apk_path!r}")
    require_indicators(indicators)
    require_path("host_apk_path", host_apk_path)

    subject = f"{package_name} ({device_apk_path})"
    findings: list[Finding] = []
    unchecked_items: list[UncheckedItem] = []
    entry_count = 0
    certificate_count = 0
    try:
        adb.pull_file(serial, device_apk_path, host_apk_path)
    except adb.AdbError as error:
        return [], [UncheckedItem(subject, f"could not pull the APK: {error}")], 0, 0

    try:
        observables_by_hash = index_file_observables_by_hash(indicators)
        try:
            with host_apk_path.open("rb") as apk_file:
                file_sha256 = hashlib.file_digest(apk_file, "sha256").hexdigest()
            findings.extend(file_hash_findings(FindingKind.FILE_HASH, subject, file_sha256, observables_by_hash))
        except OSError as error:
            unchecked_items.append(UncheckedItem(subject, f"could not hash the APK file: {error}"))

        try:
            archive = zipfile.ZipFile(host_apk_path)
        except Exception as error:
            unchecked_items.append(UncheckedItem(subject, f"could not open the APK as a ZIP archive: {error!r}"))
        else:
            with archive:
                entry_findings, entry_unchecked_items, entry_count = check_archive_entries(
                    archive, subject, 0, indicators, observables_by_hash, ByteBudget(APK_TOTAL_MAXIMUM_BYTES)
                )
            findings.extend(entry_findings)
            unchecked_items.extend(entry_unchecked_items)

        signer_fingerprints = index_certificate_fingerprints(indicators, CertificateTarget.APK_SIGNER)
        try:
            certificates, problems = apk.read_signer_certificates(host_apk_path)
        except apk.ApkFormatError as error:
            unchecked_items.append(UncheckedItem(subject, f"could not read the signer certificates: {error}"))
        else:
            unchecked_items.extend(
                UncheckedItem(subject, f"signer certificate problem: {problem}") for problem in problems
            )
            for certificate in sorted(certificates):
                certificate_count += 1
                certificate_sha256 = hashlib.sha256(certificate).hexdigest()
                findings.extend(
                    certificate_findings(
                        FindingKind.APK_SIGNER_CERTIFICATE, subject, certificate_sha256, signer_fingerprints
                    )
                )
    finally:
        host_apk_path.unlink(missing_ok=True)
    return findings, unchecked_items, entry_count, certificate_count


def read_pem_certificates(pem_text: str) -> tuple[list[bytes], list[str]]:
    """Return the DER certificate of every PEM block in pem_text, and a problem for each bad block or stray text."""
    certificates: list[bytes] = []
    problems: list[str] = []
    blocks = PEM_CERTIFICATE_BLOCK_PATTERN.findall(pem_text)
    for block in blocks:
        try:
            certificates.append(ssl.PEM_cert_to_DER_cert(block))
        except ValueError as error:
            problems.append(f"could not decode a certificate block: {error}")
    if not blocks:
        problems.append("no certificate block found")
    elif PEM_CERTIFICATE_BLOCK_PATTERN.sub("", pem_text).strip():
        problems.append("text outside the certificate blocks")
    return certificates, problems


def read_ota_entry_text(archive: zipfile.ZipFile, entry: zipfile.ZipInfo) -> str:
    """Return the ASCII text of an entry, and refuse an entry larger than OTA_ENTRY_MAXIMUM_BYTES."""
    with archive.open(entry) as entry_file:
        entry_bytes = entry_file.read(OTA_ENTRY_MAXIMUM_BYTES + 1)
    if len(entry_bytes) > OTA_ENTRY_MAXIMUM_BYTES:
        raise ValueError(f"the entry is larger than {OTA_ENTRY_MAXIMUM_BYTES} bytes")
    return entry_bytes.decode("ascii")


def check_ota_certificates(
    serial: str, indicators: Indicators, host_archive_path: Path
) -> tuple[list[Finding], list[UncheckedItem], int]:
    """Pull the OTA certificate archive to host_archive_path and compare each certificate with the published ones.

    Return (findings, unchecked items, certificates compared). The copy is deleted at the end.
    """
    require_serial(serial)
    require_indicators(indicators)
    require_path("host_archive_path", host_archive_path)

    findings: list[Finding] = []
    unchecked_items: list[UncheckedItem] = []
    certificate_count = 0
    try:
        adb.pull_file(serial, OTA_CERTIFICATES_DEVICE_PATH, host_archive_path)
    except adb.AdbError as error:
        return [], [UncheckedItem(OTA_CERTIFICATES_DEVICE_PATH, f"could not pull the archive: {error}")], 0

    ota_fingerprints = index_certificate_fingerprints(indicators, CertificateTarget.OTA)
    try:
        try:
            archive = zipfile.ZipFile(host_archive_path)
        except Exception as error:
            unchecked_items.append(
                UncheckedItem(OTA_CERTIFICATES_DEVICE_PATH, f"could not open the archive: {error!r}")
            )
        else:
            with archive:
                for entry in archive.infolist():
                    if is_empty_directory_entry(entry):
                        continue
                    entry_location = f"{OTA_CERTIFICATES_DEVICE_PATH} entry {entry.filename!r}"
                    try:
                        entry_certificates, problems = read_pem_certificates(read_ota_entry_text(archive, entry))
                    except Exception as error:
                        unchecked_items.append(
                            UncheckedItem(entry_location, f"could not read the certificate: {error!r}")
                        )
                        continue
                    unchecked_items.extend(
                        UncheckedItem(entry_location, f"could not read the certificate: {problem}")
                        for problem in problems
                    )
                    for certificate in entry_certificates:
                        certificate_count += 1
                        certificate_sha256 = hashlib.sha256(certificate).hexdigest()
                        ota_kind = FindingKind.OTA_CERTIFICATE
                        findings.extend(
                            certificate_findings(ota_kind, entry_location, certificate_sha256, ota_fingerprints)
                        )
    finally:
        host_archive_path.unlink(missing_ok=True)
    if certificate_count == 0 and not unchecked_items:
        unchecked_items.append(UncheckedItem(OTA_CERTIFICATES_DEVICE_PATH, "the archive contains no certificates"))
    return findings, unchecked_items, certificate_count


def check_device_file_hashes(
    serial: str, indicators: Indicators
) -> tuple[list[Finding], list[UncheckedItem], int, list[str]]:
    """Hash the files of the system partitions on the device and compare them with the published hashes.

    Return (findings, unchecked items, files hashed, problem lines of the paths that need root).
    """
    require_serial(serial)
    require_indicators(indicators)

    sweep_subject = f"sweep of {', '.join(adb.SWEEP_DIRECTORIES)}"
    try:
        if not adb.device_has_command(serial, HASH_COMMAND_NAME):
            return [], [UncheckedItem(sweep_subject, f"{HASH_COMMAND_NAME} is not available on the device")], 0, []
        hashes_with_paths, problems = adb.hash_device_files(serial, adb.SWEEP_DIRECTORIES)
    except adb.AdbError as error:
        return [], [UncheckedItem(sweep_subject, f"the sweep failed: {error}")], 0, []

    observables_by_hash = index_file_observables_by_hash(indicators)
    findings: list[Finding] = []
    for sha256, device_path in hashes_with_paths:
        findings.extend(file_hash_findings(FindingKind.FILE_HASH, device_path, sha256, observables_by_hash))
    # adb has no root on most boxes, so hundreds of paths can be denied: they become one item, not one item each.
    denied_problems = [problem for problem in problems if problem.endswith(PERMISSION_DENIED_SUFFIX)]
    unchecked_items = [
        UncheckedItem(sweep_subject, f"problem during the sweep: {problem}")
        for problem in problems
        if not problem.endswith(PERMISSION_DENIED_SUFFIX)
    ]
    if denied_problems:
        examples = " | ".join(denied_problems[:PERMISSION_DENIED_EXAMPLE_COUNT])
        unchecked_items.append(
            UncheckedItem(
                sweep_subject,
                f"{len(denied_problems)} paths could not be read without root (permission denied). "
                f"The first {min(len(denied_problems), PERMISSION_DENIED_EXAMPLE_COUNT)}: {examples}. "
                "A full run writes all of them to the unreadable-paths file next to the report.",
            )
        )
    return findings, unchecked_items, len(hashes_with_paths), denied_problems


def check_network_capture(
    capture_path: Path, indicators: Indicators
) -> tuple[
    list[Finding], list[UncheckedItem], tuple[network.NetworkObservation, ...], tuple[network.NetworkMatch, ...], int
]:
    """Read a capture and match it against the published network observables.

    Return (findings, unchecked items, observations, matches, count of capture lines that were not classified).
    """
    require_path("capture_path", capture_path)
    require_indicators(indicators)

    try:
        observations, unclassified_line_count = network.read_capture(capture_path)
    except network.NetworkCaptureError as error:
        return [], [UncheckedItem(str(capture_path), f"{CAPTURE_UNREADABLE_CAUSE_PREFIX}: {error}")], (), (), 0
    unchecked_items: list[UncheckedItem] = []
    if not observations:
        # An empty capture, or one of unclassified lines only, checked nothing: the port may be wrong.
        unchecked_items.append(UncheckedItem(str(capture_path), "the capture holds no classified packet"))
    matches = network.match_observations(observations, indicators.network_observables)
    findings = [
        Finding(
            FindingKind.NETWORK,
            f"{match.observation.timestamp} to {match.observation.query_name or match.observation.destination_address}"
            f":{match.observation.destination_port} ({match.observation.kind.value})",
            match.observable.value,
            f"{match.observable.component}: {match.observable.context}",
        )
        for match in matches
    ]
    # Unclassified lines such as IPv6 packets are normal in a capture, so they are counted but are not a failure.
    return findings, unchecked_items, observations, matches, unclassified_line_count


def connect_when_authorised(serial: str, abort_signal: threading.Event | None) -> None:
    """Connect to the device; while it waits for the debugging prompt, try again until the limit or an abort."""
    require_serial(serial)
    require_abort_signal(abort_signal)
    wait_signal = abort_signal if abort_signal is not None else threading.Event()
    deadline = time.monotonic() + AUTHORISATION_WAIT_LIMIT_SECONDS
    user_was_told = False
    while True:
        try:
            adb.connect_device(serial)
            return
        except adb.AdbUnauthorisedError:
            if time.monotonic() >= deadline:
                raise
        if not user_was_told:
            tqdm.write(
                f"The box at {serial} waits for you. Accept the USB debugging prompt on the television. "
                f"The program tries again every {AUTHORISATION_RETRY_INTERVAL_SECONDS:.0f} seconds, "
                f"for {AUTHORISATION_WAIT_LIMIT_SECONDS / 60:.0f} minutes."
            )
            user_was_told = True
        wait_signal.wait(AUTHORISATION_RETRY_INTERVAL_SECONDS)
        raise_if_aborted(abort_signal)


def scan_device(
    serial: str, indicators: Indicators, bar_position: int, abort_signal: threading.Event | None = None
) -> ScanResult:
    """Connect to the device, run every device check, and return everything found and everything not checked.

    The result has no network part: add_network_check adds that once a capture is available. One step of the progress
    bar is one APK file (base or split), the OTA certificate check or the partition sweep. The bar is closed on every
    path.

    abort_signal is looked at before any adb work, before each APK file, before the OTA certificate check and before the
    partition sweep.
    When it is set, the scan starts no new work and raises ScanAbortedError, so an aborted scan is never a result. A
    command that is already running (one adb call, or an APK that is being read) is not interrupted.
    """
    require_serial(serial)
    require_indicators(indicators)
    capture.validate_bar_position(bar_position)
    require_abort_signal(abort_signal)
    raise_if_aborted(abort_signal)

    connect_when_authorised(serial, abort_signal)
    device_model = adb.read_device_property(serial, MODEL_PROPERTY_NAME)
    android_version = adb.read_device_property(serial, ANDROID_VERSION_PROPERTY_NAME)
    build_fingerprint = adb.read_device_property(serial, BUILD_FINGERPRINT_PROPERTY_NAME)
    package_apk_paths, package_problems = adb.list_package_apk_paths(serial)

    findings = check_installed_packages(package_apk_paths, indicators)
    unchecked_items = [
        UncheckedItem(f"{package_name} (pm path)", f"the APK paths could not be read completely: {problem}")
        for package_name, problem in package_problems
    ]
    apk_files = [
        (package_name, device_apk_path)
        for package_name, device_apk_paths in sorted(package_apk_paths.items())
        for device_apk_path in device_apk_paths
    ]
    apk_file_count = 0
    apk_entry_count = 0
    signer_certificate_count = 0

    step_count = len(apk_files) + EXTRA_PROGRESS_STEP_COUNT
    progress_bar = tqdm(total=step_count, position=bar_position, desc="Device checks", unit="step")
    try:
        with tempfile.TemporaryDirectory() as temporary_directory_name:
            temporary_directory = Path(temporary_directory_name)
            for index, (package_name, device_apk_path) in enumerate(apk_files):
                raise_if_aborted(abort_signal)
                progress_bar.set_postfix_str(package_name)
                try:
                    apk_findings, apk_unchecked_items, entry_count, certificate_count = check_apk(
                        serial, package_name, device_apk_path, indicators, temporary_directory / f"apk_{index}.apk"
                    )
                except Exception as error:
                    # One damaged or hostile APK must not stop the scan of the other packages.
                    apk_findings = []
                    apk_unchecked_items = [
                        UncheckedItem(f"{package_name} ({device_apk_path})", f"the APK check failed: {error!r}")
                    ]
                    entry_count = 0
                    certificate_count = 0
                findings.extend(apk_findings)
                unchecked_items.extend(apk_unchecked_items)
                apk_entry_count += entry_count
                signer_certificate_count += certificate_count
                if not apk_unchecked_items:
                    apk_file_count += 1
                progress_bar.update(1)
            raise_if_aborted(abort_signal)
            progress_bar.set_postfix_str("OTA certificates")
            ota_findings, ota_unchecked_items, ota_certificate_count = check_ota_certificates(
                serial, indicators, temporary_directory / "otacerts.zip"
            )
            progress_bar.update(1)
        findings.extend(ota_findings)
        unchecked_items.extend(ota_unchecked_items)

        raise_if_aborted(abort_signal)
        progress_bar.set_postfix_str("partition sweep")
        sweep_findings, sweep_unchecked_items, swept_file_count, unreadable_sweep_problems = check_device_file_hashes(
            serial, indicators
        )
        progress_bar.update(1)
    except ScanAbortedError as error:
        error.findings = tuple(findings)
        raise
    finally:
        progress_bar.close()
    findings.extend(sweep_findings)
    unchecked_items.extend(sweep_unchecked_items)

    return ScanResult(
        device_serial=serial,
        device_model=device_model,
        android_version=android_version,
        build_fingerprint=build_fingerprint,
        indicators=indicators,
        package_count=len(package_apk_paths),
        apk_file_count=apk_file_count,
        apk_listed_file_count=len(apk_files),
        apk_entry_count=apk_entry_count,
        swept_file_count=swept_file_count,
        unreadable_sweep_problems=tuple(unreadable_sweep_problems),
        signer_certificate_count=signer_certificate_count,
        ota_certificate_count=ota_certificate_count,
        findings=tuple(findings),
        unchecked_items=tuple(unchecked_items),
        coverage_limits=COVERAGE_LIMITS,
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


def require_real_capture_period(capture_start_time: object, capture_end_time: object) -> None:
    """Refuse a real capture period that is half given, not timezone-aware datetimes, or ends before it starts."""
    if (capture_start_time is None) != (capture_end_time is None):
        raise ValueError(
            "capture_start_time and capture_end_time must both be given or both be absent, got "
            f"{capture_start_time!r} and {capture_end_time!r}"
        )
    if capture_start_time is None:
        return
    for name, value in (("capture_start_time", capture_start_time), ("capture_end_time", capture_end_time)):
        if not isinstance(value, datetime):
            raise TypeError(f"{name} must be a datetime, got {type(value).__name__}: {value!r}")
        if value.utcoffset() is None:
            raise ValueError(f"{name} must be timezone-aware, got {value!r}")
    if capture_end_time < capture_start_time:  # ty: ignore[unsupported-operator]
        raise ValueError(f"capture_end_time {capture_end_time!r} is before capture_start_time {capture_start_time!r}")


def add_network_check(
    device_result: ScanResult,
    capture_path: Path,
    capture_completed_full_period: bool = True,
    capture_start_time: datetime | None = None,
    capture_end_time: datetime | None = None,
) -> ScanResult:
    """Return device_result with the result of check_network_capture added.

    capture_completed_full_period False records the capture as a check that did not fully run. The real start and end
    of the capture, when known, are kept so that the report can state what was watched, not only when packets came.
    """
    require_scan_result(device_result)
    require_path("capture_path", capture_path)
    if not isinstance(capture_completed_full_period, bool):
        raise TypeError(
            f"capture_completed_full_period must be a bool, got {type(capture_completed_full_period).__name__}: "
            f"{capture_completed_full_period!r}"
        )
    require_real_capture_period(capture_start_time, capture_end_time)
    if device_result.capture_path is not None:
        raise ValueError(f"device_result already holds the network check of {device_result.capture_path}")

    capture_findings, capture_unchecked_items, observations, matches, unclassified_line_count = check_network_capture(
        capture_path, device_result.indicators
    )
    unchecked_items = list(capture_unchecked_items)
    capture_readable = not any(
        item.cause.startswith(CAPTURE_UNREADABLE_CAUSE_PREFIX) for item in capture_unchecked_items
    )
    if not capture_completed_full_period:
        unchecked_items.append(UncheckedItem(str(capture_path), CAPTURE_ENDED_EARLY_CAUSE))

    timestamps = sorted(observation.timestamp for observation in observations)
    dns_query_count = sum(1 for observation in observations if observation.kind is network.ObservationKind.DNS_QUERY)
    connection_attempt_count = sum(
        1
        for observation in observations
        if observation.kind in (network.ObservationKind.TCP_CONNECTION, network.ObservationKind.UDP_PACKET)
    )
    destinations = {f"{item.destination_address}:{item.destination_port}" for item in observations}
    external_destinations = {
        f"{item.destination_address}:{item.destination_port}"
        for item in observations
        if network.is_external_address(item.destination_address)
    }
    return dataclasses.replace(
        device_result,
        findings=device_result.findings + tuple(capture_findings),
        unchecked_items=device_result.unchecked_items + tuple(unchecked_items),
        capture_path=capture_path,
        capture_period=(timestamps[0], timestamps[-1]) if timestamps else None,
        dns_query_count=dns_query_count,
        connection_attempt_count=connection_attempt_count,
        queried_names=tuple(
            sorted({observation.query_name for observation in observations if observation.query_name is not None})
        ),
        destinations=tuple(sorted(destinations)),
        external_destinations=tuple(sorted(external_destinations)),
        network_matches=matches,
        unclassified_capture_line_count=unclassified_line_count,
        capture_readable=capture_readable,
        capture_start_time=capture_start_time,
        capture_end_time=capture_end_time,
    )


def exit_status_for(result: ScanResult) -> int:
    """Return 1 when there is a finding, else 2 when any check did not run, else 0.

    A finding wins over an unchecked item because a match stays a match however much else was not checked.
    """
    if not isinstance(result, ScanResult):
        raise TypeError(f"result must be a ScanResult, got {type(result).__name__}: {result!r}")
    if len(result.findings) > 0:
        return EXIT_STATUS_FINDING
    if len(result.unchecked_items) > 0:
        return EXIT_STATUS_INCOMPLETE
    return EXIT_STATUS_CLEAN


def require_scan_result(result: object) -> None:
    if not isinstance(result, ScanResult):
        raise TypeError(f"result must be a ScanResult, got {type(result).__name__}: {result!r}")


def escape_text(text: str) -> str:
    """Return text with every control or unprintable character written as an escape sequence.

    A hostile device controls zip entry names and DNS names, so none may reach the terminal raw.
    """
    if not isinstance(text, str):
        raise TypeError(f"text must be a str, got {type(text).__name__}: {text!r}")
    return "".join(
        character if character.isprintable() else character.encode("unicode_escape").decode("ascii")
        for character in text
    )


def markdown_code(text: str) -> str:
    """Return text as a Markdown code span, so that a renderer shows it literally.

    A hostile device controls many strings of the report. Outside a code span, such a string could add a link, an image
    that a renderer loads, or HTML. The span uses more backticks than the longest run of backticks in the text.
    """
    escaped = escape_text(text)
    if escaped == "":
        return "(empty)"
    longest_run = max((len(run) for run in re.findall(r"`+", escaped)), default=0)
    fence = "`" * (longest_run + 1)
    padding = " " if escaped[0] in "` " or escaped[-1] in "` " else ""
    return f"{fence}{padding}{escaped}{padding}{fence}"


def markdown_text(text: str) -> str:
    """Return prose with each character that has a meaning in Markdown escaped, so that it renders literally."""
    return MARKDOWN_SPECIAL_CHARACTER_PATTERN.sub(r"\\\g<0>", escape_text(text))


def format_device_section(result: ScanResult) -> list[str]:
    require_scan_result(result)
    return [
        "## Device",
        "",
        f"- **Address:** {markdown_code(result.device_serial)}",
        f"- **Model:** {markdown_code(result.device_model)}",
        f"- **Android version:** {markdown_code(result.android_version)}",
        f"- **Build fingerprint:** {markdown_code(result.build_fingerprint)}",
    ]


def format_indicator_section(result: ScanResult) -> list[str]:
    require_scan_result(result)
    indicators = result.indicators
    return [
        "## Indicator set",
        "",
        f"- **Source:** `{INDICATORS_FILE_DESCRIPTION}`",
        f"- **File observables:** {len(indicators.file_observables)} rows",
        f"- **Certificate fingerprints:** {len(indicators.certificate_fingerprints)} rows",
        f"- **SDK identifiers:** {len(indicators.sdk_identifiers)} rows",
        f"- **Network observables:** {len(indicators.network_observables)} rows",
        f"- **Package names taken from the file observables:** {len(indicators.package_names)}",
    ]


def format_coverage_section(result: ScanResult) -> list[str]:
    require_scan_result(result)
    return [
        "## Coverage of each check",
        "",
        f"- **Installed packages:** {result.package_count}",
        f"- **APK files listed, base and split:** {result.apk_listed_file_count}",
        f"- **APK files checked completely:** {result.apk_file_count}",
        f"- **APK entries hashed:** {result.apk_entry_count}",
        f"- **Files swept on the device:** {result.swept_file_count}",
        f"- **APK signer certificates compared:** {result.signer_certificate_count}",
        f"- **OTA certificates compared:** {result.ota_certificate_count}",
    ]


def format_findings_section(result: ScanResult) -> list[str]:
    require_scan_result(result)
    lines = [f"## Findings ({len(result.findings)})", ""]
    if not result.findings:
        lines.append("None.")
        return lines
    for kind in FindingKind:
        kind_findings = [finding for finding in result.findings if finding.kind is kind]
        if not kind_findings:
            continue
        lines.extend([f"### {kind.value} ({len(kind_findings)})", ""])
        if kind is FindingKind.PACKAGE_NAME:
            lines.extend([PACKAGE_NAME_MATCH_LABEL, ""])
        for finding in kind_findings:
            lines.append(f"- **Location:** {markdown_code(finding.location)}")
            lines.append(f"  - **Indicator value:** {markdown_code(finding.indicator_value)}")
            lines.append(f"  - **Description:** {markdown_text(finding.description)}")
        lines.append("")
    return lines[:-1]


def describe_real_capture_period(result: ScanResult) -> str | None:
    """Return 'START to END (length L)' for the real capture period, or None when it is not known."""
    if result.capture_start_time is None or result.capture_end_time is None:
        return None
    start = result.capture_start_time.isoformat(sep=" ", timespec="seconds")
    end = result.capture_end_time.isoformat(sep=" ", timespec="seconds")
    return f"{start} to {end} (length {result.capture_end_time - result.capture_start_time})"


def format_network_section(result: ScanResult) -> list[str]:
    require_scan_result(result)
    lines = ["## Network", ""]
    if result.capture_path is None:
        lines.append("No capture was supplied, so no network traffic was checked.")
        return lines
    lines.append(f"- **Capture:** {markdown_code(str(result.capture_path))}")
    if not result.capture_readable:
        lines.append("- The capture could not be read, so no network traffic was checked.")
        return lines
    real_period = describe_real_capture_period(result)
    if result.capture_period is None:
        if real_period is None:
            lines.append("- **Capture period:** not available, the capture holds no classified packets.")
        else:
            lines.append(f"- **Capture period:** {real_period}")
            lines.append("- **First and last recorded packet:** none, the capture holds no classified packets.")
    else:
        first_packet, last_packet = result.capture_period
        packet_times = f"{markdown_code(first_packet)} to {markdown_code(last_packet)}"
        if real_period is None:
            lines.append("- **Capture period:** not known")
            lines.append(
                f"- **Packet times:** {packet_times}. These are the times of the first and last recorded packet. "
                "The real length of the capture is not known."
            )
        else:
            lines.append(f"- **Capture period:** {real_period}")
            lines.append(f"- **First and last recorded packet:** {packet_times}")
    lines.append(f"- **DNS queries:** {result.dns_query_count}")
    lines.append(f"- **Connection attempts:** {result.connection_attempt_count}")
    lines.append(f"- **Capture lines that were not classified:** {result.unclassified_capture_line_count}")
    lines.extend(["", f"### Names the box looked up ({len(result.queried_names)})", ""])
    lines.extend(f"- {markdown_code(name)}" for name in result.queried_names)
    if not result.queried_names:
        lines.append("None.")
    external_count = len(result.external_destinations)
    lines.extend(
        ["", f"### Destinations the box used ({len(result.destinations)}, of which {external_count} external)", ""]
    )
    for destination in result.destinations:
        scope = "external" if destination in result.external_destinations else "local"
        lines.append(f"- {markdown_code(destination)} ({scope})")
    if not result.destinations:
        lines.append("None.")
    lines.extend(["", f"### Published rows that matched ({len(result.network_matches)})", ""])
    for match in result.network_matches:
        observable = match.observable
        lines.append(f"- {markdown_text(observable.component)}: {markdown_code(observable.value)}")
        lines.append(f"  - **Context:** {markdown_text(observable.context)}")
    if not result.network_matches:
        lines.append("None.")
    return lines


def format_unchecked_section(result: ScanResult) -> list[str]:
    require_scan_result(result)
    lines = [f"## Not checked ({len(result.unchecked_items)})", ""]
    if not result.unchecked_items:
        lines.append("None.")
    for item in result.unchecked_items:
        lines.append(f"- {markdown_code(item.subject)}")
        lines.append(f"  - **Cause:** {markdown_code(item.cause)}")
    return lines


def format_coverage_limits_section(result: ScanResult) -> list[str]:
    require_scan_result(result)
    return ["## Coverage limits", ""] + [f"- {markdown_text(limit)}" for limit in result.coverage_limits]


def describe_network_coverage(result: ScanResult) -> str:
    require_scan_result(result)
    if result.capture_path is None:
        return "The network indicators were not checked, because no capture was supplied."
    if not result.capture_readable:
        return "The network indicators were not checked, because the capture could not be read."
    if result.capture_period is None:
        return (
            "A capture was checked but it holds no classified packets, so no period was covered. "
            "No network match is NOT evidence that the box is clean."
        )
    first_packet, last_packet = (markdown_code(time) for time in result.capture_period)
    real_period = describe_real_capture_period(result)
    if real_period is None:
        coverage = (
            f"The network indicators were checked for the packet times {first_packet} to {last_packet}. "
            "The real length of the capture is not known."
        )
    else:
        coverage = (
            f"The network indicators were checked for the capture period {real_period}. "
            f"The first and last recorded packet were at {first_packet} and {last_packet}."
        )
    return f"{coverage} No network match inside that period is NOT evidence that the box is clean."


def format_conclusion_section(result: ScanResult) -> list[str]:
    require_scan_result(result)
    exit_status = exit_status_for(result)
    finding_count = len(result.findings)
    unchecked_count = len(result.unchecked_items)
    if exit_status == EXIT_STATUS_FINDING:
        conclusion = f"{finding_count} finding(s) match the published indicators."
        if unchecked_count > 0:
            conclusion += f" {unchecked_count} item(s) were also not checked."
    elif exit_status == EXIT_STATUS_INCOMPLETE:
        conclusion = f"No finding, but {unchecked_count} item(s) were not checked, so the device is not cleared."
    else:
        conclusion = "No finding, and every check that was run completed."
    return [
        "## Conclusion",
        "",
        f"- {conclusion}",
        f"- {describe_network_coverage(result)}",
        f"- **Exit status:** {exit_status}",
    ]


def format_report(result: ScanResult) -> str:
    """Return the Markdown report: device, indicators, coverage, findings, network, unchecked, limits, conclusion."""
    require_scan_result(result)
    section_formatters = (
        format_device_section,
        format_indicator_section,
        format_coverage_section,
        format_findings_section,
        format_network_section,
        format_unchecked_section,
        format_coverage_limits_section,
        format_conclusion_section,
    )
    sections = ["\n".join(formatter(result)) for formatter in section_formatters]
    return "\n\n".join([REPORT_TITLE, *sections]) + "\n"
