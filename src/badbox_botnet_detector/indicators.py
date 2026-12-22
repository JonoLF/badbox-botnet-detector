"""Parse the published Synthient indicator tables downloaded by make indicators."""

import re
from dataclasses import dataclass
from enum import Enum
from importlib.resources import files
from ipaddress import ip_address
from urllib.parse import urlsplit

PACKAGE_IMPORT_NAME = "badbox_botnet_detector"
DATA_DIRECTORY_NAME = "data"
INDICATORS_FILE_NAME = "synthient_readme.md"
INDICATORS_FILE_DESCRIPTION = f"{PACKAGE_IMPORT_NAME}/{DATA_DIRECTORY_NAME}/{INDICATORS_FILE_NAME}"

FILE_OBSERVABLES_HEADING = "File Observables"
FILE_OBSERVABLE_COLUMNS = ("Filename", "Version", "First Seen", "SHA-256", "Description")
CERTIFICATE_FINGERPRINTS_HEADING = "Certificate Fingerprints"
CERTIFICATE_FINGERPRINT_COLUMNS = ("Role", "Type", "Fingerprint", "Context")
CERTIFICATE_FINGERPRINT_TYPE = "SHA256"
NETWORK_OBSERVABLES_HEADING = "Network Observables"
NETWORK_OBSERVABLE_COLUMNS = ("Artifact / Component", "Type", "IOC", "Context")
SDK_IDENTIFIERS_HEADING = "SDK Identifiers"
SDK_IDENTIFIER_COLUMNS = ("SDK", "Identifier")

SHA256_HEX_PATTERN = re.compile(r"[0-9a-f]{64}")
TABLE_SEPARATOR_CELL_PATTERN = re.compile(r":?-+:?")
PACKAGE_NAME_PATTERN = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+")
FILE_EXTENSIONS_THAT_ARE_NOT_PACKAGE_NAMES = frozenset({"apk", "xapk", "jar", "so", "gz"})
PORT_PATTERN = re.compile(r"[0-9]{1,5}")
MINIMUM_PORT = 1
MAXIMUM_PORT = 65535
DEFANGED_SCHEME_PREFIXES = {"hxxps://": "https://", "hxxp://": "http://"}


class IndicatorFormatError(ValueError):
    """Raised when the indicator data is malformed or cannot be read."""


class NetworkObservableKind(Enum):
    """The type of a network observable, as stated in the Type column of its table."""

    DOMAIN = "domain"
    HOST_PORT = "host_port"
    IP_ADDRESS = "ip_address"
    URL = "url"
    URL_PATTERN = "url_pattern"


class CertificateTarget(Enum):
    """What a certificate fingerprint is compared against."""

    APK_SIGNER = "apk_signer"
    OTA = "ota"
    SERVER_TLS = "server_tls"


NETWORK_OBSERVABLE_KIND_BY_TYPE = {
    "Domain": NetworkObservableKind.DOMAIN,
    "Host:port": NetworkObservableKind.HOST_PORT,
    "IP": NetworkObservableKind.IP_ADDRESS,
    "URL": NetworkObservableKind.URL,
    "URL pattern": NetworkObservableKind.URL_PATTERN,
}

CERTIFICATE_TARGET_BY_ROLE = {
    "Backup router TLS": CertificateTarget.SERVER_TLS,
    "Nexus APK signer": CertificateTarget.APK_SIGNER,
    "Yoka app signer": CertificateTarget.APK_SIGNER,
    "OTA ZIP cert": CertificateTarget.OTA,
}


@dataclass(frozen=True)
class FileObservable:
    """A file listed in the published file observables table."""

    filename: str
    version: str
    first_seen: str
    sha256: str
    description: str


@dataclass(frozen=True)
class CertificateFingerprint:
    """A certificate fingerprint listed in the published certificate table."""

    role: str
    target: CertificateTarget
    sha256: str
    context: str


@dataclass(frozen=True)
class SdkIdentifier:
    """An SDK identifier listed in the published SDK identifiers table."""

    sdk: str
    identifier: str


@dataclass(frozen=True)
class NetworkObservable:
    """A domain, address, host and port, or URL listed in the published network table."""

    component: str
    kind: NetworkObservableKind
    value: str
    context: str
    host: str
    port: int | None


@dataclass(frozen=True)
class Indicators:
    """Every table parsed from the published indicator document."""

    file_observables: tuple[FileObservable, ...]
    certificate_fingerprints: tuple[CertificateFingerprint, ...]
    sdk_identifiers: tuple[SdkIdentifier, ...]
    package_names: frozenset[str]
    network_observables: tuple[NetworkObservable, ...]


def load_indicators() -> Indicators:
    """Read the downloaded indicator document and parse it."""
    try:
        markdown_text = (
            files(PACKAGE_IMPORT_NAME).joinpath(DATA_DIRECTORY_NAME, INDICATORS_FILE_NAME).read_text(encoding="utf-8")
        )
        return parse_indicators(markdown_text)
    except FileNotFoundError as error:
        raise IndicatorFormatError(
            f"cannot read indicator data file {INDICATORS_FILE_DESCRIPTION}: {error}. Run make indicators."
        ) from error
    except (OSError, UnicodeDecodeError) as error:
        raise IndicatorFormatError(f"cannot read indicator data file {INDICATORS_FILE_DESCRIPTION}: {error}") from error
    except IndicatorFormatError as error:
        raise IndicatorFormatError(f"indicator data file {INDICATORS_FILE_DESCRIPTION} is invalid: {error}") from error
    except Exception as error:
        raise IndicatorFormatError(
            f"unexpected failure while loading indicator data file {INDICATORS_FILE_DESCRIPTION}: {error!r}"
        ) from error


def parse_indicators(markdown_text: str) -> Indicators:
    """Parse the indicator document text into its tables."""
    if not isinstance(markdown_text, str):
        raise TypeError(f"markdown_text must be a str, got {type(markdown_text).__name__}: {markdown_text!r}")
    if not markdown_text.strip():
        raise IndicatorFormatError("indicator file is empty: markdown_text must not be empty or blank")

    try:
        file_observable_rows = extract_markdown_table(markdown_text, FILE_OBSERVABLES_HEADING, FILE_OBSERVABLE_COLUMNS)
        certificate_fingerprint_rows = extract_markdown_table(
            markdown_text, CERTIFICATE_FINGERPRINTS_HEADING, CERTIFICATE_FINGERPRINT_COLUMNS
        )
        network_observable_rows = extract_markdown_table(
            markdown_text, NETWORK_OBSERVABLES_HEADING, NETWORK_OBSERVABLE_COLUMNS
        )
        sdk_identifier_rows = extract_markdown_table(markdown_text, SDK_IDENTIFIERS_HEADING, SDK_IDENTIFIER_COLUMNS)

        file_observables = tuple(parse_file_observable(cells) for cells in file_observable_rows)
        certificate_fingerprints = tuple(parse_certificate_fingerprint(cells) for cells in certificate_fingerprint_rows)
        network_observables = tuple(parse_network_observable(cells) for cells in network_observable_rows)
        sdk_identifiers = tuple(parse_sdk_identifier(cells) for cells in sdk_identifier_rows)

        filename_by_sha256: dict[str, str] = {}
        for observable in file_observables:
            if observable.sha256 in filename_by_sha256:
                raise IndicatorFormatError(
                    f"duplicate SHA-256 {observable.sha256} in file observables: "
                    f"{filename_by_sha256[observable.sha256]!r} and {observable.filename!r}"
                )
            filename_by_sha256[observable.sha256] = observable.filename

        package_names = select_package_names(file_observables)
    except IndicatorFormatError as error:
        raise IndicatorFormatError(f"cannot parse indicators: {error}") from error
    except Exception as error:
        raise IndicatorFormatError(f"unexpected failure while parsing indicators: {error!r}") from error

    return Indicators(
        file_observables=file_observables,
        certificate_fingerprints=certificate_fingerprints,
        sdk_identifiers=sdk_identifiers,
        package_names=package_names,
        network_observables=network_observables,
    )


def extract_markdown_table(
    markdown_text: str, heading: str, expected_columns: tuple[str, ...]
) -> list[tuple[str, ...]]:
    """Return the data rows of the table under a level-two heading, after checking its header and separator."""
    if not isinstance(markdown_text, str):
        raise TypeError(f"markdown_text must be a str, got {type(markdown_text).__name__}: {markdown_text!r}")
    if not markdown_text:
        raise ValueError("markdown_text must not be empty")
    if not isinstance(heading, str):
        raise TypeError(f"heading must be a str, got {type(heading).__name__}: {heading!r}")
    if not heading:
        raise ValueError("heading must not be empty")
    if not isinstance(expected_columns, tuple):
        raise TypeError(
            f"expected_columns must be a tuple, got {type(expected_columns).__name__}: {expected_columns!r}"
        )
    if not expected_columns:
        raise ValueError("expected_columns must not be empty")
    for index, column in enumerate(expected_columns):
        if not isinstance(column, str):
            raise TypeError(f"expected_columns[{index}] must be a str, got {type(column).__name__}: {column!r}")

    heading_line = f"## {heading}"
    lines = markdown_text.splitlines()
    heading_positions = [position for position, line in enumerate(lines) if line.rstrip() == heading_line]
    if not heading_positions:
        raise IndicatorFormatError(f"heading {heading_line!r} not found")
    if len(heading_positions) > 1:
        raise IndicatorFormatError(f"heading {heading_line!r} appears {len(heading_positions)} times, expected once")

    position = heading_positions[0] + 1
    while position < len(lines) and not lines[position].lstrip().startswith("|"):
        if lines[position].startswith("#"):
            raise IndicatorFormatError(f"no table under heading {heading_line!r}: another heading comes first")
        position += 1

    table_lines: list[str] = []
    while position < len(lines) and lines[position].lstrip().startswith("|"):
        table_lines.append(lines[position].strip())
        position += 1
    if not table_lines:
        raise IndicatorFormatError(f"no table under heading {heading_line!r}: the text ends first")

    # shortcut: an escaped pipe inside a cell is not supported; it fails the cell count check, so upgrade the
    # splitting only if the published tables ever need one.
    split_rows: list[tuple[str, ...]] = []
    for table_line in table_lines:
        if not table_line.endswith("|"):
            raise IndicatorFormatError(f"table row {table_line!r} under heading {heading_line!r} does not end with '|'")
        split_rows.append(tuple(cell.strip() for cell in table_line[1:-1].split("|")))

    header_row = split_rows[0]
    if header_row != expected_columns:
        raise IndicatorFormatError(
            f"header row {header_row!r} under heading {heading_line!r} does not match expected columns "
            f"{expected_columns!r}"
        )

    separator_row = split_rows[1] if len(split_rows) > 1 else ()
    is_separator_row = len(separator_row) == len(expected_columns) and all(
        TABLE_SEPARATOR_CELL_PATTERN.fullmatch(cell) for cell in separator_row
    )
    if not is_separator_row:
        raise IndicatorFormatError(
            f"separator row under heading {heading_line!r} is missing: expected {len(expected_columns)} cells "
            f"of dashes directly below the header row, got {separator_row!r}"
        )

    data_rows = split_rows[2:]
    if not data_rows:
        raise IndicatorFormatError(f"table under heading {heading_line!r} has no data rows")
    for row_number, row in enumerate(data_rows, start=1):
        if len(row) != len(expected_columns):
            raise IndicatorFormatError(
                f"data row {row_number} under heading {heading_line!r} has {len(row)} cells, "
                f"expected {len(expected_columns)} cells: {row!r}"
            )
    return data_rows


def parse_file_observable(cells: tuple[str, ...]) -> FileObservable:
    """Build a file observable from the cells of one table row."""
    if not isinstance(cells, tuple):
        raise TypeError(f"cells must be a tuple, got {type(cells).__name__}: {cells!r}")
    if len(cells) != len(FILE_OBSERVABLE_COLUMNS):
        raise ValueError(f"cells must have exactly {len(FILE_OBSERVABLE_COLUMNS)} items, got {len(cells)}: {cells!r}")
    for index, cell in enumerate(cells):
        if not isinstance(cell, str):
            raise TypeError(f"cells[{index}] must be a str, got {type(cell).__name__}: {cell!r}")

    filename, version, first_seen, sha256, description = cells
    try:
        validated_sha256 = validate_sha256_hex(sha256, f"SHA-256 of file observable {filename!r}")
    except IndicatorFormatError as error:
        raise IndicatorFormatError(f"invalid file observable {filename!r}: {error}") from error
    except Exception as error:
        raise IndicatorFormatError(
            f"unexpected failure while parsing file observable {filename!r}: {error!r}"
        ) from error
    return FileObservable(
        filename=filename,
        version=version,
        first_seen=first_seen,
        sha256=validated_sha256,
        description=description,
    )


def parse_certificate_fingerprint(cells: tuple[str, ...]) -> CertificateFingerprint:
    """Build a certificate fingerprint from the cells of one table row."""
    if not isinstance(cells, tuple):
        raise TypeError(f"cells must be a tuple, got {type(cells).__name__}: {cells!r}")
    if len(cells) != len(CERTIFICATE_FINGERPRINT_COLUMNS):
        raise ValueError(
            f"cells must have exactly {len(CERTIFICATE_FINGERPRINT_COLUMNS)} items, got {len(cells)}: {cells!r}"
        )
    for index, cell in enumerate(cells):
        if not isinstance(cell, str):
            raise TypeError(f"cells[{index}] must be a str, got {type(cell).__name__}: {cell!r}")

    role, fingerprint_type, fingerprint, context = cells
    if fingerprint_type != CERTIFICATE_FINGERPRINT_TYPE:
        raise IndicatorFormatError(
            f"certificate type must be {CERTIFICATE_FINGERPRINT_TYPE!r}, got {fingerprint_type!r}, for role {role!r}"
        )
    try:
        target = classify_certificate_role(role)
        validated_fingerprint = validate_sha256_hex(fingerprint, f"fingerprint of certificate role {role!r}")
    except IndicatorFormatError as error:
        raise IndicatorFormatError(f"invalid certificate fingerprint for role {role!r}: {error}") from error
    except Exception as error:
        raise IndicatorFormatError(
            f"unexpected failure while parsing certificate fingerprint for role {role!r}: {error!r}"
        ) from error
    return CertificateFingerprint(role=role, target=target, sha256=validated_fingerprint, context=context)


def classify_certificate_role(role: str) -> CertificateTarget:
    """Return what the certificate with this role is compared against."""
    if not isinstance(role, str):
        raise TypeError(f"role must be a str, got {type(role).__name__}: {role!r}")

    # An unknown role must fail rather than default, so that a new upstream row is noticed.
    if role not in CERTIFICATE_TARGET_BY_ROLE:
        raise IndicatorFormatError(
            f"unknown certificate role {role!r}; expected one of {sorted(CERTIFICATE_TARGET_BY_ROLE)}"
        )
    return CERTIFICATE_TARGET_BY_ROLE[role]


def parse_sdk_identifier(cells: tuple[str, ...]) -> SdkIdentifier:
    """Build an SDK identifier from the cells of one table row."""
    if not isinstance(cells, tuple):
        raise TypeError(f"cells must be a tuple, got {type(cells).__name__}: {cells!r}")
    if len(cells) != len(SDK_IDENTIFIER_COLUMNS):
        raise ValueError(f"cells must have exactly {len(SDK_IDENTIFIER_COLUMNS)} items, got {len(cells)}: {cells!r}")
    for index, cell in enumerate(cells):
        if not isinstance(cell, str):
            raise TypeError(f"cells[{index}] must be a str, got {type(cell).__name__}: {cell!r}")

    sdk, identifier = cells
    if not identifier:
        raise IndicatorFormatError(f"identifier for SDK {sdk!r} must not be empty")
    if not identifier.isascii():
        raise IndicatorFormatError(f"identifier for SDK {sdk!r} must be ASCII, got {identifier!r}")
    return SdkIdentifier(sdk=sdk, identifier=identifier)


def validate_sha256_hex(value: str, context: str) -> str:
    """Return value when it is 64 lowercase hexadecimal characters, otherwise raise."""
    if not isinstance(value, str):
        raise TypeError(f"value must be a str, got {type(value).__name__}: {value!r}")
    if not isinstance(context, str):
        raise TypeError(f"context must be a str, got {type(context).__name__}: {context!r}")
    if not context:
        raise ValueError("context must not be empty")

    if not SHA256_HEX_PATTERN.fullmatch(value):
        raise IndicatorFormatError(f"{context}: expected 64 lowercase hexadecimal characters, got {value!r}")
    return value


def select_package_names(observables: tuple[FileObservable, ...]) -> frozenset[str]:
    """Return the file observable names that are Android package names."""
    if not isinstance(observables, tuple):
        raise TypeError(f"observables must be a tuple, got {type(observables).__name__}: {observables!r}")
    for index, observable in enumerate(observables):
        if not isinstance(observable, FileObservable):
            raise TypeError(
                f"observables[{index}] must be a FileObservable, got {type(observable).__name__}: {observable!r}"
            )
        if not isinstance(observable.filename, str):
            raise TypeError(
                f"observables[{index}].filename must be a str, "
                f"got {type(observable.filename).__name__}: {observable.filename!r}"
            )

    return frozenset(
        observable.filename
        for observable in observables
        if PACKAGE_NAME_PATTERN.fullmatch(observable.filename)
        and observable.filename.rsplit(".", 1)[1] not in FILE_EXTENSIONS_THAT_ARE_NOT_PACKAGE_NAMES
    )


def refang_indicator(value: str) -> str:
    """Undo the defanging of an indicator: "[.]" becomes "." and a leading hxxp or hxxps becomes http or https."""
    if not isinstance(value, str):
        raise TypeError(f"value must be a str, got {type(value).__name__}: {value!r}")
    if not value:
        raise ValueError("value must not be empty")

    refanged = value.replace("[.]", ".")
    for defanged_prefix, scheme_prefix in DEFANGED_SCHEME_PREFIXES.items():
        if refanged.startswith(defanged_prefix):
            return scheme_prefix + refanged[len(defanged_prefix) :]
    return refanged


def classify_network_observable_kind(type_cell: str) -> NetworkObservableKind:
    """Return the kind of network observable named by the Type cell of a table row."""
    if not isinstance(type_cell, str):
        raise TypeError(f"type_cell must be a str, got {type(type_cell).__name__}: {type_cell!r}")

    # An unknown type must fail rather than default, so that a new upstream type is noticed.
    if type_cell not in NETWORK_OBSERVABLE_KIND_BY_TYPE:
        raise IndicatorFormatError(
            f"unknown network observable type {type_cell!r}; expected one of {sorted(NETWORK_OBSERVABLE_KIND_BY_TYPE)}"
        )
    return NETWORK_OBSERVABLE_KIND_BY_TYPE[type_cell]


def split_host_and_port(kind: NetworkObservableKind, value: str) -> tuple[str, int | None]:
    """Return the lower-case host of a refanged indicator and the port it states, or None when it states none."""
    if not isinstance(kind, NetworkObservableKind):
        raise TypeError(f"kind must be a NetworkObservableKind, got {type(kind).__name__}: {kind!r}")
    if not isinstance(value, str):
        raise TypeError(f"value must be a str, got {type(value).__name__}: {value!r}")
    if not value:
        raise ValueError("value must not be empty")

    try:
        if kind is NetworkObservableKind.IP_ADDRESS:
            ip_address(value)
        authority = (
            urlsplit(value).netloc if kind in (NetworkObservableKind.URL, NetworkObservableKind.URL_PATTERN) else value
        )
    except ValueError as error:
        raise IndicatorFormatError(f"cannot split {kind.name} value {value!r} into host and port: {error}") from error
    except Exception as error:
        raise IndicatorFormatError(
            f"unexpected failure while splitting {kind.name} value {value!r} into host and port: {error!r}"
        ) from error

    if kind in (NetworkObservableKind.DOMAIN, NetworkObservableKind.IP_ADDRESS):
        return value.lower(), None

    host_and_port = authority.rpartition("@")[2]
    host, separator, port_text = host_and_port.rpartition(":")
    port: int | None = None
    if separator:
        if not PORT_PATTERN.fullmatch(port_text) or not MINIMUM_PORT <= int(port_text) <= MAXIMUM_PORT:
            raise IndicatorFormatError(
                f"{kind.name} value {value!r} has port {port_text[:20]!r}, "
                f"which is not a whole number between {MINIMUM_PORT} and {MAXIMUM_PORT}"
            )
        port = int(port_text)
    elif kind is NetworkObservableKind.HOST_PORT:
        raise IndicatorFormatError(f"{kind.name} value {value!r} must end with ':<port>'")
    else:
        host = host_and_port

    if kind is NetworkObservableKind.URL_PATTERN:
        # A label with a placeholder stands for unknown text, so only the labels after the last one name a fixed host.
        labels = host.split(".")
        last_placeholder_index = max(
            (index for index, label in enumerate(labels) if "{" in label or "}" in label), default=-1
        )
        host = ".".join(labels[last_placeholder_index + 1 :])
    if not host:
        raise IndicatorFormatError(f"{kind.name} value {value!r} has an empty host")
    return host.lower(), port


def parse_network_observable(cells: tuple[str, ...]) -> NetworkObservable:
    """Build a network observable from the cells of one table row, refanging its IOC."""
    if not isinstance(cells, tuple):
        raise TypeError(f"cells must be a tuple, got {type(cells).__name__}: {cells!r}")
    if len(cells) != len(NETWORK_OBSERVABLE_COLUMNS):
        raise ValueError(
            f"cells must have exactly {len(NETWORK_OBSERVABLE_COLUMNS)} items, got {len(cells)}: {cells!r}"
        )
    for index, cell in enumerate(cells):
        if not isinstance(cell, str):
            raise TypeError(f"cells[{index}] must be a str, got {type(cell).__name__}: {cell!r}")

    component, type_cell, defanged_ioc, context = cells
    if not defanged_ioc:
        raise IndicatorFormatError(f"invalid network observable {component!r}: IOC must not be empty")
    try:
        kind = classify_network_observable_kind(type_cell)
        value = refang_indicator(defanged_ioc)
        host, port = split_host_and_port(kind, value)
    except IndicatorFormatError as error:
        raise IndicatorFormatError(f"invalid network observable {component!r}: {error}") from error
    except Exception as error:
        raise IndicatorFormatError(
            f"unexpected failure while parsing network observable {component!r}: {error!r}"
        ) from error
    return NetworkObservable(component=component, kind=kind, value=value, context=context, host=host, port=port)
