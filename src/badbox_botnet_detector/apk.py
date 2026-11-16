import io
import struct
import zipfile
from pathlib import Path

DER_TAG_OBJECT_IDENTIFIER = 0x06
DER_TAG_SEQUENCE = 0x30
DER_TAG_CONTEXT_SPECIFIC_ZERO_CONSTRUCTED = 0xA0
V1_SIGNATURE_BLOCK_DIRECTORY = "META-INF/"
V1_SIGNATURE_BLOCK_EXTENSIONS = (".RSA", ".DSA", ".EC")
V1_SIGNATURE_BLOCK_MAXIMUM_SIZE = 1024 * 1024

END_OF_CENTRAL_DIRECTORY_SIGNATURE = b"PK\x05\x06"
END_OF_CENTRAL_DIRECTORY_MINIMUM_SIZE = 22
END_OF_CENTRAL_DIRECTORY_SEARCH_WINDOW = END_OF_CENTRAL_DIRECTORY_MINIMUM_SIZE + 0xFFFF
ZIP64_OFFSET_MARKER = 0xFFFFFFFF
SIGNING_BLOCK_MAGIC = b"APK Sig Block 42"
SIGNING_BLOCK_TRAILER_SIZE = 8 + len(SIGNING_BLOCK_MAGIC)
SIGNATURE_SCHEME_BLOCK_IDS = frozenset({0x7109871A, 0xF05368C0, 0x1B93AD61})


class ApkFormatError(ValueError):
    """Raised when an APK, or data taken from one, is malformed."""


def read_der_element(data: bytes, offset: int) -> tuple[int, int, int]:
    """Return (tag, content start, content end) of the DER element at offset."""
    if not isinstance(data, bytes):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if isinstance(offset, bool) or not isinstance(offset, int):
        raise TypeError(f"offset must be an int (and not a bool), got {type(offset).__name__}")
    if offset < 0:
        raise ValueError(f"offset must not be negative, got {offset}")

    if offset + 2 > len(data):
        raise ApkFormatError(f"DER element at offset {offset} is truncated: no room for a tag and a length")
    tag = data[offset]
    if tag & 0x1F == 0x1F:
        raise ApkFormatError(f"DER element at offset {offset} has an unsupported multi-byte tag (0x{tag:02x})")
    first_length_byte = data[offset + 1]
    if first_length_byte == 0x80:
        raise ApkFormatError(f"DER element at offset {offset} has an indefinite length, which DER forbids")
    if first_length_byte < 0x80:
        content_start = offset + 2
        content_length = first_length_byte
    else:
        length_byte_count = first_length_byte & 0x7F
        content_start = offset + 2 + length_byte_count
        if content_start > len(data):
            raise ApkFormatError(
                f"DER element at offset {offset} is truncated: its length needs {length_byte_count} bytes"
                f" but only {len(data) - offset - 2} remain"
            )
        content_length = int.from_bytes(data[offset + 2 : content_start], "big")
    content_end = content_start + content_length
    if content_end > len(data):
        raise ApkFormatError(
            f"DER element at offset {offset} claims {content_length} content bytes"
            f" but its length runs past the end of the data ({len(data)} bytes)"
        )
    return tag, content_start, content_end


def read_length_prefixed_items(data: bytes) -> list[bytes]:
    """Split a buffer made entirely of uint32 little-endian length-prefixed items."""
    if not isinstance(data, bytes):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")

    items: list[bytes] = []
    offset = 0
    try:
        while offset < len(data):
            if offset + 4 > len(data):
                raise ApkFormatError(f"length prefix is truncated at offset {offset} of {len(data)} bytes")
            (item_length,) = struct.unpack_from("<I", data, offset)
            item_start = offset + 4
            if item_start + item_length > len(data):
                raise ApkFormatError(
                    f"item at offset {offset} claims {item_length} bytes but its length runs past the end"
                    f" of the data ({len(data)} bytes)"
                )
            items.append(data[item_start : item_start + item_length])
            offset = item_start + item_length
    except struct.error as error:
        raise ApkFormatError(f"length prefix at offset {offset} could not be read: {error}") from error
    return items


def read_first_length_prefixed_item(data: bytes) -> bytes:
    """Return the first uint32 little-endian length-prefixed item of a buffer, ignoring any bytes after it."""
    if not isinstance(data, bytes):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")

    if len(data) < 4:
        raise ApkFormatError(f"length prefix is truncated: only {len(data)} bytes are available")
    (item_length,) = struct.unpack_from("<I", data, 0)
    if 4 + item_length > len(data):
        raise ApkFormatError(
            f"item claims {item_length} bytes but its length runs past the end of the data ({len(data)} bytes)"
        )
    return data[4 : 4 + item_length]


def find_identifiers(data: bytes, identifiers: tuple[str, ...]) -> list[str]:
    """Return the identifiers present in data as ASCII or UTF-16LE, in the order given, each at most once."""
    if not isinstance(data, bytes):
        raise TypeError(f"data must be bytes, got {type(data).__name__}")
    if not isinstance(identifiers, tuple):
        raise TypeError(f"identifiers must be a tuple of str, got {type(identifiers).__name__}")
    for index, identifier in enumerate(identifiers):
        if not isinstance(identifier, str):
            raise TypeError(f"identifiers[{index}] must be a str, got {type(identifier).__name__}")
        if not identifier:
            raise ValueError(f"identifiers[{index}] must not be empty")
        if not identifier.isascii():
            raise ValueError(f"identifiers[{index}] must be ASCII, got {identifier!r}")

    found: list[str] = []
    for identifier in identifiers:
        if identifier in found:
            continue
        if identifier.encode("ascii") in data or identifier.encode("utf-16-le") in data:
            found.append(identifier)
    return found


def extract_pkcs7_certificates(signature_block: bytes) -> list[bytes]:
    """Return each certificate (full DER) of a PKCS#7 SignedData, without verifying anything."""
    if not isinstance(signature_block, bytes):
        raise TypeError(f"signature_block must be bytes, got {type(signature_block).__name__}")

    # Each level is sliced out so that a child can never claim bytes beyond its parent.
    try:
        outer_tag, outer_start, outer_end = read_der_element(signature_block, 0)
        if outer_tag != DER_TAG_SEQUENCE:
            raise ApkFormatError(f"outer element has tag 0x{outer_tag:02x}, expected a SEQUENCE (0x30)")
        content_info = signature_block[outer_start:outer_end]

        object_identifier_tag, _, object_identifier_end = read_der_element(content_info, 0)
        if object_identifier_tag != DER_TAG_OBJECT_IDENTIFIER:
            raise ApkFormatError(f"content type has tag 0x{object_identifier_tag:02x}, expected an OID (0x06)")
        explicit_tag, explicit_start, explicit_end = read_der_element(content_info, object_identifier_end)
        if explicit_tag != DER_TAG_CONTEXT_SPECIFIC_ZERO_CONSTRUCTED:
            raise ApkFormatError(f"content has tag 0x{explicit_tag:02x}, expected [0] EXPLICIT (0xa0)")
        explicit_content = content_info[explicit_start:explicit_end]

        signed_data_tag, signed_data_start, signed_data_end = read_der_element(explicit_content, 0)
        if signed_data_tag != DER_TAG_SEQUENCE:
            raise ApkFormatError(f"SignedData has tag 0x{signed_data_tag:02x}, expected a SEQUENCE (0x30)")
        signed_data = explicit_content[signed_data_start:signed_data_end]

        certificates_region = b""
        offset = 0
        while offset < len(signed_data):
            child_tag, child_start, child_end = read_der_element(signed_data, offset)
            if child_tag == DER_TAG_CONTEXT_SPECIFIC_ZERO_CONSTRUCTED:
                certificates_region = signed_data[child_start:child_end]
                break
            offset = child_end

        certificates: list[bytes] = []
        offset = 0
        while offset < len(certificates_region):
            _, _, certificate_end = read_der_element(certificates_region, offset)
            certificates.append(certificates_region[offset:certificate_end])
            offset = certificate_end
    except ApkFormatError as error:
        raise ApkFormatError(f"malformed PKCS#7 signature block: {error}") from error
    return certificates


def read_v1_signature_block(apk: zipfile.ZipFile, entry: zipfile.ZipInfo) -> bytes:
    """Return the content of one v1 signature file of the archive."""
    if not isinstance(apk, zipfile.ZipFile):
        raise TypeError(f"apk must be a zipfile.ZipFile, got {type(apk).__name__}")
    if not isinstance(entry, zipfile.ZipInfo):
        raise TypeError(f"entry must be a zipfile.ZipInfo, got {type(entry).__name__}")

    if entry.file_size > V1_SIGNATURE_BLOCK_MAXIMUM_SIZE:
        raise ApkFormatError(
            f"it is {entry.file_size} bytes uncompressed, over the limit of {V1_SIGNATURE_BLOCK_MAXIMUM_SIZE} bytes"
        )
    # Android reads only stored and deflated entries, and zipfile cannot cap the memory that other methods use.
    if entry.compress_type not in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
        raise ApkFormatError(f"it uses compression method {entry.compress_type}, which Android does not read")
    # Any Exception: zipfile and the codecs behind it raise too many types for a fixed list to cover hostile archives.
    # The bounded read caps memory even when the header understates the size.
    try:
        with apk.open(entry) as stream:
            return stream.read(V1_SIGNATURE_BLOCK_MAXIMUM_SIZE)
    except Exception as error:
        raise ApkFormatError(f"could not read it: {error}") from error


def read_v1_signer_certificates(apk: zipfile.ZipFile) -> tuple[list[bytes], list[str]]:
    """Return the certificates of every META-INF signature block (.RSA, .DSA, .EC) in the archive, and the problems."""
    if not isinstance(apk, zipfile.ZipFile):
        raise TypeError(f"apk must be a zipfile.ZipFile, got {type(apk).__name__}")

    certificates: list[bytes] = []
    problems: list[str] = []
    # infolist rather than namelist: entries sharing a name are all read, so none can hide a certificate.
    for entry in apk.infolist():
        upper_name = entry.filename.upper()
        # Android only honours files directly inside META-INF/, so a nested one is not a signer.
        if not upper_name.startswith(V1_SIGNATURE_BLOCK_DIRECTORY) or not upper_name.endswith(
            V1_SIGNATURE_BLOCK_EXTENSIONS
        ):
            continue
        if "/" in upper_name[len(V1_SIGNATURE_BLOCK_DIRECTORY) :]:
            continue
        try:
            signature_block = read_v1_signature_block(apk, entry)
            certificates.extend(extract_pkcs7_certificates(signature_block))
        except ApkFormatError as error:
            problems.append(f"signature file {entry.filename!r}: {error}")
    return certificates, problems


def find_central_directory_offset(apk_path: Path) -> int:
    """Return the central directory offset from the end of central directory record, found as Android finds it."""
    if not isinstance(apk_path, Path):
        raise TypeError(f"apk_path must be a pathlib.Path, got {type(apk_path).__name__}")

    try:
        with apk_path.open("rb") as apk_file:
            file_size = apk_file.seek(0, io.SEEK_END)
            tail_start = max(0, file_size - END_OF_CENTRAL_DIRECTORY_SEARCH_WINDOW)
            apk_file.seek(tail_start)
            tail = apk_file.read()
    except OSError as error:
        raise ApkFormatError(f"could not read the file: {error}") from error

    # Only a record whose comment length reaches exactly to the end of the file counts, as Android does:
    # otherwise an end record faked inside the comment could hide the real signing block.
    record_position = -1
    if len(tail) >= END_OF_CENTRAL_DIRECTORY_MINIMUM_SIZE:
        search_end = len(tail) - END_OF_CENTRAL_DIRECTORY_MINIMUM_SIZE + len(END_OF_CENTRAL_DIRECTORY_SIGNATURE)
        record_position = tail.rfind(END_OF_CENTRAL_DIRECTORY_SIGNATURE, 0, search_end)
    try:
        while record_position != -1:
            (comment_length,) = struct.unpack_from("<H", tail, record_position + 20)
            if record_position + END_OF_CENTRAL_DIRECTORY_MINIMUM_SIZE + comment_length == len(tail):
                break
            record_position = tail.rfind(END_OF_CENTRAL_DIRECTORY_SIGNATURE, 0, record_position + 3)
        if record_position == -1:
            raise ApkFormatError("no end of central directory record found, so this is not a ZIP file")

        # shortcut: ZIP64 archives are rejected, upgrade when an APK over 4 GiB must be checked.
        (central_directory_size,) = struct.unpack_from("<I", tail, record_position + 12)
        (central_directory_offset,) = struct.unpack_from("<I", tail, record_position + 16)
    except struct.error as error:
        raise ApkFormatError(f"the end of central directory record could not be read: {error}") from error
    if central_directory_offset == ZIP64_OFFSET_MARKER:
        raise ApkFormatError("the central directory offset is the ZIP64 marker, which is not supported")
    record_offset = tail_start + record_position
    if central_directory_offset > record_offset:
        raise ApkFormatError(
            f"central directory offset {central_directory_offset} lies past the end of central directory"
            f" record at offset {record_offset}"
        )
    # Android requires the central directory to end exactly where the end record starts.
    if central_directory_offset + central_directory_size != record_offset:
        raise ApkFormatError(
            f"the central directory at offset {central_directory_offset} with size {central_directory_size}"
            f" does not end at the end of central directory record at offset {record_offset}"
        )
    return central_directory_offset


def check_central_directory_agreement(apk: zipfile.ZipFile, central_directory_offset: int) -> None:
    """Raise ApkFormatError unless zipfile reads the central directory at the offset the end record gave."""
    if not isinstance(apk, zipfile.ZipFile):
        raise TypeError(f"apk must be a zipfile.ZipFile, got {type(apk).__name__}")
    if isinstance(central_directory_offset, bool) or not isinstance(central_directory_offset, int):
        raise TypeError(
            f"central_directory_offset must be an int (and not a bool), got {type(central_directory_offset).__name__}"
        )
    if central_directory_offset < 0:
        raise ValueError(f"central_directory_offset must not be negative, got {central_directory_offset}")

    # zipfile follows the last end record it finds, even one hidden in the ZIP comment, which Android ignores.
    if apk.start_dir != central_directory_offset:
        raise ApkFormatError(
            f"zipfile and Android disagree on the archive: zipfile reads the central directory at offset"
            f" {apk.start_dir}, the end of central directory record says {central_directory_offset}"
        )


def read_apk_signing_block(apk_path: Path) -> bytes | None:
    """Return the ID-value pairs region of the APK Signing Block, or None if the APK has none (v1 only)."""
    if not isinstance(apk_path, Path):
        raise TypeError(f"apk_path must be a pathlib.Path, got {type(apk_path).__name__}")

    try:
        central_directory_offset = find_central_directory_offset(apk_path)
    except ApkFormatError as error:
        raise ApkFormatError(f"cannot locate the signing block: {error}") from error
    if central_directory_offset < SIGNING_BLOCK_TRAILER_SIZE:
        return None

    try:
        with apk_path.open("rb") as apk_file:
            apk_file.seek(central_directory_offset - SIGNING_BLOCK_TRAILER_SIZE)
            trailer = apk_file.read(SIGNING_BLOCK_TRAILER_SIZE)
            if len(trailer) != SIGNING_BLOCK_TRAILER_SIZE:
                raise ApkFormatError(f"the {SIGNING_BLOCK_TRAILER_SIZE} bytes before the central directory are missing")
            if trailer[8:] != SIGNING_BLOCK_MAGIC:
                return None
            (trailing_size,) = struct.unpack_from("<Q", trailer, 0)
            if trailing_size < SIGNING_BLOCK_TRAILER_SIZE:
                raise ApkFormatError(
                    f"signing block size {trailing_size} is too small to hold its own trailing size and magic"
                )
            block_start = central_directory_offset - (trailing_size + 8)
            if block_start < 0:
                raise ApkFormatError(f"signing block of size {trailing_size} would start before the start of the file")

            apk_file.seek(block_start)
            leading_size_field = apk_file.read(8)
            if len(leading_size_field) != 8:
                raise ApkFormatError(f"the leading size field at offset {block_start} is truncated")
            (leading_size,) = struct.unpack("<Q", leading_size_field)
            if leading_size != trailing_size:
                raise ApkFormatError(
                    f"signing block size fields disagree: {leading_size} at the start, {trailing_size} at the end"
                )
            pairs_length = trailing_size - SIGNING_BLOCK_TRAILER_SIZE
            pairs = apk_file.read(pairs_length)
            if len(pairs) != pairs_length:
                raise ApkFormatError(f"the signing block pairs are truncated: expected {pairs_length} bytes")
    except OSError as error:
        raise ApkFormatError(f"could not read the file: {error}") from error
    except struct.error as error:
        raise ApkFormatError(f"the signing block has an unreadable field: {error}") from error
    return pairs


def read_signing_block_certificates(signing_block: bytes) -> list[bytes]:
    """Return the certificates of every v2, v3 and v3.1 signer in the pairs region of an APK Signing Block."""
    if not isinstance(signing_block, bytes):
        raise TypeError(f"signing_block must be bytes, got {type(signing_block).__name__}")

    certificates: list[bytes] = []
    offset = 0
    try:
        while offset < len(signing_block):
            if offset + 8 > len(signing_block):
                raise ApkFormatError(f"pair length is truncated at offset {offset} of {len(signing_block)} bytes")
            (pair_length,) = struct.unpack_from("<Q", signing_block, offset)
            pair_start = offset + 8
            if pair_length < 4:
                raise ApkFormatError(f"pair at offset {offset} has length {pair_length}, too small to hold its ID")
            if pair_start + pair_length > len(signing_block):
                raise ApkFormatError(
                    f"pair at offset {offset} claims {pair_length} bytes but its length runs past the end"
                    f" of the signing block ({len(signing_block)} bytes)"
                )
            (identifier,) = struct.unpack_from("<I", signing_block, pair_start)
            value = signing_block[pair_start + 4 : pair_start + pair_length]
            offset = pair_start + pair_length
            if identifier not in SIGNATURE_SCHEME_BLOCK_IDS:
                continue

            try:
                # Android takes the first length-prefixed slice of the value and ignores what follows it.
                signers_sequence = read_first_length_prefixed_item(value)
                for signer_number, signer in enumerate(read_length_prefixed_items(signers_sequence)):
                    if len(signer) < 4:
                        raise ApkFormatError(f"signer {signer_number} is too short to hold its signed data length")
                    (signed_data_length,) = struct.unpack_from("<I", signer, 0)
                    if 4 + signed_data_length > len(signer):
                        raise ApkFormatError(f"signer {signer_number} signed data length runs past the end")
                    signed_data = signer[4 : 4 + signed_data_length]

                    if len(signed_data) < 4:
                        raise ApkFormatError(f"signer {signer_number} signed data is too short to hold its digests")
                    (digests_length,) = struct.unpack_from("<I", signed_data, 0)
                    certificates_length_offset = 4 + digests_length
                    if certificates_length_offset + 4 > len(signed_data):
                        raise ApkFormatError(
                            f"signer {signer_number} digests length leaves no room for the certificates length"
                        )
                    (certificates_length,) = struct.unpack_from("<I", signed_data, certificates_length_offset)
                    certificates_start = certificates_length_offset + 4
                    if certificates_start + certificates_length > len(signed_data):
                        raise ApkFormatError(f"signer {signer_number} certificates length runs past the end")
                    signer_certificates = read_length_prefixed_items(
                        signed_data[certificates_start : certificates_start + certificates_length]
                    )
                    if not all(signer_certificates):
                        raise ApkFormatError(f"signer {signer_number} has an empty certificate")
                    certificates.extend(signer_certificates)
            except ApkFormatError as error:
                raise ApkFormatError(
                    f"signature scheme pair 0x{identifier:08x} at offset {pair_start - 8} is malformed: {error}"
                ) from error
    except struct.error as error:
        raise ApkFormatError(f"signing block field at offset {offset} could not be read: {error}") from error
    return certificates


def read_signer_certificates(apk_path: Path) -> tuple[frozenset[bytes], list[str]]:
    """Return every signer certificate (DER) of the APK, and the problems met while reading its signatures.

    The v1 signature files and the APK Signing Block are both read; a failure in one does not hide the other's result.
    """
    if not isinstance(apk_path, Path):
        raise TypeError(f"apk_path must be a pathlib.Path, got {type(apk_path).__name__}")

    # Any Exception, for the same reason as in read_v1_signature_block.
    try:
        apk = zipfile.ZipFile(apk_path)
    except Exception as error:
        raise ApkFormatError(f"could not open {apk_path} as a ZIP archive: {error}") from error
    with apk:
        try:
            central_directory_offset = find_central_directory_offset(apk_path)
            check_central_directory_agreement(apk, central_directory_offset)
        except ApkFormatError as error:
            raise ApkFormatError(f"cannot trust the ZIP structure of {apk_path}: {error}") from error
        v1_certificates, problems = read_v1_signer_certificates(apk)

    signing_block_certificates: list[bytes] = []
    try:
        signing_block = read_apk_signing_block(apk_path)
        if signing_block is not None:
            signing_block_certificates = read_signing_block_certificates(signing_block)
    except ApkFormatError as error:
        problems.append(f"APK Signing Block: {error}")
    return frozenset(v1_certificates + signing_block_certificates), problems
