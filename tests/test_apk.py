import io
import struct
import tracemalloc
import zipfile
import zlib
from collections.abc import Callable
from pathlib import Path

import pytest

from videostrong_botnet_detector import apk as apk_module
from videostrong_botnet_detector.apk import ApkFormatError

FIXTURES_DIRECTORY = Path(__file__).parent / "fixtures"
FIRST_CERTIFICATE = (FIXTURES_DIRECTORY / "first_certificate.der").read_bytes()
SECOND_CERTIFICATE = (FIXTURES_DIRECTORY / "second_certificate.der").read_bytes()
FIRST_CERTIFICATE_PKCS7 = (FIXTURES_DIRECTORY / "first_certificate.p7").read_bytes()
TWO_CERTIFICATES_PKCS7 = (FIXTURES_DIRECTORY / "two_certificates.p7").read_bytes()


def prefix_with_length(data: bytes) -> bytes:
    return struct.pack("<I", len(data)) + data


def encode_der_element(tag: int, content: bytes) -> bytes:
    if len(content) < 0x80:
        encoded_length = bytes([len(content)])
    else:
        length_bytes = len(content).to_bytes((len(content).bit_length() + 7) // 8, "big")
        encoded_length = bytes([0x80 | len(length_bytes)]) + length_bytes
    return bytes([tag]) + encoded_length + content


def build_pkcs7(certificates_content: bytes | None, trailing_signed_data: bytes = b"") -> bytes:
    """A minimal PKCS#7 SignedData; certificates_content=None omits the [0] certificates element."""
    certificates = b"" if certificates_content is None else encode_der_element(0xA0, certificates_content)
    signed_data = (
        encode_der_element(0x02, b"\x01")
        + encode_der_element(0x31, b"")
        + encode_der_element(0x30, encode_der_element(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"))
        + certificates
        + trailing_signed_data
        + encode_der_element(0x31, b"")
    )
    return encode_der_element(
        0x30,
        encode_der_element(0x06, b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02")
        + encode_der_element(0xA0, encode_der_element(0x30, signed_data)),
    )


def build_zip(entries: dict[str, bytes], compression: int = zipfile.ZIP_STORED) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression) as archive:
        for name, content in entries.items():
            archive.writestr(name, content)
    return buffer.getvalue()


def build_zip_with_encrypted_entry(name: str, content: bytes) -> bytes:
    """A zip whose only entry has the encryption flag set in both its local header and its central directory record."""
    archive = bytearray(build_zip({name: content}))
    archive[6] |= 0x01
    archive[archive.index(b"PK\x01\x02") + 8] |= 0x01
    return bytes(archive)


def build_zip_with_corrupt_compressed_entry(name: str, content: bytes, compression: int, header_size: int) -> bytes:
    """A zip whose only entry is compressed, with its data overwritten after header_size bytes of method header."""
    corrupted = bytearray(build_zip({name: content}, compression))
    data_start = 30 + len(name.encode()) + header_size
    corrupted[data_start : data_start + 8] = b"\xff" * 8
    return bytes(corrupted)


def build_zip_with_understated_size(name: str, content: bytes, declared_size: int) -> bytes:
    """A deflated zip whose only entry declares declared_size uncompressed bytes in both of its headers."""
    archive = bytearray(build_zip({name: content}, zipfile.ZIP_DEFLATED))
    struct.pack_into("<I", archive, 22, declared_size)
    struct.pack_into("<I", archive, archive.index(b"PK\x01\x02") + 24, declared_size)
    return bytes(archive)


def build_zip_with_invalid_utf8_name() -> bytes:
    """A zip whose only entry has the UTF-8 name flag set but a name that is not valid UTF-8."""
    archive = build_zip({"META-INF/\u00e9.RSA": FIRST_CERTIFICATE_PKCS7})
    return archive.replace("\u00e9".encode(), b"\xff\xfe")


SIGNING_BLOCK_MAGIC = b"APK Sig Block 42"
SIGNATURE_SCHEME_V2_BLOCK_ID = 0x7109871A
SIGNATURE_SCHEME_V3_BLOCK_ID = 0xF05368C0
SIGNATURE_SCHEME_V3_1_BLOCK_ID = 0x1B93AD61


def build_end_of_central_directory(
    central_directory_offset: int, comment: bytes = b"", central_directory_size: int = 0
) -> bytes:
    return (
        b"PK\x05\x06"
        + struct.pack("<HHHHIIH", 0, 0, 0, 0, central_directory_size, central_directory_offset, len(comment))
        + comment
    )


def build_signing_block_pair(identifier: int, value: bytes) -> bytes:
    return struct.pack("<QI", len(value) + 4, identifier) + value


def build_signing_block(pairs: bytes) -> bytes:
    size = len(pairs) + 24
    return struct.pack("<Q", size) + pairs + struct.pack("<Q", size) + SIGNING_BLOCK_MAGIC


def build_signers_value(certificates_per_signer: list[list[bytes]], *, with_sdk_range: bool) -> bytes:
    """The value of a v2 (with_sdk_range=False) or v3 and v3.1 (True) pair, with placeholder digests and signatures."""
    signers = b""
    for certificates in certificates_per_signer:
        certificates_sequence = b"".join(prefix_with_length(certificate) for certificate in certificates)
        signed_data = prefix_with_length(b"placeholder digests") + prefix_with_length(certificates_sequence)
        sdk_range = struct.pack("<II", 24, 0x7FFFFFFF) if with_sdk_range else b""
        signed_data += sdk_range + prefix_with_length(b"placeholder additional attributes")
        signer = prefix_with_length(signed_data) + sdk_range
        signer += prefix_with_length(b"placeholder signatures") + prefix_with_length(b"placeholder public key")
        signers += prefix_with_length(signer)
    return prefix_with_length(signers)


def build_apk(entries: dict[str, bytes], signing_block_pairs: bytes | None) -> bytes:
    """A zip whose signing block, if any, sits immediately before the central directory."""
    archive = build_zip(entries)
    if signing_block_pairs is None:
        return archive
    end_record_start = len(archive) - 22
    (central_directory_offset,) = struct.unpack_from("<I", archive, end_record_start + 16)
    signing_block = build_signing_block(signing_block_pairs)
    shifted_offset = struct.pack("<I", central_directory_offset + len(signing_block))
    end_record = archive[end_record_start : end_record_start + 16] + shifted_offset + archive[end_record_start + 20 :]
    return (
        archive[:central_directory_offset]
        + signing_block
        + archive[central_directory_offset:end_record_start]
        + end_record
    )


NOT_ZIP_ARCHIVES = (Path("app.apk"), "app.apk", None, io.BytesIO(b""))
NOT_PATH_VALUES = ("app.apk", None, b"app.apk", 5, io.BytesIO(b""))
NOT_BYTES_VALUES = ("text", None, 5, [b"a"], bytearray(b""))
NOT_INTEGER_OFFSETS = ("0", 0.5, None, True, b"\x00")
SIGNATURE_SCHEME_BLOCK_IDS = (
    SIGNATURE_SCHEME_V2_BLOCK_ID,
    SIGNATURE_SCHEME_V3_BLOCK_ID,
    SIGNATURE_SCHEME_V3_1_BLOCK_ID,
)

END_RECORD_MISSING_CASES = {
    "empty file": b"",
    "short file": b"PK\x05\x06",
    "random bytes": b"not a zip file at all, just text" * 10,
    "record cut short": build_end_of_central_directory(0)[:21],
    "record with a wrong comment length": build_end_of_central_directory(0) + b"x",
    "record beyond the search window": build_end_of_central_directory(0) + b"\x00" * (22 + 65535),
}
CENTRAL_DIRECTORY_OFFSET_INCONSISTENT_CASES = {
    "offset past the end record": (build_end_of_central_directory(1000), "past the end of central directory"),
    "zip64 marker": (b"\x00" * 100 + build_end_of_central_directory(0xFFFFFFFF), "ZIP64"),
}


@pytest.fixture
def write_file(tmp_path: Path) -> Callable[[bytes], Path]:
    def write(content: bytes) -> Path:
        path = tmp_path / "app.apk"
        path.write_bytes(content)
        return path

    return write


class TestReadDerElement:
    @pytest.mark.parametrize("wrong_data", ("text", None, 5, [1, 2], bytearray(b"\x30\x00")))
    def test_rejects_data_that_is_not_bytes(self, wrong_data: object) -> None:
        with pytest.raises(TypeError, match="data must be bytes"):
            apk_module.read_der_element(wrong_data, 0)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("wrong_offset", NOT_INTEGER_OFFSETS)
    def test_rejects_offset_that_is_not_an_integer(self, wrong_offset: object) -> None:
        with pytest.raises(TypeError, match="offset must be an int"):
            apk_module.read_der_element(b"\x30\x00", wrong_offset)  # ty: ignore[invalid-argument-type]

    def test_rejects_negative_offset(self) -> None:
        with pytest.raises(ValueError, match="offset must not be negative, got -1"):
            apk_module.read_der_element(b"\x30\x00", -1)

    @pytest.mark.parametrize(
        ("data", "offset", "expected_message"),
        [
            pytest.param(b"", 0, "truncated", id="empty data"),
            pytest.param(b"\x30\x00", 2, "truncated", id="offset at end of data"),
            pytest.param(b"\x30\x00", 9, "truncated", id="offset past end of data"),
            pytest.param(b"\x30", 0, "truncated", id="tag without length"),
            pytest.param(b"\x30\x80\x00\x00", 0, "indefinite", id="indefinite length"),
            pytest.param(b"\x1f\x81\x00\x00", 0, "multi-byte tag", id="multi-byte tag"),
            pytest.param(b"\xff\x00", 0, "multi-byte tag", id="multi-byte tag with class bits"),
            pytest.param(b"\x30\x05\x00", 0, "past the end", id="short length past the end"),
            pytest.param(b"\x30\x82", 0, "truncated", id="long length bytes missing"),
            pytest.param(b"\x30\x82\x01", 0, "truncated", id="long length bytes cut short"),
            pytest.param(b"\x30\x82\x01\x00" + b"x" * 255, 0, "past the end", id="long length past the end"),
            pytest.param(b"\x30\x84\xff\xff\xff\xff", 0, "past the end", id="four byte length past the end"),
            pytest.param(b"\x30\xff" + b"\xff" * 127, 0, "past the end", id="huge length of length"),
        ],
    )
    def test_raises_apk_format_error_when_data_is_truncated_or_malformed(
        self, data: bytes, offset: int, expected_message: str
    ) -> None:
        with pytest.raises(ApkFormatError, match=expected_message):
            apk_module.read_der_element(data, offset)

    def test_returns_tag_and_content_bounds_of_short_form_element(self) -> None:
        assert apk_module.read_der_element(b"\x30\x03abc", 0) == (0x30, 2, 5)

    def test_returns_tag_and_content_bounds_at_a_non_zero_offset(self) -> None:
        assert apk_module.read_der_element(b"zz\x04\x02ab", 2) == (0x04, 4, 6)

    def test_returns_tag_and_content_bounds_of_empty_element(self) -> None:
        assert apk_module.read_der_element(b"\x05\x00", 0) == (0x05, 2, 2)

    def test_returns_tag_and_content_bounds_of_long_form_elements(self) -> None:
        assert apk_module.read_der_element(b"\x04\x81\x80" + b"x" * 128, 0) == (0x04, 3, 131)
        assert apk_module.read_der_element(b"\x30\x82\x01\x00" + b"x" * 256, 0) == (0x30, 4, 260)

    def test_returns_element_bounds_ignoring_trailing_data(self) -> None:
        assert apk_module.read_der_element(b"\x30\x01a\x30\x01b", 0) == (0x30, 2, 3)

    def test_returns_bounds_of_a_real_certificate(self) -> None:
        assert apk_module.read_der_element(FIRST_CERTIFICATE, 0) == (0x30, 4, len(FIRST_CERTIFICATE))


class TestReadLengthPrefixedItems:
    @pytest.mark.parametrize("wrong_data", ("text", None, 5, [b"a"], bytearray(b"")))
    def test_rejects_data_that_is_not_bytes(self, wrong_data: object) -> None:
        with pytest.raises(TypeError, match="data must be bytes"):
            apk_module.read_length_prefixed_items(wrong_data)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("truncated_prefix", (b"\x01", b"\x01\x00\x00", prefix_with_length(b"ab") + b"\x01\x00"))
    def test_raises_apk_format_error_when_a_prefix_is_truncated(self, truncated_prefix: bytes) -> None:
        with pytest.raises(ApkFormatError, match="prefix is truncated"):
            apk_module.read_length_prefixed_items(truncated_prefix)

    @pytest.mark.parametrize(
        "data", (b"\x05\x00\x00\x00ab", prefix_with_length(b"ab") + b"\xff\xff\xff\xff", b"\x01\x00\x00\x00")
    )
    def test_raises_apk_format_error_when_a_length_runs_past_the_end(self, data: bytes) -> None:
        with pytest.raises(ApkFormatError, match="runs past the end"):
            apk_module.read_length_prefixed_items(data)

    def test_returns_empty_list_for_empty_data(self) -> None:
        assert apk_module.read_length_prefixed_items(b"") == []

    def test_returns_each_item_in_order(self) -> None:
        data = prefix_with_length(b"one") + prefix_with_length(b"") + prefix_with_length(b"three")
        assert apk_module.read_length_prefixed_items(data) == [b"one", b"", b"three"]

    def test_returns_a_single_item(self) -> None:
        assert apk_module.read_length_prefixed_items(prefix_with_length(FIRST_CERTIFICATE)) == [FIRST_CERTIFICATE]


class TestReadFirstLengthPrefixedItem:
    @pytest.mark.parametrize("wrong_data", ("text", None, 5, [b"a"], bytearray(b"")))
    def test_rejects_data_that_is_not_bytes(self, wrong_data: object) -> None:
        with pytest.raises(TypeError, match="data must be bytes"):
            apk_module.read_first_length_prefixed_item(wrong_data)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("truncated_prefix", (b"", b"\x01", b"\x01\x00\x00"))
    def test_raises_apk_format_error_when_the_prefix_is_truncated(self, truncated_prefix: bytes) -> None:
        with pytest.raises(ApkFormatError, match="prefix is truncated"):
            apk_module.read_first_length_prefixed_item(truncated_prefix)

    @pytest.mark.parametrize("data", (b"\x05\x00\x00\x00ab", b"\x01\x00\x00\x00", b"\xff\xff\xff\xff"))
    def test_raises_apk_format_error_when_the_length_runs_past_the_end(self, data: bytes) -> None:
        with pytest.raises(ApkFormatError, match="runs past the end"):
            apk_module.read_first_length_prefixed_item(data)

    def test_returns_the_only_item(self) -> None:
        assert apk_module.read_first_length_prefixed_item(prefix_with_length(FIRST_CERTIFICATE)) == FIRST_CERTIFICATE

    def test_returns_an_empty_item(self) -> None:
        assert apk_module.read_first_length_prefixed_item(prefix_with_length(b"")) == b""

    @pytest.mark.parametrize("trailing_bytes", (b"\x00", b"\x01\x00", prefix_with_length(b"second"), b"\xff" * 100))
    def test_returns_the_first_item_ignoring_whatever_follows_it(self, trailing_bytes: bytes) -> None:
        data = prefix_with_length(b"first") + trailing_bytes
        assert apk_module.read_first_length_prefixed_item(data) == b"first"


class TestFindIdentifiers:
    @pytest.mark.parametrize("wrong_data", ("text", None, 5, bytearray(b"abc")))
    def test_rejects_data_that_is_not_bytes(self, wrong_data: object) -> None:
        with pytest.raises(TypeError, match="data must be bytes"):
            apk_module.find_identifiers(wrong_data, ("abc",))  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("wrong_identifiers", (["abc"], "abc", None, {"abc"}, b"abc"))
    def test_rejects_identifiers_that_are_not_a_tuple(self, wrong_identifiers: object) -> None:
        with pytest.raises(TypeError, match="identifiers must be a tuple"):
            apk_module.find_identifiers(b"abc", wrong_identifiers)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("wrong_identifier", (b"abc", 5, None, ("abc",)))
    def test_rejects_an_identifier_that_is_not_a_string(self, wrong_identifier: object) -> None:
        with pytest.raises(TypeError, match=r"identifiers\[1\] must be a str"):
            apk_module.find_identifiers(b"abc", ("abc", wrong_identifier))  # ty: ignore[invalid-argument-type]

    def test_rejects_an_empty_identifier(self) -> None:
        with pytest.raises(ValueError, match=r"identifiers\[0\] must not be empty"):
            apk_module.find_identifiers(b"abc", ("",))

    @pytest.mark.parametrize("non_ascii_identifier", ("café", "中文", "abc\x80"))
    def test_rejects_a_non_ascii_identifier(self, non_ascii_identifier: str) -> None:
        with pytest.raises(ValueError, match=r"identifiers\[0\] must be ASCII"):
            apk_module.find_identifiers(b"abc", (non_ascii_identifier,))

    def test_returns_identifier_found_as_ascii(self) -> None:
        assert apk_module.find_identifiers(b"xx com.bad.app yy", ("com.bad.app",)) == ["com.bad.app"]

    def test_returns_identifier_found_as_utf16_little_endian(self) -> None:
        data = b"\x00\x01" + "com.bad.app".encode("utf-16-le") + b"\x00"
        assert apk_module.find_identifiers(data, ("com.bad.app",)) == ["com.bad.app"]

    def test_returns_nothing_for_utf16_big_endian_or_absent_identifiers(self) -> None:
        assert apk_module.find_identifiers("com.bad.app".encode("utf-16-be"), ("com.bad.app",)) == []
        assert apk_module.find_identifiers(b"nothing here", ("com.bad.app",)) == []

    def test_returns_identifiers_in_the_order_given_not_the_order_found(self) -> None:
        assert apk_module.find_identifiers(b"second first", ("first", "missing", "second")) == ["first", "second"]

    def test_returns_each_identifier_once(self) -> None:
        data = b"dup dup " + "dup".encode("utf-16-le")
        assert apk_module.find_identifiers(data, ("dup", "dup")) == ["dup"]

    def test_returns_empty_list_for_empty_data_or_no_identifiers(self) -> None:
        assert apk_module.find_identifiers(b"", ("abc",)) == []
        assert apk_module.find_identifiers(b"abc", ()) == []

    def test_matches_case_sensitively(self) -> None:
        assert apk_module.find_identifiers(b"ABC", ("abc",)) == []


PKCS7_OID_CONTENT = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02"
EMPTY_SIGNED_DATA = encode_der_element(0x30, b"")


class TestExtractPkcs7Certificates:
    @pytest.mark.parametrize("wrong_block", ("text", None, 5, [b"a"], bytearray(FIRST_CERTIFICATE_PKCS7)))
    def test_rejects_signature_block_that_is_not_bytes(self, wrong_block: object) -> None:
        with pytest.raises(TypeError, match="signature_block must be bytes"):
            apk_module.extract_pkcs7_certificates(wrong_block)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("cut_point", (0, 1, 2, 10, 100, len(FIRST_CERTIFICATE_PKCS7) - 1))
    def test_raises_apk_format_error_when_the_der_is_truncated(self, cut_point: int) -> None:
        with pytest.raises(ApkFormatError, match="PKCS#7"):
            apk_module.extract_pkcs7_certificates(FIRST_CERTIFICATE_PKCS7[:cut_point])

    def test_raises_apk_format_error_when_the_der_has_an_indefinite_length(self) -> None:
        indefinite = b"\x30\x80" + FIRST_CERTIFICATE_PKCS7[4:] + b"\x00\x00"
        with pytest.raises(ApkFormatError, match="indefinite"):
            apk_module.extract_pkcs7_certificates(indefinite)

    @pytest.mark.parametrize(
        "malformed",
        [
            pytest.param(encode_der_element(0x04, b"abc"), id="outer element is not a sequence"),
            pytest.param(encode_der_element(0x30, encode_der_element(0x04, b"abc")), id="object identifier missing"),
            pytest.param(
                encode_der_element(0x30, encode_der_element(0x06, PKCS7_OID_CONTENT)), id="explicit wrapper missing"
            ),
            pytest.param(
                encode_der_element(
                    0x30, encode_der_element(0x06, PKCS7_OID_CONTENT) + encode_der_element(0xA1, EMPTY_SIGNED_DATA)
                ),
                id="explicit wrapper has wrong tag",
            ),
            pytest.param(
                encode_der_element(
                    0x30,
                    encode_der_element(0x06, PKCS7_OID_CONTENT)
                    + encode_der_element(0xA0, encode_der_element(0x31, b"")),
                ),
                id="signed data is not a sequence",
            ),
            pytest.param(
                encode_der_element(0x30, encode_der_element(0x06, PKCS7_OID_CONTENT) + b"\xa0\x00"),
                id="wrapper is empty",
            ),
        ],
    )
    def test_raises_apk_format_error_when_a_structural_element_has_the_wrong_tag(self, malformed: bytes) -> None:
        with pytest.raises(ApkFormatError, match="PKCS#7"):
            apk_module.extract_pkcs7_certificates(malformed)

    def test_raises_apk_format_error_when_a_certificate_runs_past_the_certificates_element(self) -> None:
        overlong_certificate = b"\x30\x82\x10\x00" + b"x" * 8
        with pytest.raises(ApkFormatError, match="PKCS#7"):
            apk_module.extract_pkcs7_certificates(build_pkcs7(overlong_certificate))

    def test_raises_apk_format_error_when_the_certificates_element_runs_past_signed_data(self) -> None:
        signed_data_with_overlong_element = build_pkcs7(None, trailing_signed_data=b"\xa0\x7f")
        with pytest.raises(ApkFormatError, match="PKCS#7"):
            apk_module.extract_pkcs7_certificates(signed_data_with_overlong_element)

    def test_raises_apk_format_error_when_a_length_is_larger_than_its_parent(self) -> None:
        pkcs7_with_short_outer_element = encode_der_element(0x30, build_pkcs7(FIRST_CERTIFICATE)[4:-1])
        with pytest.raises(ApkFormatError, match="PKCS#7"):
            apk_module.extract_pkcs7_certificates(pkcs7_with_short_outer_element)

    def test_returns_the_certificate_of_a_real_pkcs7_file(self) -> None:
        assert apk_module.extract_pkcs7_certificates(FIRST_CERTIFICATE_PKCS7) == [FIRST_CERTIFICATE]

    def test_returns_both_certificates_in_order_for_a_pkcs7_with_two(self) -> None:
        assert apk_module.extract_pkcs7_certificates(TWO_CERTIFICATES_PKCS7) == [FIRST_CERTIFICATE, SECOND_CERTIFICATE]

    def test_returns_certificates_when_a_crl_element_follows(self) -> None:
        pkcs7 = build_pkcs7(FIRST_CERTIFICATE, trailing_signed_data=encode_der_element(0xA1, b"crl"))
        assert apk_module.extract_pkcs7_certificates(pkcs7) == [FIRST_CERTIFICATE]

    def test_returns_certificates_ignoring_trailing_padding(self) -> None:
        assert apk_module.extract_pkcs7_certificates(FIRST_CERTIFICATE_PKCS7 + b"\x00" * 7) == [FIRST_CERTIFICATE]

    def test_returns_empty_list_when_signed_data_has_no_certificates(self) -> None:
        assert apk_module.extract_pkcs7_certificates(build_pkcs7(None)) == []

    def test_returns_empty_list_when_the_certificates_element_is_empty(self) -> None:
        assert apk_module.extract_pkcs7_certificates(build_pkcs7(b"")) == []


def open_archive_from_bytes(archive_bytes: bytes) -> zipfile.ZipFile:
    return zipfile.ZipFile(io.BytesIO(archive_bytes))


def open_archive_from_entries(entries: dict[str, bytes]) -> zipfile.ZipFile:
    return open_archive_from_bytes(build_zip(entries))


class TestReadV1SignatureBlock:
    @pytest.mark.parametrize("wrong_archive", NOT_ZIP_ARCHIVES)
    def test_rejects_an_archive_that_is_not_a_zip_file(self, wrong_archive: object) -> None:
        with open_archive_from_entries({"META-INF/CERT.RSA": b"x"}) as archive:
            entry = archive.infolist()[0]
        with pytest.raises(TypeError, match="apk must be a zipfile.ZipFile"):
            apk_module.read_v1_signature_block(wrong_archive, entry)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("wrong_entry", ("META-INF/CERT.RSA", None, 5, Path("META-INF/CERT.RSA")))
    def test_rejects_an_entry_that_is_not_a_zip_info(self, wrong_entry: object) -> None:
        with open_archive_from_entries({"META-INF/CERT.RSA": b"x"}) as archive:
            with pytest.raises(TypeError, match="entry must be a zipfile.ZipInfo"):
                apk_module.read_v1_signature_block(archive, wrong_entry)  # ty: ignore[invalid-argument-type]

    def test_raises_apk_format_error_when_the_entry_is_larger_than_the_limit(self) -> None:
        limit = 1024 * 1024
        archive_bytes = build_zip({"META-INF/LARGE.RSA": b"\x00" * (limit + 1)}, zipfile.ZIP_DEFLATED)
        with open_archive_from_bytes(archive_bytes) as archive:
            with pytest.raises(ApkFormatError, match=f"{limit + 1} bytes.*{limit} bytes"):
                apk_module.read_v1_signature_block(archive, archive.infolist()[0])

    @pytest.mark.parametrize(("compression", "method_name"), ((zipfile.ZIP_LZMA, "14"), (zipfile.ZIP_BZIP2, "12")))
    def test_raises_apk_format_error_when_the_entry_uses_a_compression_method_android_does_not_read(
        self, compression: int, method_name: str
    ) -> None:
        archive_bytes = build_zip({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}, compression)
        with open_archive_from_bytes(archive_bytes) as archive:
            with pytest.raises(ApkFormatError, match=f"compression method {method_name}"):
                apk_module.read_v1_signature_block(archive, archive.infolist()[0])

    @pytest.mark.parametrize(
        ("archive_bytes", "expected_cause"),
        [
            pytest.param(
                build_zip_with_encrypted_entry("META-INF/CERT.RSA", FIRST_CERTIFICATE_PKCS7),
                RuntimeError,
                id="encrypted entry",
            ),
            pytest.param(
                build_zip_with_corrupt_compressed_entry(
                    "META-INF/CERT.RSA", FIRST_CERTIFICATE_PKCS7, zipfile.ZIP_DEFLATED, 0
                ),
                zlib.error,
                id="corrupt deflate stream",
            ),
        ],
    )
    def test_raises_apk_format_error_when_the_entry_cannot_be_read(
        self, archive_bytes: bytes, expected_cause: type[Exception]
    ) -> None:
        with open_archive_from_bytes(archive_bytes) as archive:
            with pytest.raises(ApkFormatError, match="could not read it") as raised:
                apk_module.read_v1_signature_block(archive, archive.infolist()[0])
        assert isinstance(raised.value.__cause__, expected_cause)

    def test_returns_the_content_of_the_entry(self) -> None:
        with open_archive_from_entries({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}) as archive:
            assert apk_module.read_v1_signature_block(archive, archive.infolist()[0]) == FIRST_CERTIFICATE_PKCS7

    def test_returns_the_content_of_an_entry_exactly_as_large_as_the_limit(self) -> None:
        content = b"\x00" * (1024 * 1024)
        with open_archive_from_bytes(build_zip({"META-INF/EXACT.RSA": content}, zipfile.ZIP_DEFLATED)) as archive:
            assert apk_module.read_v1_signature_block(archive, archive.infolist()[0]) == content


class TestReadV1SignerCertificates:
    @pytest.mark.parametrize("wrong_archive", NOT_ZIP_ARCHIVES)
    def test_rejects_an_archive_that_is_not_a_zip_file(self, wrong_archive: object) -> None:
        with pytest.raises(TypeError, match="apk must be a zipfile.ZipFile"):
            apk_module.read_v1_signer_certificates(wrong_archive)  # ty: ignore[invalid-argument-type]

    def test_reports_problem_when_a_signature_block_is_not_pkcs7(self) -> None:
        with open_archive_from_entries({"META-INF/CERT.RSA": b"not pkcs7 at all"}) as archive:
            certificates, problems = apk_module.read_v1_signer_certificates(archive)
        assert certificates == []
        assert len(problems) == 1
        assert "META-INF/CERT.RSA" in problems[0]
        assert "PKCS#7" in problems[0]

    def test_reports_problem_when_a_signature_block_is_truncated(self) -> None:
        with open_archive_from_entries({"META-INF/CERT.EC": FIRST_CERTIFICATE_PKCS7[:200]}) as archive:
            certificates, problems = apk_module.read_v1_signer_certificates(archive)
        assert certificates == []
        assert len(problems) == 1
        assert "META-INF/CERT.EC" in problems[0]

    @pytest.mark.parametrize(
        ("archive_bytes", "expected_cause"),
        [
            pytest.param(
                build_zip_with_encrypted_entry("META-INF/CERT.RSA", FIRST_CERTIFICATE_PKCS7),
                "encrypted",
                id="encrypted entry",
            ),
            pytest.param(
                build_zip_with_corrupt_compressed_entry(
                    "META-INF/CERT.RSA", FIRST_CERTIFICATE_PKCS7, zipfile.ZIP_DEFLATED, 0
                ),
                "decompressing",
                id="corrupt deflate stream",
            ),
            pytest.param(
                build_zip({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}, zipfile.ZIP_LZMA),
                "compression method 14",
                id="lzma entry",
            ),
        ],
    )
    def test_reports_problem_when_a_signature_block_cannot_be_read(
        self, archive_bytes: bytes, expected_cause: str
    ) -> None:
        with open_archive_from_bytes(archive_bytes) as archive:
            certificates, problems = apk_module.read_v1_signer_certificates(archive)
        assert certificates == []
        assert len(problems) == 1
        assert "META-INF/CERT.RSA" in problems[0]
        assert expected_cause in problems[0]

    def test_reports_problem_when_a_signature_block_is_larger_than_the_limit(self) -> None:
        limit = 1024 * 1024
        entries = {"META-INF/LARGE.RSA": b"\x00" * (limit + 1), "META-INF/EXACT.RSA": b"\x00" * limit}
        with open_archive_from_bytes(build_zip(entries, zipfile.ZIP_DEFLATED)) as archive:
            certificates, problems = apk_module.read_v1_signer_certificates(archive)
        assert certificates == []
        assert len(problems) == 2
        assert "META-INF/LARGE.RSA" in problems[0]
        assert str(limit + 1) in problems[0]
        assert "META-INF/EXACT.RSA" in problems[1]
        assert "PKCS#7" in problems[1]

    def test_reports_problem_without_decompressing_an_oversized_signature_block(self) -> None:
        declared_size = 32 * 1024 * 1024
        archive_bytes = build_zip({"META-INF/BOMB.RSA": b"\x00" * declared_size}, zipfile.ZIP_DEFLATED)
        tracemalloc.start()
        try:
            with open_archive_from_bytes(archive_bytes) as archive:
                _, problems = apk_module.read_v1_signer_certificates(archive)
            _, peak_memory = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert len(problems) == 1
        assert peak_memory < 8 * 1024 * 1024

    def test_reports_problem_without_decompressing_a_signature_block_that_understates_its_size(self) -> None:
        archive_bytes = build_zip_with_understated_size("META-INF/LIE.RSA", b"\x00" * (32 * 1024 * 1024), 100)
        tracemalloc.start()
        try:
            with open_archive_from_bytes(archive_bytes) as archive:
                certificates, problems = apk_module.read_v1_signer_certificates(archive)
            _, peak_memory = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert certificates == []
        assert len(problems) == 1
        assert "META-INF/LIE.RSA" in problems[0]
        assert peak_memory < 8 * 1024 * 1024

    def test_returns_certificates_of_valid_entries_alongside_problems_of_malformed_ones(self) -> None:
        entries = {
            "META-INF/A.RSA": b"garbage",
            "META-INF/B.RSA": FIRST_CERTIFICATE_PKCS7,
            "META-INF/C.DSA": b"more garbage",
            "META-INF/D.EC": build_pkcs7(SECOND_CERTIFICATE),
        }
        with open_archive_from_entries(entries) as archive:
            certificates, problems = apk_module.read_v1_signer_certificates(archive)
        assert certificates == [FIRST_CERTIFICATE, SECOND_CERTIFICATE]
        assert len(problems) == 2
        assert "META-INF/A.RSA" in problems[0]
        assert "META-INF/C.DSA" in problems[1]

    def test_returns_certificate_of_an_rsa_signature_block(self) -> None:
        with open_archive_from_entries({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}) as archive:
            assert apk_module.read_v1_signer_certificates(archive) == ([FIRST_CERTIFICATE], [])

    @pytest.mark.parametrize(
        "name",
        (
            "META-INF/CERT.RSA",
            "META-INF/cert.rsa",
            "META-INF/X.DSA",
            "META-INF/x.Dsa",
            "META-INF/Y.EC",
            "META-INF/y.ec",
        ),
    )
    def test_returns_certificates_for_every_extension_in_any_case(self, name: str) -> None:
        with open_archive_from_entries({name: FIRST_CERTIFICATE_PKCS7}) as archive:
            assert apk_module.read_v1_signer_certificates(archive) == ([FIRST_CERTIFICATE], [])

    def test_returns_certificates_of_every_signature_block_in_archive_order(self) -> None:
        entries = {"META-INF/A.RSA": FIRST_CERTIFICATE_PKCS7, "META-INF/B.DSA": TWO_CERTIFICATES_PKCS7}
        with open_archive_from_entries(entries) as archive:
            assert apk_module.read_v1_signer_certificates(archive) == (
                [FIRST_CERTIFICATE, FIRST_CERTIFICATE, SECOND_CERTIFICATE],
                [],
            )

    def test_returns_nothing_for_entries_that_are_not_signature_blocks(self) -> None:
        entries = {
            "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0",
            "META-INF/CERT.SF": b"Signature-Version: 1.0",
            "META-INF/CERT.RSA.bak": FIRST_CERTIFICATE_PKCS7,
            "res/CERT.RSA": FIRST_CERTIFICATE_PKCS7,
            "CERT.RSA": FIRST_CERTIFICATE_PKCS7,
            "classes.dex": b"dex",
        }
        with open_archive_from_entries(entries) as archive:
            assert apk_module.read_v1_signer_certificates(archive) == ([], [])

    def test_returns_nothing_for_signature_blocks_in_a_subdirectory_of_meta_inf(self) -> None:
        entries = {
            "META-INF/x/CERT.RSA": FIRST_CERTIFICATE_PKCS7,
            "META-INF/x/y/CERT.DSA": b"garbage",
            "META-INF/CERT.EC": build_pkcs7(SECOND_CERTIFICATE),
        }
        with open_archive_from_entries(entries) as archive:
            assert apk_module.read_v1_signer_certificates(archive) == ([SECOND_CERTIFICATE], [])

    def test_returns_empty_list_for_an_empty_archive(self) -> None:
        with open_archive_from_entries({}) as archive:
            assert apk_module.read_v1_signer_certificates(archive) == ([], [])

    def test_returns_certificates_of_entries_that_share_a_name(self) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("META-INF/CERT.RSA", FIRST_CERTIFICATE_PKCS7)
            with pytest.warns(UserWarning):
                archive.writestr("META-INF/CERT.RSA", build_pkcs7(SECOND_CERTIFICATE))
        with zipfile.ZipFile(buffer) as archive:
            assert apk_module.read_v1_signer_certificates(archive) == ([FIRST_CERTIFICATE, SECOND_CERTIFICATE], [])


class TestFindCentralDirectoryOffset:
    @pytest.mark.parametrize("wrong_path", NOT_PATH_VALUES)
    def test_rejects_a_path_that_is_not_a_pathlib_path(self, wrong_path: object) -> None:
        with pytest.raises(TypeError, match="apk_path must be a pathlib.Path"):
            apk_module.find_central_directory_offset(wrong_path)  # ty: ignore[invalid-argument-type]

    def test_raises_apk_format_error_when_the_file_cannot_be_read(self, tmp_path: Path) -> None:
        with pytest.raises(ApkFormatError, match="missing.apk") as raised:
            apk_module.find_central_directory_offset(tmp_path / "missing.apk")
        assert isinstance(raised.value.__cause__, OSError)
        with pytest.raises(ApkFormatError, match="could not read"):
            apk_module.find_central_directory_offset(tmp_path)

    @pytest.mark.parametrize("content", list(END_RECORD_MISSING_CASES.values()), ids=list(END_RECORD_MISSING_CASES))
    def test_raises_apk_format_error_when_there_is_no_end_of_central_directory_record(
        self, write_file: Callable[[bytes], Path], content: bytes
    ) -> None:
        path = write_file(content)
        with pytest.raises(ApkFormatError, match="end of central directory"):
            apk_module.find_central_directory_offset(path)

    @pytest.mark.parametrize(
        ("content", "expected_message"),
        list(CENTRAL_DIRECTORY_OFFSET_INCONSISTENT_CASES.values()),
        ids=list(CENTRAL_DIRECTORY_OFFSET_INCONSISTENT_CASES),
    )
    def test_raises_apk_format_error_when_the_central_directory_offset_is_inconsistent(
        self, write_file: Callable[[bytes], Path], content: bytes, expected_message: str
    ) -> None:
        path = write_file(content)
        with pytest.raises(ApkFormatError, match=expected_message):
            apk_module.find_central_directory_offset(path)

    @pytest.mark.parametrize(
        ("central_directory_offset", "central_directory_size"),
        [
            pytest.param(20, 10, id="size too small, leaving a gap"),
            pytest.param(20, 40, id="size too large, running past the record"),
            pytest.param(20, 0, id="size zero, leaving a gap"),
            pytest.param(20, 0xFFFFFFFF, id="size of 2 to the 32 minus 1"),
        ],
    )
    def test_raises_apk_format_error_when_the_central_directory_does_not_end_at_the_end_record(
        self, write_file: Callable[[bytes], Path], central_directory_offset: int, central_directory_size: int
    ) -> None:
        end_record = build_end_of_central_directory(
            central_directory_offset, central_directory_size=central_directory_size
        )
        path = write_file(b"\x00" * 50 + end_record)
        with pytest.raises(ApkFormatError, match="does not end at"):
            apk_module.find_central_directory_offset(path)

    def test_returns_the_offset_when_the_central_directory_ends_at_the_end_record(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        path = write_file(b"\x00" * 50 + build_end_of_central_directory(20, central_directory_size=30))
        assert apk_module.find_central_directory_offset(path) == 20

    def test_returns_the_offset_of_the_central_directory(self, write_file: Callable[[bytes], Path]) -> None:
        archive = build_zip({"classes.dex": b"dex"})
        (central_directory_offset,) = struct.unpack_from("<I", archive, len(archive) - 22 + 16)
        path = write_file(archive)
        assert apk_module.find_central_directory_offset(path) == central_directory_offset

    def test_returns_the_offset_of_the_central_directory_after_a_signing_block(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        archive = build_zip({"classes.dex": b"dex"})
        (unsigned_offset,) = struct.unpack_from("<I", archive, len(archive) - 22 + 16)
        path = write_file(build_apk({"classes.dex": b"dex"}, b"pairs"))
        signing_block_size = len(build_signing_block(b"pairs"))
        assert apk_module.find_central_directory_offset(path) == unsigned_offset + signing_block_size

    @pytest.mark.parametrize("comment", (b"a comment", b"x" * 65535), ids=("comment_length=9", "comment_length=65535"))
    def test_returns_the_offset_when_the_end_record_has_a_comment(
        self, write_file: Callable[[bytes], Path], comment: bytes
    ) -> None:
        path = write_file(b"leading data" + build_end_of_central_directory(12, comment))
        assert apk_module.find_central_directory_offset(path) == 12

    def test_returns_the_offset_of_the_real_end_record_not_one_faked_inside_the_comment(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        faked_end_record = build_end_of_central_directory(0) + b"\x00" * 30
        path = write_file(b"leading data" + build_end_of_central_directory(12, faked_end_record))
        assert apk_module.find_central_directory_offset(path) == 12


class TestCheckCentralDirectoryAgreement:
    @staticmethod
    def open_archive() -> zipfile.ZipFile:
        return open_archive_from_entries({"classes.dex": b"dex"})

    @pytest.mark.parametrize("wrong_archive", NOT_ZIP_ARCHIVES)
    def test_rejects_an_archive_that_is_not_a_zip_file(self, wrong_archive: object) -> None:
        with pytest.raises(TypeError, match="apk must be a zipfile.ZipFile"):
            apk_module.check_central_directory_agreement(wrong_archive, 0)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize("wrong_offset", NOT_INTEGER_OFFSETS)
    def test_rejects_an_offset_that_is_not_an_integer(self, wrong_offset: object) -> None:
        with self.open_archive() as archive:
            with pytest.raises(TypeError, match="central_directory_offset must be an int"):
                apk_module.check_central_directory_agreement(archive, wrong_offset)  # ty: ignore[invalid-argument-type]

    def test_rejects_a_negative_offset(self) -> None:
        with self.open_archive() as archive:
            with pytest.raises(ValueError, match="central_directory_offset must not be negative, got -1"):
                apk_module.check_central_directory_agreement(archive, -1)

    @pytest.mark.parametrize("offset_change", ("zero", "one below", "one above", "thousand"))
    def test_raises_apk_format_error_when_zipfile_and_the_offset_disagree(self, offset_change: str) -> None:
        with self.open_archive() as archive:
            wrong_offsets = {
                "zero": 0,
                "one below": archive.start_dir - 1,
                "one above": archive.start_dir + 1,
                "thousand": 1000,
            }
            with pytest.raises(ApkFormatError, match="disagree"):
                apk_module.check_central_directory_agreement(archive, wrong_offsets[offset_change])

    def test_returns_none_when_zipfile_and_the_offset_agree(self) -> None:
        with self.open_archive() as archive:
            assert apk_module.check_central_directory_agreement(archive, archive.start_dir) is None


class TestReadApkSigningBlock:
    @pytest.mark.parametrize("wrong_path", NOT_PATH_VALUES)
    def test_rejects_a_path_that_is_not_a_pathlib_path(self, wrong_path: object) -> None:
        with pytest.raises(TypeError, match="apk_path must be a pathlib.Path"):
            apk_module.read_apk_signing_block(wrong_path)  # ty: ignore[invalid-argument-type]

    def test_raises_apk_format_error_when_the_file_cannot_be_read(self, tmp_path: Path) -> None:
        with pytest.raises(ApkFormatError, match="missing.apk"):
            apk_module.read_apk_signing_block(tmp_path / "missing.apk")
        with pytest.raises(ApkFormatError, match="could not read"):
            apk_module.read_apk_signing_block(tmp_path)

    @pytest.mark.parametrize("content", list(END_RECORD_MISSING_CASES.values()), ids=list(END_RECORD_MISSING_CASES))
    def test_raises_apk_format_error_when_there_is_no_end_of_central_directory_record(
        self, write_file: Callable[[bytes], Path], content: bytes
    ) -> None:
        path = write_file(content)
        with pytest.raises(ApkFormatError, match="end of central directory"):
            apk_module.read_apk_signing_block(path)

    @pytest.mark.parametrize(
        ("content", "expected_message"),
        list(CENTRAL_DIRECTORY_OFFSET_INCONSISTENT_CASES.values()),
        ids=list(CENTRAL_DIRECTORY_OFFSET_INCONSISTENT_CASES),
    )
    def test_raises_apk_format_error_when_the_central_directory_offset_is_inconsistent(
        self, write_file: Callable[[bytes], Path], content: bytes, expected_message: str
    ) -> None:
        path = write_file(content)
        with pytest.raises(ApkFormatError, match=expected_message):
            apk_module.read_apk_signing_block(path)

    def test_raises_apk_format_error_when_the_central_directory_does_not_end_at_the_end_record(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        block = build_signing_block(b"pairs go here")
        path = write_file(block + build_end_of_central_directory(len(block), central_directory_size=5))
        with pytest.raises(ApkFormatError, match="does not end at"):
            apk_module.read_apk_signing_block(path)

    def test_raises_apk_format_error_when_the_size_fields_disagree(self, write_file: Callable[[bytes], Path]) -> None:
        block = bytearray(build_signing_block(b"pairs go here"))
        block[0] += 1
        path = write_file(bytes(block) + build_end_of_central_directory(len(block)))
        with pytest.raises(ApkFormatError, match="size fields disagree"):
            apk_module.read_apk_signing_block(path)

    @pytest.mark.parametrize(
        ("size_field", "expected_message"),
        [
            pytest.param(b"\x00" * 8 + struct.pack("<Q", 23), "too small", id="size smaller than the trailer"),
            pytest.param(struct.pack("<Q", 1000), "start of the file", id="size larger than the file"),
            pytest.param(struct.pack("<Q", 2**64 - 1), "start of the file", id="size of 2 to the 64 minus 1"),
        ],
    )
    def test_raises_apk_format_error_when_the_block_size_is_impossible(
        self, write_file: Callable[[bytes], Path], size_field: bytes, expected_message: str
    ) -> None:
        content = size_field + SIGNING_BLOCK_MAGIC
        path = write_file(content + build_end_of_central_directory(len(content)))
        with pytest.raises(ApkFormatError, match=expected_message):
            apk_module.read_apk_signing_block(path)

    def test_returns_none_for_an_apk_without_a_signing_block(self, write_file: Callable[[bytes], Path]) -> None:
        path = write_file(build_apk({"classes.dex": b"dex"}, None))
        assert apk_module.read_apk_signing_block(path) is None

    @pytest.mark.parametrize("central_directory_offset", (0, 10, 23))
    def test_returns_none_when_the_central_directory_is_too_close_to_the_start_for_a_block(
        self, write_file: Callable[[bytes], Path], central_directory_offset: int
    ) -> None:
        path = write_file(b"\x00" * central_directory_offset + build_end_of_central_directory(central_directory_offset))
        assert apk_module.read_apk_signing_block(path) is None

    def test_returns_none_when_the_magic_is_wrong(self, write_file: Callable[[bytes], Path]) -> None:
        content = struct.pack("<Q", 24) + b"\x00" * 8 + struct.pack("<Q", 24) + b"APK Sig Block 43"
        path = write_file(content + build_end_of_central_directory(len(content)))
        assert apk_module.read_apk_signing_block(path) is None

    def test_returns_the_pairs_region_of_a_signing_block(self, write_file: Callable[[bytes], Path]) -> None:
        pairs = build_signing_block_pair(0x7109871A, b"v2 value") + build_signing_block_pair(0x42, b"other value")
        path = write_file(build_apk({"classes.dex": b"dex", "res/a.txt": b"a" * 500}, pairs))
        assert apk_module.read_apk_signing_block(path) == pairs

    def test_returns_an_empty_pairs_region_for_a_block_without_pairs(self, write_file: Callable[[bytes], Path]) -> None:
        path = write_file(build_apk({"classes.dex": b"dex"}, b""))
        assert apk_module.read_apk_signing_block(path) == b""

    def test_returns_the_pairs_region_when_data_precedes_the_block(self, write_file: Callable[[bytes], Path]) -> None:
        block = build_signing_block(b"pairs")
        path = write_file(b"leading data" + block + build_end_of_central_directory(12 + len(block)))
        assert apk_module.read_apk_signing_block(path) == b"pairs"

    @pytest.mark.parametrize("comment", (b"a comment", b"x" * 65535), ids=("comment_length=9", "comment_length=65535"))
    def test_returns_the_pairs_region_when_the_end_record_has_a_comment(
        self, write_file: Callable[[bytes], Path], comment: bytes
    ) -> None:
        block = build_signing_block(b"pairs")
        path = write_file(block + build_end_of_central_directory(len(block), comment))
        assert apk_module.read_apk_signing_block(path) == b"pairs"

    def test_returns_the_pairs_region_of_the_real_end_record_not_one_faked_inside_the_comment(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        block = build_signing_block(b"pairs")
        faked_end_record = build_end_of_central_directory(0) + b"\x00" * 30
        path = write_file(block + build_end_of_central_directory(len(block), faked_end_record))
        assert apk_module.read_apk_signing_block(path) == b"pairs"


MALFORMED_SIGNATURE_SCHEME_VALUES = {
    "empty value": b"",
    "signers sequence length truncated": b"\x01\x00",
    "signers sequence length past the end": struct.pack("<I", 1000) + b"abc",
    "signer length past the end": prefix_with_length(struct.pack("<I", 1000) + b"abc"),
    "signer length truncated": prefix_with_length(b"\x01\x00"),
    "signed data length past the end": prefix_with_length(prefix_with_length(struct.pack("<I", 1000) + b"abc")),
    "digests length past the end": prefix_with_length(
        prefix_with_length(prefix_with_length(struct.pack("<I", 1000) + b"abc"))
    ),
    "certificates length missing": prefix_with_length(
        prefix_with_length(prefix_with_length(prefix_with_length(b"digests")))
    ),
    "certificates length past the end": prefix_with_length(
        prefix_with_length(prefix_with_length(prefix_with_length(b"digests") + struct.pack("<I", 1000) + b"abc"))
    ),
    "certificate length past the end": prefix_with_length(
        prefix_with_length(
            prefix_with_length(prefix_with_length(b"digests") + prefix_with_length(struct.pack("<I", 1000) + b"abc"))
        )
    ),
}
EMPTY_CERTIFICATE_CASES = {
    "only certificate of the only signer": [[b""]],
    "second certificate of a signer": [[FIRST_CERTIFICATE, b""]],
    "certificate of the second signer": [[FIRST_CERTIFICATE], [b""]],
}


class TestReadSigningBlockCertificates:
    @pytest.mark.parametrize("wrong_block", NOT_BYTES_VALUES)
    def test_rejects_a_signing_block_that_is_not_bytes(self, wrong_block: object) -> None:
        with pytest.raises(TypeError, match="signing_block must be bytes"):
            apk_module.read_signing_block_certificates(wrong_block)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize(
        ("signing_block", "expected_message"),
        [
            pytest.param(b"\x01\x00\x00", "pair length", id="pair length truncated"),
            pytest.param(struct.pack("<QI", 500, 0x42) + b"short", "runs past the end", id="pair length past the end"),
            pytest.param(struct.pack("<Q", 3) + b"abc", "too small", id="pair length too small for an id"),
            pytest.param(
                struct.pack("<Q", 2**64 - 1) + b"\x00" * 8, "runs past the end", id="pair length of 2 to the 64 minus 1"
            ),
        ],
    )
    def test_raises_apk_format_error_when_a_pair_is_malformed(
        self, signing_block: bytes, expected_message: str
    ) -> None:
        with pytest.raises(ApkFormatError, match=expected_message):
            apk_module.read_signing_block_certificates(signing_block)

    def test_raises_apk_format_error_when_a_pair_is_followed_by_trailing_garbage(self) -> None:
        valid_value = build_signers_value([[FIRST_CERTIFICATE]], with_sdk_range=False)
        trailing_garbage = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, valid_value) + b"\x01"
        with pytest.raises(ApkFormatError, match="pair length"):
            apk_module.read_signing_block_certificates(trailing_garbage)

    @pytest.mark.parametrize("identifier", SIGNATURE_SCHEME_BLOCK_IDS, ids=hex)
    @pytest.mark.parametrize(
        "value", list(MALFORMED_SIGNATURE_SCHEME_VALUES.values()), ids=list(MALFORMED_SIGNATURE_SCHEME_VALUES)
    )
    def test_raises_apk_format_error_when_a_signature_scheme_value_is_malformed(
        self, identifier: int, value: bytes
    ) -> None:
        signing_block = build_signing_block_pair(identifier, value)
        with pytest.raises(ApkFormatError, match=f"0x{identifier:08x}"):
            apk_module.read_signing_block_certificates(signing_block)

    @pytest.mark.parametrize("identifier", SIGNATURE_SCHEME_BLOCK_IDS, ids=hex)
    @pytest.mark.parametrize("certificates", list(EMPTY_CERTIFICATE_CASES.values()), ids=list(EMPTY_CERTIFICATE_CASES))
    def test_raises_apk_format_error_when_a_certificate_is_empty(
        self, identifier: int, certificates: list[list[bytes]]
    ) -> None:
        value = build_signers_value(certificates, with_sdk_range=identifier != SIGNATURE_SCHEME_V2_BLOCK_ID)
        pairs = build_signing_block_pair(identifier, value)
        with pytest.raises(ApkFormatError, match=f"0x{identifier:08x}.*empty certificate"):
            apk_module.read_signing_block_certificates(pairs)

    def test_returns_empty_list_for_an_empty_pairs_region(self) -> None:
        assert apk_module.read_signing_block_certificates(b"") == []

    @pytest.mark.parametrize("identifier", SIGNATURE_SCHEME_BLOCK_IDS, ids=hex)
    def test_returns_empty_list_for_a_scheme_value_with_no_signers(self, identifier: int) -> None:
        pairs = build_signing_block_pair(identifier, build_signers_value([], with_sdk_range=False))
        assert apk_module.read_signing_block_certificates(pairs) == []

    def test_returns_the_certificate_of_a_v2_block(self) -> None:
        value = build_signers_value([[FIRST_CERTIFICATE]], with_sdk_range=False)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, value)
        assert apk_module.read_signing_block_certificates(pairs) == [FIRST_CERTIFICATE]

    @pytest.mark.parametrize("identifier", (SIGNATURE_SCHEME_V3_BLOCK_ID, SIGNATURE_SCHEME_V3_1_BLOCK_ID), ids=hex)
    def test_returns_the_certificate_of_v3_and_v3_1_blocks(self, identifier: int) -> None:
        value = build_signers_value([[SECOND_CERTIFICATE]], with_sdk_range=True)
        pairs = build_signing_block_pair(identifier, value)
        assert apk_module.read_signing_block_certificates(pairs) == [SECOND_CERTIFICATE]

    def test_returns_certificates_of_every_signer_and_every_certificate_in_order(self) -> None:
        value = build_signers_value(
            [[FIRST_CERTIFICATE, SECOND_CERTIFICATE], [SECOND_CERTIFICATE]], with_sdk_range=False
        )
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, value)
        assert apk_module.read_signing_block_certificates(pairs) == [
            FIRST_CERTIFICATE,
            SECOND_CERTIFICATE,
            SECOND_CERTIFICATE,
        ]

    @pytest.mark.parametrize(
        "trailing_bytes",
        [
            pytest.param(b"\x00", id="one byte"),
            pytest.param(b"\x01\x00", id="a truncated prefix"),
            pytest.param(
                build_signers_value([[SECOND_CERTIFICATE]], with_sdk_range=False), id="a second signers sequence"
            ),
        ],
    )
    def test_returns_certificates_ignoring_bytes_after_the_signers_sequence(self, trailing_bytes: bytes) -> None:
        value = build_signers_value([[FIRST_CERTIFICATE]], with_sdk_range=False)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, value + trailing_bytes)
        assert apk_module.read_signing_block_certificates(pairs) == [FIRST_CERTIFICATE]

    def test_returns_certificates_of_every_scheme_present_and_ignores_other_pairs(self) -> None:
        pairs = (
            build_signing_block_pair(0x42, b"unrelated value that is not a signers sequence")
            + build_signing_block_pair(
                SIGNATURE_SCHEME_V2_BLOCK_ID, build_signers_value([[FIRST_CERTIFICATE]], with_sdk_range=False)
            )
            + build_signing_block_pair(0x71777777, b"verity padding")
            + build_signing_block_pair(
                SIGNATURE_SCHEME_V3_BLOCK_ID, build_signers_value([[SECOND_CERTIFICATE]], with_sdk_range=True)
            )
        )
        assert apk_module.read_signing_block_certificates(pairs) == [FIRST_CERTIFICATE, SECOND_CERTIFICATE]

    def test_returns_empty_list_when_only_unknown_pairs_are_present(self) -> None:
        pairs = build_signing_block_pair(0x42, b"anything") + build_signing_block_pair(0x43, b"")
        assert apk_module.read_signing_block_certificates(pairs) == []


class TestReadSignerCertificates:
    @pytest.mark.parametrize("wrong_path", NOT_PATH_VALUES)
    def test_rejects_a_path_that_is_not_a_pathlib_path(self, wrong_path: object) -> None:
        with pytest.raises(TypeError, match="apk_path must be a pathlib.Path"):
            apk_module.read_signer_certificates(wrong_path)  # ty: ignore[invalid-argument-type]

    @pytest.mark.parametrize(
        "content",
        [
            pytest.param(b"", id="empty"),
            pytest.param(b"definitely not a zip file", id="text"),
            pytest.param(b"PK", id="short"),
        ],
    )
    def test_raises_apk_format_error_when_the_file_is_not_a_zip(
        self, write_file: Callable[[bytes], Path], content: bytes
    ) -> None:
        path = write_file(content)
        with pytest.raises(ApkFormatError, match="app.apk") as raised:
            apk_module.read_signer_certificates(path)
        assert isinstance(raised.value.__cause__, zipfile.BadZipFile)
        assert str(raised.value).count("app.apk") == 1

    def test_raises_apk_format_error_when_the_file_cannot_be_read(self, tmp_path: Path) -> None:
        with pytest.raises(ApkFormatError, match="missing.apk") as raised:
            apk_module.read_signer_certificates(tmp_path / "missing.apk")
        assert isinstance(raised.value.__cause__, OSError)
        with pytest.raises(ApkFormatError, match="could not open"):
            apk_module.read_signer_certificates(tmp_path)

    def test_raises_apk_format_error_when_an_entry_name_is_not_valid_utf_8(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        path = write_file(build_zip_with_invalid_utf8_name())
        with pytest.raises(ApkFormatError, match=r"app\.apk") as raised:
            apk_module.read_signer_certificates(path)
        assert isinstance(raised.value.__cause__, UnicodeDecodeError)

    def test_raises_apk_format_error_when_zipfile_follows_an_end_record_faked_inside_the_comment(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("META-INF/CERT.RSA", FIRST_CERTIFICATE_PKCS7)
            archive.comment = build_end_of_central_directory(0) + b"\x00" * 30
        path = write_file(buffer.getvalue())
        with zipfile.ZipFile(path) as archive:
            assert archive.namelist() == [], "the decoy must fool zipfile for this test to mean anything"
        with pytest.raises(ApkFormatError, match=r"app\.apk.*disagree") as raised:
            apk_module.read_signer_certificates(path)
        assert str(raised.value).count("app.apk") == 1

    def test_raises_apk_format_error_when_android_would_find_no_end_record_in_an_archive_zipfile_opens(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        path = write_file(build_zip({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}) + b"\x00")
        with zipfile.ZipFile(path) as archive:
            assert archive.namelist() == ["META-INF/CERT.RSA"], "zipfile must accept the trailing byte"
        with pytest.raises(ApkFormatError, match=r"app\.apk.*end of central directory") as raised:
            apk_module.read_signer_certificates(path)
        assert str(raised.value).count("app.apk") == 1

    def test_reports_problem_and_returns_signing_block_certificate_when_a_v1_signature_block_is_malformed(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        value = build_signers_value([[FIRST_CERTIFICATE]], with_sdk_range=False)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, value)
        path = write_file(build_apk({"META-INF/CERT.RSA": b"garbage"}, pairs))
        certificates, problems = apk_module.read_signer_certificates(path)
        assert certificates == frozenset({FIRST_CERTIFICATE})
        assert len(problems) == 1
        assert "META-INF/CERT.RSA" in problems[0]

    def test_reports_problem_and_returns_v1_certificate_when_the_signing_block_is_malformed(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, b"\xff\xff\xff\xff")
        path = write_file(build_apk({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}, pairs))
        certificates, problems = apk_module.read_signer_certificates(path)
        assert certificates == frozenset({FIRST_CERTIFICATE})
        assert len(problems) == 1
        assert "APK Signing Block" in problems[0]
        assert "0x7109871a" in problems[0]

    def test_reports_problem_when_the_size_fields_of_the_signing_block_disagree(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        archive = bytearray(build_apk({"classes.dex": b"dex"}, b"pairs"))
        central_directory_offset = struct.unpack_from("<I", archive, len(archive) - 22 + 16)[0]
        archive[central_directory_offset - len(build_signing_block(b"pairs"))] ^= 0xFF
        path = write_file(bytes(archive))
        certificates, problems = apk_module.read_signer_certificates(path)
        assert certificates == frozenset()
        assert len(problems) == 1
        assert "APK Signing Block" in problems[0]
        assert "size fields disagree" in problems[0]
        assert "app.apk" not in problems[0]

    def test_reports_both_problems_when_the_v1_signature_block_and_the_signing_block_are_malformed(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V3_BLOCK_ID, b"\xff\xff\xff\xff")
        path = write_file(build_apk({"META-INF/CERT.RSA": b"garbage"}, pairs))
        certificates, problems = apk_module.read_signer_certificates(path)
        assert certificates == frozenset()
        assert len(problems) == 2
        assert "META-INF/CERT.RSA" in problems[0]
        assert "APK Signing Block" in problems[1]

    def test_returns_empty_frozenset_for_an_apk_with_no_signature(self, write_file: Callable[[bytes], Path]) -> None:
        path = write_file(build_zip({"classes.dex": b"dex", "META-INF/MANIFEST.MF": b"Manifest-Version: 1.0"}))
        assert apk_module.read_signer_certificates(path) == (frozenset(), [])

    def test_returns_the_certificate_of_a_v1_only_apk(self, write_file: Callable[[bytes], Path]) -> None:
        path = write_file(build_apk({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}, None))
        assert apk_module.read_signer_certificates(path) == (frozenset({FIRST_CERTIFICATE}), [])

    def test_returns_the_certificate_of_a_v2_only_apk(self, write_file: Callable[[bytes], Path]) -> None:
        value = build_signers_value([[FIRST_CERTIFICATE]], with_sdk_range=False)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, value)
        path = write_file(build_apk({"classes.dex": b"dex"}, pairs))
        assert apk_module.read_signer_certificates(path) == (frozenset({FIRST_CERTIFICATE}), [])

    def test_returns_the_certificate_of_a_v3_only_apk(self, write_file: Callable[[bytes], Path]) -> None:
        value = build_signers_value([[SECOND_CERTIFICATE]], with_sdk_range=True)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V3_BLOCK_ID, value)
        path = write_file(build_apk({"classes.dex": b"dex"}, pairs))
        assert apk_module.read_signer_certificates(path) == (frozenset({SECOND_CERTIFICATE}), [])

    def test_returns_the_certificate_of_a_v3_1_apk(self, write_file: Callable[[bytes], Path]) -> None:
        value = build_signers_value([[SECOND_CERTIFICATE]], with_sdk_range=True)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V3_1_BLOCK_ID, value)
        path = write_file(build_apk({"classes.dex": b"dex"}, pairs))
        assert apk_module.read_signer_certificates(path) == (frozenset({SECOND_CERTIFICATE}), [])

    def test_returns_one_certificate_when_v1_and_v2_carry_the_same_certificate(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        value = build_signers_value([[FIRST_CERTIFICATE]], with_sdk_range=False)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, value)
        path = write_file(build_apk({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}, pairs))
        assert apk_module.read_signer_certificates(path) == (frozenset({FIRST_CERTIFICATE}), [])

    def test_returns_both_certificates_when_v1_and_v2_carry_different_ones(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        value = build_signers_value([[SECOND_CERTIFICATE]], with_sdk_range=False)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, value)
        path = write_file(build_apk({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}, pairs))
        assert apk_module.read_signer_certificates(path) == (frozenset({FIRST_CERTIFICATE, SECOND_CERTIFICATE}), [])

    def test_returns_both_certificates_of_a_two_signer_v2_apk(self, write_file: Callable[[bytes], Path]) -> None:
        value = build_signers_value([[FIRST_CERTIFICATE], [SECOND_CERTIFICATE]], with_sdk_range=False)
        pairs = build_signing_block_pair(SIGNATURE_SCHEME_V2_BLOCK_ID, value)
        path = write_file(build_apk({"classes.dex": b"dex"}, pairs))
        assert apk_module.read_signer_certificates(path) == (frozenset({FIRST_CERTIFICATE, SECOND_CERTIFICATE}), [])

    def test_returns_both_certificates_of_a_two_signer_v1_apk(self, write_file: Callable[[bytes], Path]) -> None:
        entries = {"META-INF/A.RSA": FIRST_CERTIFICATE_PKCS7, "META-INF/B.RSA": build_pkcs7(SECOND_CERTIFICATE)}
        path = write_file(build_apk(entries, None))
        assert apk_module.read_signer_certificates(path) == (frozenset({FIRST_CERTIFICATE, SECOND_CERTIFICATE}), [])

    def test_returns_certificates_of_an_apk_with_v1_v2_and_v3_signatures(
        self, write_file: Callable[[bytes], Path]
    ) -> None:
        pairs = build_signing_block_pair(
            SIGNATURE_SCHEME_V2_BLOCK_ID, build_signers_value([[FIRST_CERTIFICATE]], with_sdk_range=False)
        ) + build_signing_block_pair(
            SIGNATURE_SCHEME_V3_BLOCK_ID, build_signers_value([[SECOND_CERTIFICATE]], with_sdk_range=True)
        )
        path = write_file(build_apk({"META-INF/CERT.RSA": TWO_CERTIFICATES_PKCS7}, pairs))
        assert apk_module.read_signer_certificates(path) == (frozenset({FIRST_CERTIFICATE, SECOND_CERTIFICATE}), [])

    def test_returns_an_immutable_frozenset_of_bytes(self, write_file: Callable[[bytes], Path]) -> None:
        path = write_file(build_apk({"META-INF/CERT.RSA": FIRST_CERTIFICATE_PKCS7}, None))
        certificates, problems = apk_module.read_signer_certificates(path)
        assert isinstance(certificates, frozenset)
        assert isinstance(problems, list)
        assert all(isinstance(certificate, bytes) for certificate in certificates)
