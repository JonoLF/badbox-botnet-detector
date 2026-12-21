import dataclasses
from typing import Any
from unittest import mock

import pytest

from badbox_botnet_detector import indicators
from badbox_botnet_detector.indicators import (
    CertificateFingerprint,
    CertificateTarget,
    FileObservable,
    IndicatorFormatError,
    Indicators,
    NetworkObservable,
    NetworkObservableKind,
    SdkIdentifier,
)

SHA_A = "a" * 64
SHA_B = "b" * 64
SHA_C = "c" * 64
SHA_D = "d" * 64

NON_STRING_VALUES: tuple[Any, ...] = (None, 123, 1.5, True, b"bytes", ["list"], ("tuple",), {"key": "value"}, object())
NON_TUPLE_VALUES: tuple[Any, ...] = (None, 123, True, "string", ["a", "b"], {"a"}, b"bytes", {"key": "value"})
UNEXPECTED_FAILURE = RuntimeError("callee crashed")

VALID_MARKDOWN = f"""\
# Title

## Ignored Section

| Other | Table |
| --- | --- |
| x | y |

## File Observables

Some prose.

| Filename | Version | First Seen | SHA-256 | Description |
| --- | --- | --- | --- | --- |
| com.abc.nexus | 1.4.6 | 2025-03-12 | {SHA_A} | Nexus host. |
| libbase.so | N/A | N/A | {SHA_B} | Native library. |

## Certificate Fingerprints

| Role | Type | Fingerprint | Context |
| --- | --- | --- | --- |
| Nexus APK signer | SHA256 | {SHA_C} | VS development certificate |
| Backup router TLS | SHA256 | {SHA_D} | Router certificate |

## Network Observables

| Artifact / Component | Type | IOC | Context |
| --- | --- | --- | --- |
| Nexus | Domain | gitlab[.]paigod[.]work | Plugin host |
| Agent | Host:port | 121[.]4[.]8[.]146:22345 | Backup router |

## SDK Identifiers

| SDK | Identifier |
| --- | --- |
| GetGrass | 011655a0-5d06-4b43-8cc3-0dd659406a18 |
"""

TABLE_MARKDOWN = """\
# Title

## Things

Prose before the table.

| Name | Value |
| --- | --- |
| a | 1 |
| b | 2 |

## After

| Name | Value |
| --- | --- |
| z | 9 |
"""
TABLE_COLUMNS = ("Name", "Value")

NON_KIND_VALUES: tuple[Any, ...] = (None, "domain", "DOMAIN", 1, True, ("DOMAIN",), object())
HOSTILE_LONG_LABEL = "a" * 100_000

KNOWN_CERTIFICATE_TARGETS = {
    "Backup router TLS": CertificateTarget.SERVER_TLS,
    "Nexus APK signer": CertificateTarget.APK_SIGNER,
    "Yoka app signer": CertificateTarget.APK_SIGNER,
    "OTA ZIP cert": CertificateTarget.OTA,
}

SPLIT_CALLEE_CASES = (
    ("urlsplit", NetworkObservableKind.URL, "http://a.com"),
    ("urlsplit", NetworkObservableKind.URL_PATTERN, "http://a.com"),
    ("ip_address", NetworkObservableKind.IP_ADDRESS, "1.2.3.4"),
)
PARSE_NETWORK_OBSERVABLE_CALLEES = ("classify_network_observable_kind", "refang_indicator", "split_host_and_port")
PARSE_CERTIFICATE_FINGERPRINT_CALLEES = ("classify_certificate_role", "validate_sha256_hex")
PARSE_INDICATORS_CALLEES = (
    "extract_markdown_table",
    "parse_file_observable",
    "parse_certificate_fingerprint",
    "parse_network_observable",
    "parse_sdk_identifier",
    "select_package_names",
)
BAD_PORTS = ("0", "65536", "99999", "-1", "abc", "", "+80", " 80", "8 0", "٣٣", "9" * 100_000)
BLANK_MARKDOWN_TEXTS = ("", "   ", "\n\n", "\t \r\n")


class TestDataTypes:
    def test_indicator_format_error_is_a_value_error(self) -> None:
        assert issubclass(IndicatorFormatError, ValueError)

    def test_network_observable_kind_has_exactly_the_five_documented_members(self) -> None:
        assert {member.name for member in NetworkObservableKind} == {
            "DOMAIN",
            "HOST_PORT",
            "IP_ADDRESS",
            "URL",
            "URL_PATTERN",
        }

    def test_certificate_target_has_exactly_the_three_documented_members(self) -> None:
        assert {member.name for member in CertificateTarget} == {"APK_SIGNER", "OTA", "SERVER_TLS"}

    @pytest.mark.parametrize(
        "instance",
        (
            FileObservable("f", "v", "d", SHA_A, "x"),
            CertificateFingerprint("r", CertificateTarget.OTA, SHA_A, "c"),
            SdkIdentifier("s", "i"),
            NetworkObservable("c", NetworkObservableKind.DOMAIN, "a.com", "x", "a.com", None),
            Indicators((), (), (), frozenset(), ()),
        ),
        ids=lambda instance: type(instance).__name__,
    )
    def test_dataclasses_are_frozen(self, instance: Any) -> None:
        first_field_name = dataclasses.fields(instance)[0].name
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(instance, first_field_name, "changed")


class TestRefangIndicator:
    @pytest.mark.parametrize("value", NON_STRING_VALUES)
    def test_rejects_value_that_is_not_a_string(self, value: Any) -> None:
        with pytest.raises(TypeError, match=r"value must be a str, got"):
            indicators.refang_indicator(value)

    def test_rejects_empty_value(self) -> None:
        with pytest.raises(ValueError, match=r"value must not be empty"):
            indicators.refang_indicator("")

    @pytest.mark.parametrize(
        "value",
        (
            "a.b\x00\n\t.c",
            pytest.param(HOSTILE_LONG_LABEL, id="long label"),
            "[.",
            "[..]",
            "hxxp:/x",
            "hxxpx://a.com",
            "‮[​.]",
        ),
    )
    def test_returns_the_value_unchanged_when_it_is_hostile_but_not_defanged(self, value: str) -> None:
        assert indicators.refang_indicator(value) == value

    @pytest.mark.parametrize(
        ("defanged", "expected"),
        (
            ("gitlab[.]paigod[.]work", "gitlab.paigod.work"),
            ("121[.]4[.]8[.]146:22345", "121.4.8.146:22345"),
            ("newstun[.]linkfog[.]cn:3478", "newstun.linkfog.cn:3478"),
            ("219[.]134[.]163[.]210", "219.134.163.210"),
            ("hxxps://ott[.]szbboys[.]com", "https://ott.szbboys.com"),
            ("hxxp://img[.]amhib[.]com/imp.php", "http://img.amhib.com/imp.php"),
            (
                "hxxps://api[.]dgjm[.]online/lib?pageNumber=1&pageSize=10000&status=1",
                "https://api.dgjm.online/lib?pageNumber=1&pageSize=10000&status=1",
            ),
            ("hxxp://ott[.]szbboys[.]com:8000", "http://ott.szbboys.com:8000"),
            (
                "hxxp://ota{ver}{model}[.]szbboys[.]com/otaupgrade/update",
                "http://ota{ver}{model}.szbboys.com/otaupgrade/update",
            ),
            ("already.refanged.com", "already.refanged.com"),
        ),
    )
    def test_returns_the_refanged_value(self, defanged: str, expected: str) -> None:
        assert indicators.refang_indicator(defanged) == expected

    def test_returns_a_value_whose_scheme_is_refanged_only_at_the_start(self) -> None:
        assert indicators.refang_indicator("hxxp://a[.]com/hxxp://b[.]com") == "http://a.com/hxxp://b.com"


class TestClassifyNetworkObservableKind:
    @pytest.mark.parametrize("type_cell", NON_STRING_VALUES)
    def test_rejects_type_cell_that_is_not_a_string(self, type_cell: Any) -> None:
        with pytest.raises(TypeError, match=r"type_cell must be a str, got"):
            indicators.classify_network_observable_kind(type_cell)

    def test_rejects_empty_type_cell(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"unknown network observable type ''"):
            indicators.classify_network_observable_kind("")

    @pytest.mark.parametrize(
        "type_cell", ("Email", "domain", " Domain", "Domain ", "Host:Port", "URL  pattern", "IPv4", "Hash")
    )
    def test_raises_format_error_when_type_is_unknown(self, type_cell: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"unknown network observable type .*expected one of"):
            indicators.classify_network_observable_kind(type_cell)

    @pytest.mark.parametrize(
        ("type_cell", "expected_kind"),
        (
            ("Domain", NetworkObservableKind.DOMAIN),
            ("Host:port", NetworkObservableKind.HOST_PORT),
            ("IP", NetworkObservableKind.IP_ADDRESS),
            ("URL", NetworkObservableKind.URL),
            ("URL pattern", NetworkObservableKind.URL_PATTERN),
        ),
    )
    def test_returns_the_kind_for_each_known_type(self, type_cell: str, expected_kind: NetworkObservableKind) -> None:
        assert indicators.classify_network_observable_kind(type_cell) is expected_kind


class TestSplitHostAndPort:
    @pytest.mark.parametrize("kind", NON_KIND_VALUES)
    def test_rejects_kind_that_is_not_a_network_observable_kind(self, kind: Any) -> None:
        with pytest.raises(TypeError, match=r"kind must be a NetworkObservableKind, got"):
            indicators.split_host_and_port(kind, "a.com")

    @pytest.mark.parametrize("value", NON_STRING_VALUES)
    def test_rejects_value_that_is_not_a_string(self, value: Any) -> None:
        with pytest.raises(TypeError, match=r"value must be a str, got"):
            indicators.split_host_and_port(NetworkObservableKind.DOMAIN, value)

    @pytest.mark.parametrize("kind", NetworkObservableKind)
    def test_rejects_empty_value(self, kind: NetworkObservableKind) -> None:
        with pytest.raises(ValueError, match=r"value must not be empty"):
            indicators.split_host_and_port(kind, "")

    @pytest.mark.parametrize(
        ("kind", "value"),
        (
            (NetworkObservableKind.URL, "not-a-url"),
            (NetworkObservableKind.URL, "http:///path"),
            (NetworkObservableKind.URL, "http://:8000/x"),
            (NetworkObservableKind.URL, "http://user@/x"),
            (NetworkObservableKind.HOST_PORT, ":22345"),
            (NetworkObservableKind.URL_PATTERN, "http://{ver}/x"),
            (NetworkObservableKind.URL_PATTERN, "http://{ver}.{model}/x"),
        ),
    )
    def test_raises_format_error_when_the_host_is_empty(self, kind: NetworkObservableKind, value: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"empty host"):
            indicators.split_host_and_port(kind, value)

    @pytest.mark.parametrize("bad_port", BAD_PORTS, ids=[repr(bad_port[:10]) for bad_port in BAD_PORTS])
    @pytest.mark.parametrize(
        ("kind", "template"),
        (
            (NetworkObservableKind.HOST_PORT, "a.com:{port}"),
            (NetworkObservableKind.URL, "http://a.com:{port}/x"),
            (NetworkObservableKind.URL_PATTERN, "http://a{{ver}}.b.com:{port}/x"),
        ),
    )
    def test_raises_format_error_when_the_port_is_not_between_1_and_65535(
        self, kind: NetworkObservableKind, template: str, bad_port: str
    ) -> None:
        with pytest.raises(IndicatorFormatError, match=r"port.*between 1 and 65535"):
            indicators.split_host_and_port(kind, template.format(port=bad_port))

    def test_raises_format_error_when_a_host_and_port_value_has_no_port(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"HOST_PORT.*'a\.com'.*must end with ':<port>'"):
            indicators.split_host_and_port(NetworkObservableKind.HOST_PORT, "a.com")

    @pytest.mark.parametrize(
        "value", ("300.1.1.1", "1.2.3", "a.com", "1.2.3.4:80", "1.2.3.4/24", " 1.2.3.4", "1.2.3.4\n")
    )
    def test_raises_format_error_when_an_ip_address_is_not_an_ip_address(self, value: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"cannot split IP_ADDRESS value"):
            indicators.split_host_and_port(NetworkObservableKind.IP_ADDRESS, value)

    @pytest.mark.parametrize("kind", (NetworkObservableKind.URL, NetworkObservableKind.URL_PATTERN))
    def test_raises_format_error_when_the_url_is_malformed(self, kind: NetworkObservableKind) -> None:
        with pytest.raises(IndicatorFormatError, match=r"cannot split .*'http://\[::1'"):
            indicators.split_host_and_port(kind, "http://[::1")

    @pytest.mark.parametrize(("callee_name", "kind", "value"), SPLIT_CALLEE_CASES)
    def test_raises_format_error_when_a_called_function_raises_value_error(
        self, callee_name: str, kind: NetworkObservableKind, value: str
    ) -> None:
        failure = ValueError("callee failed")
        with (
            mock.patch.object(indicators, callee_name, side_effect=failure),
            pytest.raises(IndicatorFormatError, match=r"cannot split.*callee failed") as raised,
        ):
            indicators.split_host_and_port(kind, value)
        assert raised.value.__cause__ is failure

    @pytest.mark.parametrize(("callee_name", "kind", "value"), SPLIT_CALLEE_CASES)
    def test_raises_format_error_when_a_called_function_fails_unexpectedly(
        self, callee_name: str, kind: NetworkObservableKind, value: str
    ) -> None:
        with (
            mock.patch.object(indicators, callee_name, side_effect=UNEXPECTED_FAILURE),
            pytest.raises(IndicatorFormatError, match=r"unexpected failure.*callee crashed") as raised,
        ):
            indicators.split_host_and_port(kind, value)
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    @pytest.mark.parametrize(
        ("kind", "value", "expected"),
        (
            (NetworkObservableKind.DOMAIN, "gitlab.paigod.work", ("gitlab.paigod.work", None)),
            (NetworkObservableKind.DOMAIN, "Mixed.Case.COM", ("mixed.case.com", None)),
            (NetworkObservableKind.IP_ADDRESS, "219.134.163.210", ("219.134.163.210", None)),
            (NetworkObservableKind.HOST_PORT, "121.4.8.146:22345", ("121.4.8.146", 22345)),
            (NetworkObservableKind.HOST_PORT, "newstun.linkfog.cn:3478", ("newstun.linkfog.cn", 3478)),
            (NetworkObservableKind.HOST_PORT, "UPPER.example.com:1", ("upper.example.com", 1)),
            (NetworkObservableKind.HOST_PORT, "a.com:65535", ("a.com", 65535)),
            (NetworkObservableKind.URL, "https://ott.szbboys.com", ("ott.szbboys.com", None)),
            (NetworkObservableKind.URL, "http://img.amhib.com/imp.php", ("img.amhib.com", None)),
            (
                NetworkObservableKind.URL,
                "https://api.dgjm.online/lib?pageNumber=1&pageSize=10000&status=1",
                ("api.dgjm.online", None),
            ),
            (NetworkObservableKind.URL, "http://ott.szbboys.com:8000", ("ott.szbboys.com", 8000)),
            (
                NetworkObservableKind.URL,
                "https://api.package.coreservice.io:10443/api/",
                ("api.package.coreservice.io", 10443),
            ),
            (NetworkObservableKind.URL, "https://Mixed.COM/Path", ("mixed.com", None)),
            (NetworkObservableKind.URL, "http://user:secret@a.com:8080/x", ("a.com", 8080)),
            (NetworkObservableKind.URL, "https://a.com/x?next=b.com:99@c.com", ("a.com", None)),
            (NetworkObservableKind.URL, "http://a.com?next=b.com:99", ("a.com", None)),
            (
                NetworkObservableKind.URL_PATTERN,
                "http://ota{ver}{model}.szbboys.com/otaupgrade/update",
                ("szbboys.com", None),
            ),
            (NetworkObservableKind.URL_PATTERN, "http://a.{model}.example.com/p", ("example.com", None)),
            (NetworkObservableKind.URL_PATTERN, "http://ota{ver}.szbboys.com:8080/p", ("szbboys.com", 8080)),
            (NetworkObservableKind.URL_PATTERN, "http://example.com/{id}", ("example.com", None)),
        ),
    )
    def test_returns_the_host_and_port_for_each_kind(
        self, kind: NetworkObservableKind, value: str, expected: tuple[str, int | None]
    ) -> None:
        assert indicators.split_host_and_port(kind, value) == expected

    def test_returns_the_host_when_the_value_is_very_long(self) -> None:
        assert indicators.split_host_and_port(NetworkObservableKind.URL, f"http://{HOSTILE_LONG_LABEL}.com/x") == (
            f"{HOSTILE_LONG_LABEL}.com",
            None,
        )


class TestParseNetworkObservable:
    VALID_CELLS = (
        "ADMOYU",
        "URL",
        "hxxps://api[.]dgjm[.]online/lib?pageNumber=1&pageSize=10000&status=1",
        "Plugin listing endpoint",
    )

    @pytest.mark.parametrize("cells", NON_TUPLE_VALUES)
    def test_rejects_cells_that_are_not_a_tuple(self, cells: Any) -> None:
        with pytest.raises(TypeError, match=r"cells must be a tuple, got"):
            indicators.parse_network_observable(cells)

    @pytest.mark.parametrize("item", (None, 123, b"bytes"))
    @pytest.mark.parametrize("index", range(len(VALID_CELLS)))
    def test_rejects_cells_with_a_non_string_item(self, index: int, item: Any) -> None:
        cells: Any = self.VALID_CELLS[:index] + (item,) + self.VALID_CELLS[index + 1 :]
        with pytest.raises(TypeError, match=rf"cells\[{index}\] must be a str, got"):
            indicators.parse_network_observable(cells)

    @pytest.mark.parametrize(
        "cells", ((), VALID_CELLS[:3], VALID_CELLS + ("extra",)), ids=("empty", "too few", "too many")
    )
    def test_rejects_cells_of_the_wrong_length(self, cells: tuple[str, ...]) -> None:
        with pytest.raises(ValueError, match=r"cells must have exactly 4 items, got"):
            indicators.parse_network_observable(cells)

    def test_raises_format_error_when_the_ioc_is_empty(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"ADMOYU.*IOC must not be empty"):
            indicators.parse_network_observable(("ADMOYU", "URL", "", "context"))

    def test_raises_format_error_when_the_type_is_unknown(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"ADMOYU.*unknown network observable type 'Email'"):
            indicators.parse_network_observable(("ADMOYU", "Email", "a[.]com", "context"))

    def test_raises_format_error_when_the_ioc_has_no_host(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"ADMOYU.*empty host"):
            indicators.parse_network_observable(("ADMOYU", "URL", "not-a-url", "context"))

    @pytest.mark.parametrize("ioc", ("a[.]com:0", "a[.]com:65536", "a[.]com:http"))
    def test_raises_format_error_when_the_port_is_out_of_range(self, ioc: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"ADMOYU.*port.*between 1 and 65535"):
            indicators.parse_network_observable(("ADMOYU", "Host:port", ioc, "context"))

    @pytest.mark.parametrize("callee_name", PARSE_NETWORK_OBSERVABLE_CALLEES)
    def test_raises_format_error_when_a_called_function_raises_format_error(self, callee_name: str) -> None:
        failure = IndicatorFormatError("callee failed")
        with (
            mock.patch.object(indicators, callee_name, side_effect=failure),
            pytest.raises(IndicatorFormatError, match=r"ADMOYU.*callee failed") as raised,
        ):
            indicators.parse_network_observable(self.VALID_CELLS)
        assert raised.value.__cause__ is failure

    @pytest.mark.parametrize("callee_name", PARSE_NETWORK_OBSERVABLE_CALLEES)
    def test_raises_format_error_when_a_called_function_fails_unexpectedly(self, callee_name: str) -> None:
        with (
            mock.patch.object(indicators, callee_name, side_effect=UNEXPECTED_FAILURE),
            pytest.raises(IndicatorFormatError, match=r"unexpected failure.*ADMOYU.*callee crashed") as raised,
        ):
            indicators.parse_network_observable(self.VALID_CELLS)
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    @pytest.mark.parametrize(
        ("cells", "expected"),
        (
            (
                ("Nexus", "Domain", "gitlab[.]paigod[.]work", "Plugin host"),
                NetworkObservable(
                    "Nexus",
                    NetworkObservableKind.DOMAIN,
                    "gitlab.paigod.work",
                    "Plugin host",
                    "gitlab.paigod.work",
                    None,
                ),
            ),
            (
                ("Agent", "Host:port", "121[.]4[.]8[.]146:22345", "Backup router"),
                NetworkObservable(
                    "Agent", NetworkObservableKind.HOST_PORT, "121.4.8.146:22345", "Backup router", "121.4.8.146", 22345
                ),
            ),
            (
                ("Agent", "IP", "219[.]134[.]163[.]210", "Server"),
                NetworkObservable(
                    "Agent", NetworkObservableKind.IP_ADDRESS, "219.134.163.210", "Server", "219.134.163.210", None
                ),
            ),
            (
                VALID_CELLS,
                NetworkObservable(
                    "ADMOYU",
                    NetworkObservableKind.URL,
                    "https://api.dgjm.online/lib?pageNumber=1&pageSize=10000&status=1",
                    "Plugin listing endpoint",
                    "api.dgjm.online",
                    None,
                ),
            ),
            (
                ("Agent", "URL", "hxxp://ott[.]szbboys[.]com:8000", "Port in the host"),
                NetworkObservable(
                    "Agent",
                    NetworkObservableKind.URL,
                    "http://ott.szbboys.com:8000",
                    "Port in the host",
                    "ott.szbboys.com",
                    8000,
                ),
            ),
            (
                ("OTA", "URL pattern", "hxxp://ota{ver}{model}[.]szbboys[.]com/otaupgrade/update", "OTA check"),
                NetworkObservable(
                    "OTA",
                    NetworkObservableKind.URL_PATTERN,
                    "http://ota{ver}{model}.szbboys.com/otaupgrade/update",
                    "OTA check",
                    "szbboys.com",
                    None,
                ),
            ),
        ),
        ids=("Domain", "Host:port", "IP", "URL", "URL with port", "URL pattern"),
    )
    def test_returns_the_network_observable_for_each_type(
        self, cells: tuple[str, ...], expected: NetworkObservable
    ) -> None:
        assert indicators.parse_network_observable(cells) == expected


class TestValidateSha256Hex:
    @pytest.mark.parametrize("value", NON_STRING_VALUES)
    def test_rejects_value_that_is_not_a_string(self, value: Any) -> None:
        with pytest.raises(TypeError, match=r"value must be a str, got"):
            indicators.validate_sha256_hex(value, "context")

    @pytest.mark.parametrize("context", NON_STRING_VALUES)
    def test_rejects_context_that_is_not_a_string(self, context: Any) -> None:
        with pytest.raises(TypeError, match=r"context must be a str, got"):
            indicators.validate_sha256_hex(SHA_A, context)

    def test_rejects_empty_context(self) -> None:
        with pytest.raises(ValueError, match=r"context must not be empty"):
            indicators.validate_sha256_hex(SHA_A, "")

    def test_rejects_empty_value(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"my context.*64 lowercase hexadecimal.*''"):
            indicators.validate_sha256_hex("", "my context")

    @pytest.mark.parametrize(
        "value",
        (
            pytest.param("a" * 63, id="too short"),
            pytest.param("a" * 65, id="too long"),
            pytest.param("A" * 64, id="uppercase"),
            pytest.param("a" * 63 + "F", id="mixed case"),
            pytest.param("g" * 64, id="not hexadecimal"),
            pytest.param(SHA_A + "\n", id="trailing newline"),
            pytest.param(" " + "a" * 63, id="leading space"),
            pytest.param("٠" * 64, id="non-ascii digits"),
            pytest.param("0x" + "a" * 62, id="prefixed"),
        ),
    )
    def test_raises_format_error_when_value_is_malformed(self, value: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"SHA-256 of the thing.*64 lowercase hexadecimal"):
            indicators.validate_sha256_hex(value, "SHA-256 of the thing")

    @pytest.mark.parametrize("value", (SHA_A, "0123456789abcdef" * 4, "0" * 64))
    def test_returns_the_value_when_it_is_64_lowercase_hex_characters(self, value: str) -> None:
        assert indicators.validate_sha256_hex(value, "context") == value


class TestClassifyCertificateRole:
    @pytest.mark.parametrize("role", NON_STRING_VALUES)
    def test_rejects_role_that_is_not_a_string(self, role: Any) -> None:
        with pytest.raises(TypeError, match=r"role must be a str, got"):
            indicators.classify_certificate_role(role)

    def test_rejects_empty_role(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"unknown certificate role ''"):
            indicators.classify_certificate_role("")

    @pytest.mark.parametrize(
        "role", ("Unknown role", "nexus apk signer", " OTA ZIP cert", "Backup router TLS ", "Yoka")
    )
    def test_raises_format_error_when_role_is_unknown(self, role: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"unknown certificate role .*Backup router TLS"):
            indicators.classify_certificate_role(role)

    @pytest.mark.parametrize(("role", "expected_target"), KNOWN_CERTIFICATE_TARGETS.items())
    def test_returns_the_target_for_each_known_role(self, role: str, expected_target: CertificateTarget) -> None:
        assert indicators.classify_certificate_role(role) is expected_target


class TestParseSdkIdentifier:
    @pytest.mark.parametrize("cells", NON_TUPLE_VALUES)
    def test_rejects_cells_that_are_not_a_tuple(self, cells: Any) -> None:
        with pytest.raises(TypeError, match=r"cells must be a tuple, got"):
            indicators.parse_sdk_identifier(cells)

    @pytest.mark.parametrize("item", NON_STRING_VALUES)
    def test_rejects_cells_with_a_non_string_item(self, item: Any) -> None:
        with pytest.raises(TypeError, match=r"cells\[1\] must be a str, got"):
            indicators.parse_sdk_identifier(("GetGrass", item))

    @pytest.mark.parametrize("cells", ((), ("GetGrass",), ("GetGrass", "id", "extra")))
    def test_rejects_cells_of_the_wrong_length(self, cells: tuple[str, ...]) -> None:
        with pytest.raises(ValueError, match=r"cells must have exactly 2 items, got"):
            indicators.parse_sdk_identifier(cells)

    def test_rejects_empty_identifier(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"identifier.*GetGrass.*must not be empty"):
            indicators.parse_sdk_identifier(("GetGrass", ""))

    @pytest.mark.parametrize("identifier", ("café", "٠١", "id-–-dash"))
    def test_raises_format_error_when_identifier_is_not_ascii(self, identifier: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"identifier.*GetGrass.*must be ASCII"):
            indicators.parse_sdk_identifier(("GetGrass", identifier))

    def test_returns_the_sdk_identifier(self) -> None:
        assert indicators.parse_sdk_identifier(("Appsalt / Honeygain", "16418038f955f2a1c8d99d6d2efbf81b")) == (
            SdkIdentifier(sdk="Appsalt / Honeygain", identifier="16418038f955f2a1c8d99d6d2efbf81b")
        )


class TestParseCertificateFingerprint:
    VALID_CELLS = ("Nexus APK signer", "SHA256", SHA_A, "VS development certificate")

    @pytest.mark.parametrize("cells", NON_TUPLE_VALUES)
    def test_rejects_cells_that_are_not_a_tuple(self, cells: Any) -> None:
        with pytest.raises(TypeError, match=r"cells must be a tuple, got"):
            indicators.parse_certificate_fingerprint(cells)

    @pytest.mark.parametrize("item", (None, 123, b"bytes"))
    @pytest.mark.parametrize("index", range(len(VALID_CELLS)))
    def test_rejects_cells_with_a_non_string_item(self, index: int, item: Any) -> None:
        cells: Any = self.VALID_CELLS[:index] + (item,) + self.VALID_CELLS[index + 1 :]
        with pytest.raises(TypeError, match=rf"cells\[{index}\] must be a str, got"):
            indicators.parse_certificate_fingerprint(cells)

    @pytest.mark.parametrize(
        "cells", ((), VALID_CELLS[:3], VALID_CELLS + ("extra",)), ids=("empty", "too few", "too many")
    )
    def test_rejects_cells_of_the_wrong_length(self, cells: tuple[str, ...]) -> None:
        with pytest.raises(ValueError, match=r"cells must have exactly 4 items, got"):
            indicators.parse_certificate_fingerprint(cells)

    @pytest.mark.parametrize("fingerprint_type", ("SHA1", "sha256", "SHA-256", ""))
    def test_raises_format_error_when_type_is_not_sha256(self, fingerprint_type: str) -> None:
        cells = (self.VALID_CELLS[0], fingerprint_type, SHA_A, "context")
        with pytest.raises(IndicatorFormatError, match=r"type must be 'SHA256'.*Nexus APK signer"):
            indicators.parse_certificate_fingerprint(cells)

    def test_raises_format_error_when_role_is_unknown(self) -> None:
        cells = ("Brand new role", "SHA256", SHA_A, "context")
        with pytest.raises(IndicatorFormatError, match=r"Brand new role"):
            indicators.parse_certificate_fingerprint(cells)

    def test_raises_format_error_when_fingerprint_is_malformed(self) -> None:
        cells = ("OTA ZIP cert", "SHA256", "A" * 64, "context")
        with pytest.raises(IndicatorFormatError, match=r"OTA ZIP cert.*64 lowercase hexadecimal"):
            indicators.parse_certificate_fingerprint(cells)

    @pytest.mark.parametrize("callee_name", PARSE_CERTIFICATE_FINGERPRINT_CALLEES)
    def test_raises_format_error_when_a_called_function_raises_format_error(self, callee_name: str) -> None:
        failure = IndicatorFormatError("callee failed")
        with (
            mock.patch.object(indicators, callee_name, side_effect=failure),
            pytest.raises(IndicatorFormatError, match=r"Nexus APK signer.*callee failed") as raised,
        ):
            indicators.parse_certificate_fingerprint(self.VALID_CELLS)
        assert raised.value.__cause__ is failure

    @pytest.mark.parametrize("callee_name", PARSE_CERTIFICATE_FINGERPRINT_CALLEES)
    def test_raises_format_error_when_a_called_function_fails_unexpectedly(self, callee_name: str) -> None:
        with (
            mock.patch.object(indicators, callee_name, side_effect=UNEXPECTED_FAILURE),
            pytest.raises(
                IndicatorFormatError, match=r"unexpected failure.*Nexus APK signer.*callee crashed"
            ) as raised,
        ):
            indicators.parse_certificate_fingerprint(self.VALID_CELLS)
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    @pytest.mark.parametrize(("role", "expected_target"), KNOWN_CERTIFICATE_TARGETS.items())
    def test_returns_the_certificate_fingerprint_with_its_target(
        self, role: str, expected_target: CertificateTarget
    ) -> None:
        assert indicators.parse_certificate_fingerprint((role, "SHA256", SHA_A, "some context")) == (
            CertificateFingerprint(role=role, target=expected_target, sha256=SHA_A, context="some context")
        )


class TestParseFileObservable:
    VALID_CELLS = ("com.abc.nexus", "1.4.6", "2025-03-12", SHA_A, "Nexus host.")

    @pytest.mark.parametrize("cells", NON_TUPLE_VALUES)
    def test_rejects_cells_that_are_not_a_tuple(self, cells: Any) -> None:
        with pytest.raises(TypeError, match=r"cells must be a tuple, got"):
            indicators.parse_file_observable(cells)

    @pytest.mark.parametrize("item", (None, 123, b"bytes"))
    @pytest.mark.parametrize("index", range(len(VALID_CELLS)))
    def test_rejects_cells_with_a_non_string_item(self, index: int, item: Any) -> None:
        cells: Any = self.VALID_CELLS[:index] + (item,) + self.VALID_CELLS[index + 1 :]
        with pytest.raises(TypeError, match=rf"cells\[{index}\] must be a str, got"):
            indicators.parse_file_observable(cells)

    @pytest.mark.parametrize(
        "cells", ((), VALID_CELLS[:4], VALID_CELLS + ("extra",)), ids=("empty", "too few", "too many")
    )
    def test_rejects_cells_of_the_wrong_length(self, cells: tuple[str, ...]) -> None:
        with pytest.raises(ValueError, match=r"cells must have exactly 5 items, got"):
            indicators.parse_file_observable(cells)

    @pytest.mark.parametrize("sha256", ("", "a" * 63, "A" * 64, "z" * 64))
    def test_raises_format_error_when_sha256_is_malformed(self, sha256: str) -> None:
        cells = self.VALID_CELLS[:3] + (sha256, "Nexus host.")
        with pytest.raises(IndicatorFormatError, match=r"com\.abc\.nexus.*64 lowercase hexadecimal"):
            indicators.parse_file_observable(cells)

    def test_raises_format_error_when_validate_sha256_hex_raises_format_error(self) -> None:
        failure = IndicatorFormatError("callee failed")
        with (
            mock.patch.object(indicators, "validate_sha256_hex", side_effect=failure),
            pytest.raises(IndicatorFormatError, match=r"com\.abc\.nexus.*callee failed") as raised,
        ):
            indicators.parse_file_observable(self.VALID_CELLS)
        assert raised.value.__cause__ is failure

    def test_raises_format_error_when_validate_sha256_hex_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(indicators, "validate_sha256_hex", side_effect=UNEXPECTED_FAILURE),
            pytest.raises(IndicatorFormatError, match=r"unexpected failure.*com\.abc\.nexus.*callee crashed") as raised,
        ):
            indicators.parse_file_observable(self.VALID_CELLS)
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    def test_returns_the_file_observable(self) -> None:
        assert indicators.parse_file_observable(self.VALID_CELLS) == FileObservable(
            filename="com.abc.nexus",
            version="1.4.6",
            first_seen="2025-03-12",
            sha256=SHA_A,
            description="Nexus host.",
        )

    def test_returns_placeholder_values_unchanged(self) -> None:
        observable = indicators.parse_file_observable(("airship", "N/A", "N/A", SHA_B, "Agent."))
        assert (observable.version, observable.first_seen) == ("N/A", "N/A")


class TestSelectPackageNames:
    @staticmethod
    def build_observable(filename: Any) -> FileObservable:
        return FileObservable(filename=filename, version="v", first_seen="d", sha256=SHA_A, description="x")

    @pytest.mark.parametrize(
        "observables",
        (None, 123, "string", [FileObservable("a.b", "v", "d", SHA_A, "x")], frozenset()),
        ids=("None", "int", "str", "list", "frozenset"),
    )
    def test_rejects_observables_that_are_not_a_tuple(self, observables: Any) -> None:
        with pytest.raises(TypeError, match=r"observables must be a tuple, got"):
            indicators.select_package_names(observables)

    @pytest.mark.parametrize("item", ("com.abc.nexus", None, 123, SdkIdentifier("s", "i")))
    def test_rejects_observables_with_an_item_that_is_not_a_file_observable(self, item: Any) -> None:
        with pytest.raises(TypeError, match=r"observables\[1\] must be a FileObservable, got"):
            indicators.select_package_names((self.build_observable("com.abc.nexus"), item))

    @pytest.mark.parametrize("filename", (None, 123, b"com.abc.nexus"))
    def test_raises_type_error_when_an_observable_filename_is_not_a_string(self, filename: Any) -> None:
        with pytest.raises(TypeError, match=r"observables\[0\]\.filename must be a str, got"):
            indicators.select_package_names((self.build_observable(filename),))

    def test_returns_an_empty_set_for_no_observables(self) -> None:
        assert indicators.select_package_names(()) == frozenset()

    def test_returns_only_filenames_that_are_package_names(self) -> None:
        filenames = (
            "com.abc.nexus",
            "x.cpe",
            "com.oemservice",
            "com.abc.nexus",
            "a_b.c1_d.e2",
            "airship",
            "libbase.so",
            "nat_checker_app.apk",
            "kto.xapk",
            "static_host_20260206.jar",
            "archive.gz",
            "com.example.app.apk",
            "Com.abc.nexus",
            "com..abc",
            "com.abc.",
            ".com.abc",
            "1com.abc",
            "com.1abc",
            "com.abc-def",
            "com.abc nexus",
            "com.abc.nexus\n",
            "",
        )
        selected = indicators.select_package_names(tuple(self.build_observable(filename) for filename in filenames))
        assert selected == frozenset({"com.abc.nexus", "x.cpe", "com.oemservice", "a_b.c1_d.e2"})

    def test_returns_a_frozenset(self) -> None:
        assert isinstance(indicators.select_package_names((self.build_observable("x.cpe"),)), frozenset)


class TestExtractMarkdownTable:
    @pytest.mark.parametrize("markdown_text", NON_STRING_VALUES)
    def test_rejects_markdown_text_that_is_not_a_string(self, markdown_text: Any) -> None:
        with pytest.raises(TypeError, match=r"markdown_text must be a str, got"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_rejects_empty_markdown_text(self) -> None:
        with pytest.raises(ValueError, match=r"markdown_text must not be empty"):
            indicators.extract_markdown_table("", "Things", TABLE_COLUMNS)

    @pytest.mark.parametrize("heading", NON_STRING_VALUES)
    def test_rejects_heading_that_is_not_a_string(self, heading: Any) -> None:
        with pytest.raises(TypeError, match=r"heading must be a str, got"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, heading, TABLE_COLUMNS)

    def test_rejects_empty_heading(self) -> None:
        with pytest.raises(ValueError, match=r"heading must not be empty"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, "", TABLE_COLUMNS)

    @pytest.mark.parametrize("expected_columns", NON_TUPLE_VALUES)
    def test_rejects_expected_columns_that_are_not_a_tuple(self, expected_columns: Any) -> None:
        with pytest.raises(TypeError, match=r"expected_columns must be a tuple, got"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, "Things", expected_columns)

    def test_rejects_empty_expected_columns(self) -> None:
        with pytest.raises(ValueError, match=r"expected_columns must not be empty"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, "Things", ())

    @pytest.mark.parametrize("item", NON_STRING_VALUES)
    def test_rejects_expected_columns_with_a_non_string_item(self, item: Any) -> None:
        with pytest.raises(TypeError, match=r"expected_columns\[1\] must be a str, got"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, "Things", ("Name", item))

    def test_raises_format_error_when_heading_is_missing(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"heading '## Missing' not found"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, "Missing", TABLE_COLUMNS)

    @pytest.mark.parametrize("line", ("# Things", "### Things", "Things", "## Things and more", "##Things"))
    def test_raises_format_error_when_heading_is_not_level_two(self, line: str) -> None:
        markdown_text = f"{line}\n\n| Name | Value |\n| --- | --- |\n| a | 1 |\n"
        with pytest.raises(IndicatorFormatError, match=r"heading '## Things' not found"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_heading_appears_more_than_once(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"heading '## Things' appears 2 times"):
            indicators.extract_markdown_table(TABLE_MARKDOWN + "\n## Things\n", "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_another_heading_follows_before_any_table(self) -> None:
        markdown_text = "## Things\n\nJust prose.\n\n## After\n\n| Name | Value |\n| --- | --- |\n| z | 9 |\n"
        with pytest.raises(IndicatorFormatError, match=r"no table under heading '## Things'"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_text_ends_before_any_table(self) -> None:
        with pytest.raises(IndicatorFormatError, match=r"no table under heading '## Things'"):
            indicators.extract_markdown_table("## Things\n\nJust prose.\n", "Things", TABLE_COLUMNS)

    @pytest.mark.parametrize(
        "header",
        (
            pytest.param("| Name | Amount |", id="renamed column"),
            pytest.param("| Value | Name |", id="reordered columns"),
            pytest.param("| Name | Value | Extra |", id="extra column"),
            pytest.param("| Name |", id="missing column"),
            pytest.param("| name | value |", id="different case"),
        ),
    )
    def test_raises_format_error_when_header_differs_from_expected_columns(self, header: str) -> None:
        markdown_text = f"## Things\n\n{header}\n| --- | --- |\n| a | 1 |\n"
        with pytest.raises(IndicatorFormatError, match=r"header row.*does not match expected columns"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    @pytest.mark.parametrize(
        "markdown_text",
        (
            pytest.param("## Things\n\n| Name | Value |\n| a | 1 |\n", id="data row follows header"),
            pytest.param("## Things\n\n| Name | Value |\n", id="text ends after header"),
            pytest.param("## Things\n\n| Name | Value |\n\n| --- | --- |\n| a | 1 |\n", id="blank line follows header"),
        ),
    )
    def test_raises_format_error_when_separator_row_is_missing(self, markdown_text: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"separator row.*missing"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    @pytest.mark.parametrize("separator", ("| --- |", "| --- | --- | --- |"))
    def test_raises_format_error_when_separator_row_has_the_wrong_number_of_cells(self, separator: str) -> None:
        markdown_text = f"## Things\n\n| Name | Value |\n{separator}\n| a | 1 |\n"
        with pytest.raises(IndicatorFormatError, match=r"separator row.*missing"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    @pytest.mark.parametrize("row", ("| a |", "| a | 1 | extra |", "||"), ids=("too few", "too many", "empty"))
    def test_raises_format_error_when_a_row_has_the_wrong_number_of_cells(self, row: str) -> None:
        markdown_text = f"## Things\n\n| Name | Value |\n| --- | --- |\n| a | 1 |\n{row}\n"
        with pytest.raises(IndicatorFormatError, match=r"data row 2.*expected 2 cells"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_a_row_has_an_escaped_pipe(self) -> None:
        markdown_text = "## Things\n\n| Name | Value |\n| --- | --- |\n| a \\| b | 1 |\n"
        with pytest.raises(IndicatorFormatError, match=r"data row 1.*expected 2 cells"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_a_row_lacks_the_closing_pipe(self) -> None:
        markdown_text = "## Things\n\n| Name | Value |\n| --- | --- |\n| a | 1\n"
        with pytest.raises(IndicatorFormatError, match=r"does not end with '\|'"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_table_has_no_data_rows(self) -> None:
        markdown_text = "## Things\n\n| Name | Value |\n| --- | --- |\n\n## After\n"
        with pytest.raises(IndicatorFormatError, match=r"no data rows"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_returns_the_data_rows_under_the_heading(self) -> None:
        assert indicators.extract_markdown_table(TABLE_MARKDOWN, "Things", TABLE_COLUMNS) == [("a", "1"), ("b", "2")]

    def test_returns_the_rows_of_a_later_table_under_its_own_heading(self) -> None:
        assert indicators.extract_markdown_table(TABLE_MARKDOWN, "After", TABLE_COLUMNS) == [("z", "9")]

    def test_returns_rows_when_the_table_ends_the_text_without_a_newline(self) -> None:
        assert indicators.extract_markdown_table(TABLE_MARKDOWN.rstrip("\n"), "After", TABLE_COLUMNS) == [("z", "9")]

    def test_returns_rows_for_windows_line_endings(self) -> None:
        assert indicators.extract_markdown_table(TABLE_MARKDOWN.replace("\n", "\r\n"), "Things", TABLE_COLUMNS) == [
            ("a", "1"),
            ("b", "2"),
        ]

    def test_returns_rows_when_the_separator_uses_alignment_colons(self) -> None:
        markdown_text = "## Things\n\n| Name | Value |\n| :--- | ---: |\n| a | 1 |\n"
        assert indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS) == [("a", "1")]

    def test_returns_stripped_cells_and_keeps_empty_cells(self) -> None:
        markdown_text = "## Things   \n\n|Name|  Value  |\n|---|---|\n|  a  ||\n"
        assert indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS) == [("a", "")]

    def test_returns_rows_when_a_single_column_is_expected(self) -> None:
        markdown_text = "## Things\n\n| Name |\n| --- |\n| a |\n"
        assert indicators.extract_markdown_table(markdown_text, "Things", ("Name",)) == [("a",)]


class TestParseIndicators:
    @pytest.mark.parametrize("markdown_text", NON_STRING_VALUES)
    def test_rejects_markdown_text_that_is_not_a_string(self, markdown_text: Any) -> None:
        with pytest.raises(TypeError, match=r"markdown_text must be a str, got"):
            indicators.parse_indicators(markdown_text)

    @pytest.mark.parametrize("markdown_text", BLANK_MARKDOWN_TEXTS)
    def test_rejects_empty_or_blank_markdown_text(self, markdown_text: str) -> None:
        with pytest.raises(ValueError, match=r"indicator file is empty"):
            indicators.parse_indicators(markdown_text)

    @pytest.mark.parametrize("markdown_text", BLANK_MARKDOWN_TEXTS)
    def test_raises_format_error_when_the_markdown_text_is_empty_or_blank(self, markdown_text: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"indicator file is empty"):
            indicators.parse_indicators(markdown_text)

    @pytest.mark.parametrize(
        "heading", ("File Observables", "Certificate Fingerprints", "Network Observables", "SDK Identifiers")
    )
    def test_raises_format_error_when_a_table_is_missing(self, heading: str) -> None:
        with pytest.raises(IndicatorFormatError, match=rf"cannot parse indicators.*'## {heading}' not found"):
            indicators.parse_indicators(VALID_MARKDOWN.replace(f"## {heading}", "## Renamed"))

    @pytest.mark.parametrize(
        "markdown_text",
        (
            pytest.param(VALID_MARKDOWN.replace(SHA_A, "A" * 64), id="file observable hash"),
            pytest.param(VALID_MARKDOWN.replace("Nexus APK signer", "Mystery signer"), id="certificate role"),
            pytest.param(VALID_MARKDOWN.replace("| SHA256 |", "| SHA1 |"), id="certificate type"),
            pytest.param(VALID_MARKDOWN.replace("011655a0-5d06-4b43-8cc3-0dd659406a18", "café"), id="sdk identifier"),
            pytest.param(VALID_MARKDOWN.replace("| Domain |", "| Mystery |"), id="network observable type"),
            pytest.param(VALID_MARKDOWN.replace(":22345", ":70000"), id="network observable port"),
            pytest.param(
                VALID_MARKDOWN.replace("| Artifact / Component |", "| Component |"), id="network observable header"
            ),
        ),
    )
    def test_raises_format_error_when_a_row_is_malformed(self, markdown_text: str) -> None:
        with pytest.raises(IndicatorFormatError, match=r"cannot parse indicators"):
            indicators.parse_indicators(markdown_text)

    def test_raises_format_error_when_file_observables_share_a_sha256(self) -> None:
        with pytest.raises(
            IndicatorFormatError,
            match=rf"duplicate SHA-256 {SHA_A}.*'com\.abc\.nexus'.*'libbase\.so'",
        ):
            indicators.parse_indicators(VALID_MARKDOWN.replace(SHA_B, SHA_A))

    @pytest.mark.parametrize("callee_name", PARSE_INDICATORS_CALLEES)
    def test_raises_format_error_when_a_called_function_raises_format_error(self, callee_name: str) -> None:
        failure = IndicatorFormatError("callee failed")
        with (
            mock.patch.object(indicators, callee_name, side_effect=failure),
            pytest.raises(IndicatorFormatError, match=r"cannot parse indicators.*callee failed") as raised,
        ):
            indicators.parse_indicators(VALID_MARKDOWN)
        assert raised.value.__cause__ is failure

    @pytest.mark.parametrize("callee_name", PARSE_INDICATORS_CALLEES)
    def test_raises_format_error_when_a_called_function_fails_unexpectedly(self, callee_name: str) -> None:
        with (
            mock.patch.object(indicators, callee_name, side_effect=UNEXPECTED_FAILURE),
            pytest.raises(IndicatorFormatError, match=r"unexpected failure.*callee crashed") as raised,
        ):
            indicators.parse_indicators(VALID_MARKDOWN)
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    def test_returns_the_parsed_indicators_in_document_order(self) -> None:
        assert indicators.parse_indicators(VALID_MARKDOWN) == Indicators(
            file_observables=(
                FileObservable("com.abc.nexus", "1.4.6", "2025-03-12", SHA_A, "Nexus host."),
                FileObservable("libbase.so", "N/A", "N/A", SHA_B, "Native library."),
            ),
            certificate_fingerprints=(
                CertificateFingerprint(
                    "Nexus APK signer", CertificateTarget.APK_SIGNER, SHA_C, "VS development certificate"
                ),
                CertificateFingerprint("Backup router TLS", CertificateTarget.SERVER_TLS, SHA_D, "Router certificate"),
            ),
            sdk_identifiers=(SdkIdentifier("GetGrass", "011655a0-5d06-4b43-8cc3-0dd659406a18"),),
            package_names=frozenset({"com.abc.nexus"}),
            network_observables=(
                NetworkObservable(
                    "Nexus",
                    NetworkObservableKind.DOMAIN,
                    "gitlab.paigod.work",
                    "Plugin host",
                    "gitlab.paigod.work",
                    None,
                ),
                NetworkObservable(
                    "Agent",
                    NetworkObservableKind.HOST_PORT,
                    "121.4.8.146:22345",
                    "Backup router",
                    "121.4.8.146",
                    22345,
                ),
            ),
        )

    def test_returns_tuples_and_a_frozenset(self) -> None:
        parsed = indicators.parse_indicators(VALID_MARKDOWN)
        assert isinstance(parsed.file_observables, tuple)
        assert isinstance(parsed.certificate_fingerprints, tuple)
        assert isinstance(parsed.sdk_identifiers, tuple)
        assert isinstance(parsed.package_names, frozenset)
        assert isinstance(parsed.network_observables, tuple)

    def test_returns_indicators_when_certificate_and_file_hashes_coincide(self) -> None:
        parsed = indicators.parse_indicators(VALID_MARKDOWN.replace(SHA_C, SHA_A))
        assert parsed.certificate_fingerprints[0].sha256 == SHA_A


class TestLoadIndicators:
    def test_rejects_arguments(self) -> None:
        unexpected_arguments: list[Any] = ["unexpected"]
        with pytest.raises(TypeError):
            indicators.load_indicators(*unexpected_arguments)

    @pytest.mark.parametrize(
        "failure",
        (
            OSError("disk on fire"),
            FileNotFoundError("gone"),
            UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        ),
        ids=("OSError", "FileNotFoundError", "UnicodeDecodeError"),
    )
    def test_raises_format_error_when_the_data_file_cannot_be_read(self, failure: Exception) -> None:
        with mock.patch.object(indicators, "files") as mocked_files:
            mocked_files.return_value.joinpath.return_value.read_text.side_effect = failure
            with pytest.raises(IndicatorFormatError, match=r"cannot read.*synthient_readme\.md") as raised:
                indicators.load_indicators()
            assert raised.value.__cause__ is failure
            if isinstance(failure, FileNotFoundError):
                assert "make indicators" in str(raised.value)

    def test_raises_format_error_when_locating_the_data_file_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(indicators, "files", side_effect=UNEXPECTED_FAILURE),
            pytest.raises(IndicatorFormatError, match=r"unexpected failure.*callee crashed") as raised,
        ):
            indicators.load_indicators()
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    @pytest.mark.parametrize("blank_text", ("", "  \n\t\n"))
    def test_raises_format_error_when_the_data_file_is_blank(self, blank_text: str) -> None:
        with mock.patch.object(indicators, "files") as mocked_files:
            mocked_files.return_value.joinpath.return_value.read_text.return_value = blank_text
            with pytest.raises(
                IndicatorFormatError, match=r"synthient_readme\.md.*is invalid.*indicator file is empty"
            ) as raised:
                indicators.load_indicators()
            assert "unexpected failure" not in str(raised.value)

    def test_raises_format_error_when_parse_indicators_raises_format_error(self) -> None:
        failure = IndicatorFormatError("callee failed")
        with (
            mock.patch.object(indicators, "parse_indicators", side_effect=failure),
            pytest.raises(IndicatorFormatError, match=r"synthient_readme\.md.*callee failed") as raised,
        ):
            indicators.load_indicators()
        assert raised.value.__cause__ is failure

    def test_raises_format_error_when_parse_indicators_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(indicators, "parse_indicators", side_effect=UNEXPECTED_FAILURE),
            pytest.raises(IndicatorFormatError, match=r"unexpected failure.*callee crashed") as raised,
        ):
            indicators.load_indicators()
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    def test_returns_the_result_of_parsing_the_text_read_from_the_data_file(self) -> None:
        with mock.patch.object(indicators, "files") as mocked_files:
            mocked_files.return_value.joinpath.return_value.read_text.return_value = VALID_MARKDOWN
            loaded = indicators.load_indicators()
        assert loaded == indicators.parse_indicators(VALID_MARKDOWN)

    def test_returns_the_real_published_indicators(self) -> None:
        loaded = indicators.load_indicators()
        targets = [fingerprint.target for fingerprint in loaded.certificate_fingerprints]
        assert len(loaded.file_observables) == 179
        assert len(loaded.certificate_fingerprints) == 5
        assert targets.count(CertificateTarget.SERVER_TLS) == 2
        assert targets.count(CertificateTarget.APK_SIGNER) == 2
        assert targets.count(CertificateTarget.OTA) == 1
        assert len(loaded.sdk_identifiers) == 4
        assert loaded.package_names == frozenset({"com.abc.nexus", "x.cpe", "com.oemservice"})

    def test_returns_the_real_published_network_observables(self) -> None:
        observables = indicators.load_indicators().network_observables
        kinds = [observable.kind for observable in observables]
        assert len(observables) == 133
        assert kinds.count(NetworkObservableKind.DOMAIN) == 40
        assert kinds.count(NetworkObservableKind.HOST_PORT) == 17
        assert kinds.count(NetworkObservableKind.IP_ADDRESS) == 6
        assert kinds.count(NetworkObservableKind.URL) == 69
        assert kinds.count(NetworkObservableKind.URL_PATTERN) == 1
        assert all(observable.host for observable in observables)

    @pytest.mark.parametrize(
        ("value", "expected"),
        (
            ("gitlab.paigod.work", ("gitlab.paigod.work", None)),
            ("121.4.8.146:22345", ("121.4.8.146", 22345)),
            ("newstun.linkfog.cn:3478", ("newstun.linkfog.cn", 3478)),
            ("219.134.163.210", ("219.134.163.210", None)),
            ("https://ott.szbboys.com", ("ott.szbboys.com", None)),
            ("http://img.amhib.com/imp.php", ("img.amhib.com", None)),
            ("https://api.dgjm.online/lib?pageNumber=1&pageSize=10000&status=1", ("api.dgjm.online", None)),
            ("http://ott.szbboys.com:8000", ("ott.szbboys.com", 8000)),
            ("http://ota{ver}{model}.szbboys.com/otaupgrade/update", ("szbboys.com", None)),
        ),
    )
    def test_returns_the_real_published_network_observables_host_and_port(
        self, value: str, expected: tuple[str, int | None]
    ) -> None:
        observables = indicators.load_indicators().network_observables
        host_and_port_by_value = {observable.value: (observable.host, observable.port) for observable in observables}
        assert host_and_port_by_value[value] == expected
