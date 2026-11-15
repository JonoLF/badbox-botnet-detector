import dataclasses
import unittest
from typing import Any
from unittest import mock

from videostrong_botnet_detector import indicators
from videostrong_botnet_detector.indicators import (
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


class DataTypesTest(unittest.TestCase):
    def test_indicator_format_error_is_a_value_error(self) -> None:
        self.assertTrue(issubclass(IndicatorFormatError, ValueError))

    def test_network_observable_kind_has_exactly_the_five_documented_members(self) -> None:
        self.assertEqual(
            {member.name for member in NetworkObservableKind},
            {"DOMAIN", "HOST_PORT", "IP_ADDRESS", "URL", "URL_PATTERN"},
        )

    def test_certificate_target_has_exactly_the_three_documented_members(self) -> None:
        self.assertEqual({member.name for member in CertificateTarget}, {"APK_SIGNER", "OTA", "SERVER_TLS"})

    def test_dataclasses_are_frozen(self) -> None:
        instances: tuple[Any, ...] = (
            FileObservable("f", "v", "d", SHA_A, "x"),
            CertificateFingerprint("r", CertificateTarget.OTA, SHA_A, "c"),
            SdkIdentifier("s", "i"),
            NetworkObservable("c", NetworkObservableKind.DOMAIN, "a.com", "x", "a.com", None),
            Indicators((), (), (), frozenset(), ()),
        )
        for instance in instances:
            first_field_name = dataclasses.fields(instance)[0].name
            with self.subTest(type=type(instance).__name__), self.assertRaises(dataclasses.FrozenInstanceError):
                setattr(instance, first_field_name, "changed")


class RefangIndicatorTest(unittest.TestCase):
    def test_rejects_value_that_is_not_a_string(self) -> None:
        for value in NON_STRING_VALUES:
            with self.subTest(value=value), self.assertRaisesRegex(TypeError, r"value must be a str, got"):
                indicators.refang_indicator(value)

    def test_rejects_empty_value(self) -> None:
        with self.assertRaisesRegex(ValueError, r"value must not be empty"):
            indicators.refang_indicator("")

    def test_returns_the_value_unchanged_when_it_is_hostile_but_not_defanged(self) -> None:
        for value in ("a.b\x00\n\t.c", HOSTILE_LONG_LABEL, "[.", "[..]", "hxxp:/x", "hxxpx://a.com", "‮[​.]"):
            with self.subTest(value=value[:20]):
                self.assertEqual(indicators.refang_indicator(value), value)

    def test_returns_the_refanged_value(self) -> None:
        expected_refanged_values = {
            "gitlab[.]paigod[.]work": "gitlab.paigod.work",
            "121[.]4[.]8[.]146:22345": "121.4.8.146:22345",
            "newstun[.]linkfog[.]cn:3478": "newstun.linkfog.cn:3478",
            "219[.]134[.]163[.]210": "219.134.163.210",
            "hxxps://ott[.]szbboys[.]com": "https://ott.szbboys.com",
            "hxxp://img[.]amhib[.]com/imp.php": "http://img.amhib.com/imp.php",
            "hxxps://api[.]dgjm[.]online/lib?pageNumber=1&pageSize=10000&status=1": (
                "https://api.dgjm.online/lib?pageNumber=1&pageSize=10000&status=1"
            ),
            "hxxp://ott[.]szbboys[.]com:8000": "http://ott.szbboys.com:8000",
            "hxxp://ota{ver}{model}[.]szbboys[.]com/otaupgrade/update": (
                "http://ota{ver}{model}.szbboys.com/otaupgrade/update"
            ),
            "already.refanged.com": "already.refanged.com",
        }
        for defanged, expected in expected_refanged_values.items():
            with self.subTest(defanged=defanged):
                self.assertEqual(indicators.refang_indicator(defanged), expected)

    def test_returns_a_value_whose_scheme_is_refanged_only_at_the_start(self) -> None:
        self.assertEqual(
            indicators.refang_indicator("hxxp://a[.]com/hxxp://b[.]com"),
            "http://a.com/hxxp://b.com",
        )


class ClassifyNetworkObservableKindTest(unittest.TestCase):
    def test_rejects_type_cell_that_is_not_a_string(self) -> None:
        for type_cell in NON_STRING_VALUES:
            with self.subTest(type_cell=type_cell), self.assertRaisesRegex(TypeError, r"type_cell must be a str, got"):
                indicators.classify_network_observable_kind(type_cell)

    def test_rejects_empty_type_cell(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"unknown network observable type ''"):
            indicators.classify_network_observable_kind("")

    def test_raises_format_error_when_type_is_unknown(self) -> None:
        for type_cell in ("Email", "domain", " Domain", "Domain ", "Host:Port", "URL  pattern", "IPv4", "Hash"):
            with (
                self.subTest(type_cell=type_cell),
                self.assertRaisesRegex(IndicatorFormatError, r"unknown network observable type .*expected one of"),
            ):
                indicators.classify_network_observable_kind(type_cell)

    def test_returns_the_kind_for_each_known_type(self) -> None:
        expected_kinds = {
            "Domain": NetworkObservableKind.DOMAIN,
            "Host:port": NetworkObservableKind.HOST_PORT,
            "IP": NetworkObservableKind.IP_ADDRESS,
            "URL": NetworkObservableKind.URL,
            "URL pattern": NetworkObservableKind.URL_PATTERN,
        }
        for type_cell, expected_kind in expected_kinds.items():
            with self.subTest(type_cell=type_cell):
                self.assertIs(indicators.classify_network_observable_kind(type_cell), expected_kind)


class SplitHostAndPortTest(unittest.TestCase):
    def test_rejects_kind_that_is_not_a_network_observable_kind(self) -> None:
        for kind in NON_KIND_VALUES:
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(TypeError, r"kind must be a NetworkObservableKind, got"),
            ):
                indicators.split_host_and_port(kind, "a.com")

    def test_rejects_value_that_is_not_a_string(self) -> None:
        for value in NON_STRING_VALUES:
            with self.subTest(value=value), self.assertRaisesRegex(TypeError, r"value must be a str, got"):
                indicators.split_host_and_port(NetworkObservableKind.DOMAIN, value)

    def test_rejects_empty_value(self) -> None:
        for kind in NetworkObservableKind:
            with self.subTest(kind=kind), self.assertRaisesRegex(ValueError, r"value must not be empty"):
                indicators.split_host_and_port(kind, "")

    def test_raises_format_error_when_the_host_is_empty(self) -> None:
        cases = (
            (NetworkObservableKind.URL, "not-a-url"),
            (NetworkObservableKind.URL, "http:///path"),
            (NetworkObservableKind.URL, "http://:8000/x"),
            (NetworkObservableKind.URL, "http://user@/x"),
            (NetworkObservableKind.HOST_PORT, ":22345"),
            (NetworkObservableKind.URL_PATTERN, "http://{ver}/x"),
            (NetworkObservableKind.URL_PATTERN, "http://{ver}.{model}/x"),
        )
        for kind, value in cases:
            with self.subTest(kind=kind, value=value), self.assertRaisesRegex(IndicatorFormatError, r"empty host"):
                indicators.split_host_and_port(kind, value)

    def test_raises_format_error_when_the_port_is_not_between_1_and_65535(self) -> None:
        bad_ports = ("0", "65536", "99999", "-1", "abc", "", "+80", " 80", "8 0", "٣٣", "9" * 100_000)
        for bad_port in bad_ports:
            for kind, template in (
                (NetworkObservableKind.HOST_PORT, "a.com:{port}"),
                (NetworkObservableKind.URL, "http://a.com:{port}/x"),
                (NetworkObservableKind.URL_PATTERN, "http://a{{ver}}.b.com:{port}/x"),
            ):
                with (
                    self.subTest(kind=kind, port=bad_port[:10]),
                    self.assertRaisesRegex(IndicatorFormatError, r"port.*between 1 and 65535"),
                ):
                    indicators.split_host_and_port(kind, template.format(port=bad_port))

    def test_raises_format_error_when_a_host_and_port_value_has_no_port(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"HOST_PORT.*'a\.com'.*must end with ':<port>'"):
            indicators.split_host_and_port(NetworkObservableKind.HOST_PORT, "a.com")

    def test_raises_format_error_when_an_ip_address_is_not_an_ip_address(self) -> None:
        for value in ("300.1.1.1", "1.2.3", "a.com", "1.2.3.4:80", "1.2.3.4/24", " 1.2.3.4", "1.2.3.4\n"):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(IndicatorFormatError, r"cannot split IP_ADDRESS value"),
            ):
                indicators.split_host_and_port(NetworkObservableKind.IP_ADDRESS, value)

    def test_raises_format_error_when_the_url_is_malformed(self) -> None:
        for kind in (NetworkObservableKind.URL, NetworkObservableKind.URL_PATTERN):
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(IndicatorFormatError, r"cannot split .*'http://\[::1'"),
            ):
                indicators.split_host_and_port(kind, "http://[::1")

    def test_raises_format_error_when_a_called_function_raises_value_error(self) -> None:
        cases = (
            ("urlsplit", NetworkObservableKind.URL, "http://a.com"),
            ("urlsplit", NetworkObservableKind.URL_PATTERN, "http://a.com"),
            ("ip_address", NetworkObservableKind.IP_ADDRESS, "1.2.3.4"),
        )
        for callee_name, kind, value in cases:
            failure = ValueError("callee failed")
            with (
                self.subTest(callee=callee_name, kind=kind),
                mock.patch.object(indicators, callee_name, side_effect=failure),
                self.assertRaisesRegex(IndicatorFormatError, r"cannot split.*callee failed") as raised,
            ):
                indicators.split_host_and_port(kind, value)
            self.assertIs(raised.exception.__cause__, failure)

    def test_raises_format_error_when_a_called_function_fails_unexpectedly(self) -> None:
        cases = (
            ("urlsplit", NetworkObservableKind.URL, "http://a.com"),
            ("urlsplit", NetworkObservableKind.URL_PATTERN, "http://a.com"),
            ("ip_address", NetworkObservableKind.IP_ADDRESS, "1.2.3.4"),
        )
        for callee_name, kind, value in cases:
            with (
                self.subTest(callee=callee_name, kind=kind),
                mock.patch.object(indicators, callee_name, side_effect=UNEXPECTED_FAILURE),
                self.assertRaisesRegex(IndicatorFormatError, r"unexpected failure.*callee crashed") as raised,
            ):
                indicators.split_host_and_port(kind, value)
            self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_the_host_and_port_for_each_kind(self) -> None:
        cases = (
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
        )
        for kind, value, expected in cases:
            with self.subTest(kind=kind, value=value):
                self.assertEqual(indicators.split_host_and_port(kind, value), expected)

    def test_returns_the_host_when_the_value_is_very_long(self) -> None:
        self.assertEqual(
            indicators.split_host_and_port(NetworkObservableKind.URL, f"http://{HOSTILE_LONG_LABEL}.com/x"),
            (f"{HOSTILE_LONG_LABEL}.com", None),
        )


class ParseNetworkObservableTest(unittest.TestCase):
    VALID_CELLS = (
        "ADMOYU",
        "URL",
        "hxxps://api[.]dgjm[.]online/lib?pageNumber=1&pageSize=10000&status=1",
        "Plugin listing endpoint",
    )

    def test_rejects_cells_that_are_not_a_tuple(self) -> None:
        for cells in NON_TUPLE_VALUES:
            with self.subTest(cells=cells), self.assertRaisesRegex(TypeError, r"cells must be a tuple, got"):
                indicators.parse_network_observable(cells)

    def test_rejects_cells_with_a_non_string_item(self) -> None:
        for index in range(len(self.VALID_CELLS)):
            for item in (None, 123, b"bytes"):
                cells: Any = self.VALID_CELLS[:index] + (item,) + self.VALID_CELLS[index + 1 :]
                with (
                    self.subTest(index=index, item=item),
                    self.assertRaisesRegex(TypeError, rf"cells\[{index}\] must be a str, got"),
                ):
                    indicators.parse_network_observable(cells)

    def test_rejects_cells_of_the_wrong_length(self) -> None:
        for cells in ((), self.VALID_CELLS[:3], self.VALID_CELLS + ("extra",)):
            with (
                self.subTest(cells=cells),
                self.assertRaisesRegex(ValueError, r"cells must have exactly 4 items, got"),
            ):
                indicators.parse_network_observable(cells)

    def test_raises_format_error_when_the_ioc_is_empty(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"ADMOYU.*IOC must not be empty"):
            indicators.parse_network_observable(("ADMOYU", "URL", "", "context"))

    def test_raises_format_error_when_the_type_is_unknown(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"ADMOYU.*unknown network observable type 'Email'"):
            indicators.parse_network_observable(("ADMOYU", "Email", "a[.]com", "context"))

    def test_raises_format_error_when_the_ioc_has_no_host(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"ADMOYU.*empty host"):
            indicators.parse_network_observable(("ADMOYU", "URL", "not-a-url", "context"))

    def test_raises_format_error_when_the_port_is_out_of_range(self) -> None:
        for ioc in ("a[.]com:0", "a[.]com:65536", "a[.]com:http"):
            with (
                self.subTest(ioc=ioc),
                self.assertRaisesRegex(IndicatorFormatError, r"ADMOYU.*port.*between 1 and 65535"),
            ):
                indicators.parse_network_observable(("ADMOYU", "Host:port", ioc, "context"))

    def test_raises_format_error_when_a_called_function_raises_format_error(self) -> None:
        for callee_name in ("classify_network_observable_kind", "refang_indicator", "split_host_and_port"):
            failure = IndicatorFormatError("callee failed")
            with (
                self.subTest(callee=callee_name),
                mock.patch.object(indicators, callee_name, side_effect=failure),
                self.assertRaisesRegex(IndicatorFormatError, r"ADMOYU.*callee failed") as raised,
            ):
                indicators.parse_network_observable(self.VALID_CELLS)
            self.assertIs(raised.exception.__cause__, failure)

    def test_raises_format_error_when_a_called_function_fails_unexpectedly(self) -> None:
        for callee_name in ("classify_network_observable_kind", "refang_indicator", "split_host_and_port"):
            with (
                self.subTest(callee=callee_name),
                mock.patch.object(indicators, callee_name, side_effect=UNEXPECTED_FAILURE),
                self.assertRaisesRegex(IndicatorFormatError, r"unexpected failure.*ADMOYU.*callee crashed") as raised,
            ):
                indicators.parse_network_observable(self.VALID_CELLS)
            self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_the_network_observable_for_each_type(self) -> None:
        cases = (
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
                self.VALID_CELLS,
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
        )
        for cells, expected in cases:
            with self.subTest(type=cells[1]):
                self.assertEqual(indicators.parse_network_observable(cells), expected)


class ValidateSha256HexTest(unittest.TestCase):
    def test_rejects_value_that_is_not_a_string(self) -> None:
        for value in NON_STRING_VALUES:
            with self.subTest(value=value), self.assertRaisesRegex(TypeError, r"value must be a str, got"):
                indicators.validate_sha256_hex(value, "context")

    def test_rejects_context_that_is_not_a_string(self) -> None:
        for context in NON_STRING_VALUES:
            with self.subTest(context=context), self.assertRaisesRegex(TypeError, r"context must be a str, got"):
                indicators.validate_sha256_hex(SHA_A, context)

    def test_rejects_empty_context(self) -> None:
        with self.assertRaisesRegex(ValueError, r"context must not be empty"):
            indicators.validate_sha256_hex(SHA_A, "")

    def test_rejects_empty_value(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"my context.*64 lowercase hexadecimal.*''"):
            indicators.validate_sha256_hex("", "my context")

    def test_raises_format_error_when_value_is_malformed(self) -> None:
        malformed_values = {
            "too short": "a" * 63,
            "too long": "a" * 65,
            "uppercase": "A" * 64,
            "mixed case": "a" * 63 + "F",
            "not hexadecimal": "g" * 64,
            "trailing newline": SHA_A + "\n",
            "leading space": " " + "a" * 63,
            "non-ascii digits": "٠" * 64,
            "prefixed": "0x" + "a" * 62,
        }
        for description, value in malformed_values.items():
            with (
                self.subTest(description=description),
                self.assertRaisesRegex(IndicatorFormatError, r"SHA-256 of the thing.*64 lowercase hexadecimal"),
            ):
                indicators.validate_sha256_hex(value, "SHA-256 of the thing")

    def test_returns_the_value_when_it_is_64_lowercase_hex_characters(self) -> None:
        for value in (SHA_A, "0123456789abcdef" * 4, "0" * 64):
            with self.subTest(value=value):
                self.assertEqual(indicators.validate_sha256_hex(value, "context"), value)


class ClassifyCertificateRoleTest(unittest.TestCase):
    def test_rejects_role_that_is_not_a_string(self) -> None:
        for role in NON_STRING_VALUES:
            with self.subTest(role=role), self.assertRaisesRegex(TypeError, r"role must be a str, got"):
                indicators.classify_certificate_role(role)

    def test_rejects_empty_role(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"unknown certificate role ''"):
            indicators.classify_certificate_role("")

    def test_raises_format_error_when_role_is_unknown(self) -> None:
        for role in ("Unknown role", "nexus apk signer", " OTA ZIP cert", "Backup router TLS ", "Yoka"):
            with (
                self.subTest(role=role),
                self.assertRaisesRegex(IndicatorFormatError, r"unknown certificate role .*Backup router TLS"),
            ):
                indicators.classify_certificate_role(role)

    def test_returns_the_target_for_each_known_role(self) -> None:
        expected_targets = {
            "Backup router TLS": CertificateTarget.SERVER_TLS,
            "Nexus APK signer": CertificateTarget.APK_SIGNER,
            "Yoka app signer": CertificateTarget.APK_SIGNER,
            "OTA ZIP cert": CertificateTarget.OTA,
        }
        for role, expected_target in expected_targets.items():
            with self.subTest(role=role):
                self.assertIs(indicators.classify_certificate_role(role), expected_target)


class ParseSdkIdentifierTest(unittest.TestCase):
    def test_rejects_cells_that_are_not_a_tuple(self) -> None:
        for cells in NON_TUPLE_VALUES:
            with self.subTest(cells=cells), self.assertRaisesRegex(TypeError, r"cells must be a tuple, got"):
                indicators.parse_sdk_identifier(cells)

    def test_rejects_cells_with_a_non_string_item(self) -> None:
        for item in NON_STRING_VALUES:
            with self.subTest(item=item), self.assertRaisesRegex(TypeError, r"cells\[1\] must be a str, got"):
                indicators.parse_sdk_identifier(("GetGrass", item))

    def test_rejects_cells_of_the_wrong_length(self) -> None:
        for cells in ((), ("GetGrass",), ("GetGrass", "id", "extra")):
            with self.subTest(cells=cells), self.assertRaisesRegex(ValueError, r"cells must have exactly 2 items, got"):
                indicators.parse_sdk_identifier(cells)

    def test_rejects_empty_identifier(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"identifier.*GetGrass.*must not be empty"):
            indicators.parse_sdk_identifier(("GetGrass", ""))

    def test_raises_format_error_when_identifier_is_not_ascii(self) -> None:
        for identifier in ("café", "٠١", "id-–-dash"):
            with (
                self.subTest(identifier=identifier),
                self.assertRaisesRegex(IndicatorFormatError, r"identifier.*GetGrass.*must be ASCII"),
            ):
                indicators.parse_sdk_identifier(("GetGrass", identifier))

    def test_returns_the_sdk_identifier(self) -> None:
        self.assertEqual(
            indicators.parse_sdk_identifier(("Appsalt / Honeygain", "16418038f955f2a1c8d99d6d2efbf81b")),
            SdkIdentifier(sdk="Appsalt / Honeygain", identifier="16418038f955f2a1c8d99d6d2efbf81b"),
        )


class ParseCertificateFingerprintTest(unittest.TestCase):
    VALID_CELLS = ("Nexus APK signer", "SHA256", SHA_A, "VS development certificate")

    def test_rejects_cells_that_are_not_a_tuple(self) -> None:
        for cells in NON_TUPLE_VALUES:
            with self.subTest(cells=cells), self.assertRaisesRegex(TypeError, r"cells must be a tuple, got"):
                indicators.parse_certificate_fingerprint(cells)

    def test_rejects_cells_with_a_non_string_item(self) -> None:
        for index in range(len(self.VALID_CELLS)):
            for item in (None, 123, b"bytes"):
                cells: Any = self.VALID_CELLS[:index] + (item,) + self.VALID_CELLS[index + 1 :]
                with (
                    self.subTest(index=index, item=item),
                    self.assertRaisesRegex(TypeError, rf"cells\[{index}\] must be a str, got"),
                ):
                    indicators.parse_certificate_fingerprint(cells)

    def test_rejects_cells_of_the_wrong_length(self) -> None:
        for cells in ((), self.VALID_CELLS[:3], self.VALID_CELLS + ("extra",)):
            with (
                self.subTest(cells=cells),
                self.assertRaisesRegex(ValueError, r"cells must have exactly 4 items, got"),
            ):
                indicators.parse_certificate_fingerprint(cells)

    def test_raises_format_error_when_type_is_not_sha256(self) -> None:
        for fingerprint_type in ("SHA1", "sha256", "SHA-256", ""):
            cells = (self.VALID_CELLS[0], fingerprint_type, SHA_A, "context")
            with (
                self.subTest(fingerprint_type=fingerprint_type),
                self.assertRaisesRegex(IndicatorFormatError, r"type must be 'SHA256'.*Nexus APK signer"),
            ):
                indicators.parse_certificate_fingerprint(cells)

    def test_raises_format_error_when_role_is_unknown(self) -> None:
        cells = ("Brand new role", "SHA256", SHA_A, "context")
        with self.assertRaisesRegex(IndicatorFormatError, r"Brand new role"):
            indicators.parse_certificate_fingerprint(cells)

    def test_raises_format_error_when_fingerprint_is_malformed(self) -> None:
        cells = ("OTA ZIP cert", "SHA256", "A" * 64, "context")
        with self.assertRaisesRegex(IndicatorFormatError, r"OTA ZIP cert.*64 lowercase hexadecimal"):
            indicators.parse_certificate_fingerprint(cells)

    def test_raises_format_error_when_a_called_function_raises_format_error(self) -> None:
        for callee_name in ("classify_certificate_role", "validate_sha256_hex"):
            failure = IndicatorFormatError("callee failed")
            with (
                self.subTest(callee=callee_name),
                mock.patch.object(indicators, callee_name, side_effect=failure),
                self.assertRaisesRegex(IndicatorFormatError, r"Nexus APK signer.*callee failed") as raised,
            ):
                indicators.parse_certificate_fingerprint(self.VALID_CELLS)
            self.assertIs(raised.exception.__cause__, failure)

    def test_raises_format_error_when_a_called_function_fails_unexpectedly(self) -> None:
        for callee_name in ("classify_certificate_role", "validate_sha256_hex"):
            with (
                self.subTest(callee=callee_name),
                mock.patch.object(indicators, callee_name, side_effect=UNEXPECTED_FAILURE),
                self.assertRaisesRegex(
                    IndicatorFormatError, r"unexpected failure.*Nexus APK signer.*callee crashed"
                ) as raised,
            ):
                indicators.parse_certificate_fingerprint(self.VALID_CELLS)
            self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_the_certificate_fingerprint_with_its_target(self) -> None:
        expected_targets = {
            "Backup router TLS": CertificateTarget.SERVER_TLS,
            "Nexus APK signer": CertificateTarget.APK_SIGNER,
            "Yoka app signer": CertificateTarget.APK_SIGNER,
            "OTA ZIP cert": CertificateTarget.OTA,
        }
        for role, expected_target in expected_targets.items():
            with self.subTest(role=role):
                self.assertEqual(
                    indicators.parse_certificate_fingerprint((role, "SHA256", SHA_A, "some context")),
                    CertificateFingerprint(role=role, target=expected_target, sha256=SHA_A, context="some context"),
                )


class ParseFileObservableTest(unittest.TestCase):
    VALID_CELLS = ("com.abc.nexus", "1.4.6", "2025-03-12", SHA_A, "Nexus host.")

    def test_rejects_cells_that_are_not_a_tuple(self) -> None:
        for cells in NON_TUPLE_VALUES:
            with self.subTest(cells=cells), self.assertRaisesRegex(TypeError, r"cells must be a tuple, got"):
                indicators.parse_file_observable(cells)

    def test_rejects_cells_with_a_non_string_item(self) -> None:
        for index in range(len(self.VALID_CELLS)):
            for item in (None, 123, b"bytes"):
                cells: Any = self.VALID_CELLS[:index] + (item,) + self.VALID_CELLS[index + 1 :]
                with (
                    self.subTest(index=index, item=item),
                    self.assertRaisesRegex(TypeError, rf"cells\[{index}\] must be a str, got"),
                ):
                    indicators.parse_file_observable(cells)

    def test_rejects_cells_of_the_wrong_length(self) -> None:
        for cells in ((), self.VALID_CELLS[:4], self.VALID_CELLS + ("extra",)):
            with (
                self.subTest(cells=cells),
                self.assertRaisesRegex(ValueError, r"cells must have exactly 5 items, got"),
            ):
                indicators.parse_file_observable(cells)

    def test_raises_format_error_when_sha256_is_malformed(self) -> None:
        for sha256 in ("", "a" * 63, "A" * 64, "z" * 64):
            cells = self.VALID_CELLS[:3] + (sha256, "Nexus host.")
            with (
                self.subTest(sha256=sha256),
                self.assertRaisesRegex(IndicatorFormatError, r"com\.abc\.nexus.*64 lowercase hexadecimal"),
            ):
                indicators.parse_file_observable(cells)

    def test_raises_format_error_when_validate_sha256_hex_raises_format_error(self) -> None:
        failure = IndicatorFormatError("callee failed")
        with (
            mock.patch.object(indicators, "validate_sha256_hex", side_effect=failure),
            self.assertRaisesRegex(IndicatorFormatError, r"com\.abc\.nexus.*callee failed") as raised,
        ):
            indicators.parse_file_observable(self.VALID_CELLS)
        self.assertIs(raised.exception.__cause__, failure)

    def test_raises_format_error_when_validate_sha256_hex_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(indicators, "validate_sha256_hex", side_effect=UNEXPECTED_FAILURE),
            self.assertRaisesRegex(
                IndicatorFormatError, r"unexpected failure.*com\.abc\.nexus.*callee crashed"
            ) as raised,
        ):
            indicators.parse_file_observable(self.VALID_CELLS)
        self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_the_file_observable(self) -> None:
        self.assertEqual(
            indicators.parse_file_observable(self.VALID_CELLS),
            FileObservable(
                filename="com.abc.nexus",
                version="1.4.6",
                first_seen="2025-03-12",
                sha256=SHA_A,
                description="Nexus host.",
            ),
        )

    def test_returns_placeholder_values_unchanged(self) -> None:
        observable = indicators.parse_file_observable(("airship", "N/A", "N/A", SHA_B, "Agent."))
        self.assertEqual((observable.version, observable.first_seen), ("N/A", "N/A"))


class SelectPackageNamesTest(unittest.TestCase):
    @staticmethod
    def build_observable(filename: Any) -> FileObservable:
        return FileObservable(filename=filename, version="v", first_seen="d", sha256=SHA_A, description="x")

    def test_rejects_observables_that_are_not_a_tuple(self) -> None:
        not_tuples: tuple[Any, ...] = (None, 123, "string", [FileObservable("a.b", "v", "d", SHA_A, "x")], frozenset())
        for observables in not_tuples:
            with (
                self.subTest(observables=observables),
                self.assertRaisesRegex(TypeError, r"observables must be a tuple, got"),
            ):
                indicators.select_package_names(observables)

    def test_rejects_observables_with_an_item_that_is_not_a_file_observable(self) -> None:
        wrong_items: tuple[Any, ...] = ("com.abc.nexus", None, 123, SdkIdentifier("s", "i"))
        for item in wrong_items:
            with (
                self.subTest(item=item),
                self.assertRaisesRegex(TypeError, r"observables\[1\] must be a FileObservable, got"),
            ):
                indicators.select_package_names((self.build_observable("com.abc.nexus"), item))

    def test_raises_type_error_when_an_observable_filename_is_not_a_string(self) -> None:
        for filename in (None, 123, b"com.abc.nexus"):
            with (
                self.subTest(filename=filename),
                self.assertRaisesRegex(TypeError, r"observables\[0\]\.filename must be a str, got"),
            ):
                indicators.select_package_names((self.build_observable(filename),))

    def test_returns_an_empty_set_for_no_observables(self) -> None:
        self.assertEqual(indicators.select_package_names(()), frozenset())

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
        self.assertEqual(selected, frozenset({"com.abc.nexus", "x.cpe", "com.oemservice", "a_b.c1_d.e2"}))

    def test_returns_a_frozenset(self) -> None:
        self.assertIsInstance(indicators.select_package_names((self.build_observable("x.cpe"),)), frozenset)


class ExtractMarkdownTableTest(unittest.TestCase):
    def test_rejects_markdown_text_that_is_not_a_string(self) -> None:
        for markdown_text in NON_STRING_VALUES:
            with (
                self.subTest(markdown_text=markdown_text),
                self.assertRaisesRegex(TypeError, r"markdown_text must be a str, got"),
            ):
                indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_rejects_empty_markdown_text(self) -> None:
        with self.assertRaisesRegex(ValueError, r"markdown_text must not be empty"):
            indicators.extract_markdown_table("", "Things", TABLE_COLUMNS)

    def test_rejects_heading_that_is_not_a_string(self) -> None:
        for heading in NON_STRING_VALUES:
            with self.subTest(heading=heading), self.assertRaisesRegex(TypeError, r"heading must be a str, got"):
                indicators.extract_markdown_table(TABLE_MARKDOWN, heading, TABLE_COLUMNS)

    def test_rejects_empty_heading(self) -> None:
        with self.assertRaisesRegex(ValueError, r"heading must not be empty"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, "", TABLE_COLUMNS)

    def test_rejects_expected_columns_that_are_not_a_tuple(self) -> None:
        for expected_columns in NON_TUPLE_VALUES:
            with (
                self.subTest(expected_columns=expected_columns),
                self.assertRaisesRegex(TypeError, r"expected_columns must be a tuple, got"),
            ):
                indicators.extract_markdown_table(TABLE_MARKDOWN, "Things", expected_columns)

    def test_rejects_empty_expected_columns(self) -> None:
        with self.assertRaisesRegex(ValueError, r"expected_columns must not be empty"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, "Things", ())

    def test_rejects_expected_columns_with_a_non_string_item(self) -> None:
        for item in NON_STRING_VALUES:
            with (
                self.subTest(item=item),
                self.assertRaisesRegex(TypeError, r"expected_columns\[1\] must be a str, got"),
            ):
                indicators.extract_markdown_table(TABLE_MARKDOWN, "Things", ("Name", item))

    def test_raises_format_error_when_heading_is_missing(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"heading '## Missing' not found"):
            indicators.extract_markdown_table(TABLE_MARKDOWN, "Missing", TABLE_COLUMNS)

    def test_raises_format_error_when_heading_is_not_level_two(self) -> None:
        for line in ("# Things", "### Things", "Things", "## Things and more", "##Things"):
            markdown_text = f"{line}\n\n| Name | Value |\n| --- | --- |\n| a | 1 |\n"
            with (
                self.subTest(line=line),
                self.assertRaisesRegex(IndicatorFormatError, r"heading '## Things' not found"),
            ):
                indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_heading_appears_more_than_once(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"heading '## Things' appears 2 times"):
            indicators.extract_markdown_table(TABLE_MARKDOWN + "\n## Things\n", "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_another_heading_follows_before_any_table(self) -> None:
        markdown_text = "## Things\n\nJust prose.\n\n## After\n\n| Name | Value |\n| --- | --- |\n| z | 9 |\n"
        with self.assertRaisesRegex(IndicatorFormatError, r"no table under heading '## Things'"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_text_ends_before_any_table(self) -> None:
        with self.assertRaisesRegex(IndicatorFormatError, r"no table under heading '## Things'"):
            indicators.extract_markdown_table("## Things\n\nJust prose.\n", "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_header_differs_from_expected_columns(self) -> None:
        headers = {
            "renamed column": "| Name | Amount |",
            "reordered columns": "| Value | Name |",
            "extra column": "| Name | Value | Extra |",
            "missing column": "| Name |",
            "different case": "| name | value |",
        }
        for description, header in headers.items():
            markdown_text = f"## Things\n\n{header}\n| --- | --- |\n| a | 1 |\n"
            with (
                self.subTest(description=description),
                self.assertRaisesRegex(IndicatorFormatError, r"header row.*does not match expected columns"),
            ):
                indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_separator_row_is_missing(self) -> None:
        texts = {
            "data row follows header": "## Things\n\n| Name | Value |\n| a | 1 |\n",
            "text ends after header": "## Things\n\n| Name | Value |\n",
            "blank line follows header": "## Things\n\n| Name | Value |\n\n| --- | --- |\n| a | 1 |\n",
        }
        for description, markdown_text in texts.items():
            with (
                self.subTest(description=description),
                self.assertRaisesRegex(IndicatorFormatError, r"separator row.*missing"),
            ):
                indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_separator_row_has_the_wrong_number_of_cells(self) -> None:
        for separator in ("| --- |", "| --- | --- | --- |"):
            markdown_text = f"## Things\n\n| Name | Value |\n{separator}\n| a | 1 |\n"
            with (
                self.subTest(separator=separator),
                self.assertRaisesRegex(IndicatorFormatError, r"separator row.*missing"),
            ):
                indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_a_row_has_the_wrong_number_of_cells(self) -> None:
        rows = {"too few": "| a |", "too many": "| a | 1 | extra |", "empty": "||"}
        for description, row in rows.items():
            markdown_text = f"## Things\n\n| Name | Value |\n| --- | --- |\n| a | 1 |\n{row}\n"
            with (
                self.subTest(description=description),
                self.assertRaisesRegex(IndicatorFormatError, r"data row 2.*expected 2 cells"),
            ):
                indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_a_row_has_an_escaped_pipe(self) -> None:
        markdown_text = "## Things\n\n| Name | Value |\n| --- | --- |\n| a \\| b | 1 |\n"
        with self.assertRaisesRegex(IndicatorFormatError, r"data row 1.*expected 2 cells"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_a_row_lacks_the_closing_pipe(self) -> None:
        markdown_text = "## Things\n\n| Name | Value |\n| --- | --- |\n| a | 1\n"
        with self.assertRaisesRegex(IndicatorFormatError, r"does not end with '\|'"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_raises_format_error_when_table_has_no_data_rows(self) -> None:
        markdown_text = "## Things\n\n| Name | Value |\n| --- | --- |\n\n## After\n"
        with self.assertRaisesRegex(IndicatorFormatError, r"no data rows"):
            indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS)

    def test_returns_the_data_rows_under_the_heading(self) -> None:
        self.assertEqual(
            indicators.extract_markdown_table(TABLE_MARKDOWN, "Things", TABLE_COLUMNS),
            [("a", "1"), ("b", "2")],
        )

    def test_returns_the_rows_of_a_later_table_under_its_own_heading(self) -> None:
        self.assertEqual(indicators.extract_markdown_table(TABLE_MARKDOWN, "After", TABLE_COLUMNS), [("z", "9")])

    def test_returns_rows_when_the_table_ends_the_text_without_a_newline(self) -> None:
        self.assertEqual(
            indicators.extract_markdown_table(TABLE_MARKDOWN.rstrip("\n"), "After", TABLE_COLUMNS),
            [("z", "9")],
        )

    def test_returns_rows_for_windows_line_endings(self) -> None:
        self.assertEqual(
            indicators.extract_markdown_table(TABLE_MARKDOWN.replace("\n", "\r\n"), "Things", TABLE_COLUMNS),
            [("a", "1"), ("b", "2")],
        )

    def test_returns_rows_when_the_separator_uses_alignment_colons(self) -> None:
        markdown_text = "## Things\n\n| Name | Value |\n| :--- | ---: |\n| a | 1 |\n"
        self.assertEqual(indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS), [("a", "1")])

    def test_returns_stripped_cells_and_keeps_empty_cells(self) -> None:
        markdown_text = "## Things   \n\n|Name|  Value  |\n|---|---|\n|  a  ||\n"
        self.assertEqual(indicators.extract_markdown_table(markdown_text, "Things", TABLE_COLUMNS), [("a", "")])

    def test_returns_rows_when_a_single_column_is_expected(self) -> None:
        markdown_text = "## Things\n\n| Name |\n| --- |\n| a |\n"
        self.assertEqual(indicators.extract_markdown_table(markdown_text, "Things", ("Name",)), [("a",)])


class ParseIndicatorsTest(unittest.TestCase):
    def test_rejects_markdown_text_that_is_not_a_string(self) -> None:
        for markdown_text in NON_STRING_VALUES:
            with (
                self.subTest(markdown_text=markdown_text),
                self.assertRaisesRegex(TypeError, r"markdown_text must be a str, got"),
            ):
                indicators.parse_indicators(markdown_text)

    def test_rejects_empty_or_blank_markdown_text(self) -> None:
        for markdown_text in ("", "   ", "\n\n", "\t \r\n"):
            with (
                self.subTest(markdown_text=markdown_text),
                self.assertRaisesRegex(ValueError, r"indicator file is empty"),
            ):
                indicators.parse_indicators(markdown_text)

    def test_raises_format_error_when_the_markdown_text_is_empty_or_blank(self) -> None:
        for markdown_text in ("", "   ", "\n\n", "\t \r\n"):
            with (
                self.subTest(markdown_text=markdown_text),
                self.assertRaisesRegex(IndicatorFormatError, r"indicator file is empty"),
            ):
                indicators.parse_indicators(markdown_text)

    def test_raises_format_error_when_a_table_is_missing(self) -> None:
        for heading in ("File Observables", "Certificate Fingerprints", "Network Observables", "SDK Identifiers"):
            with (
                self.subTest(heading=heading),
                self.assertRaisesRegex(IndicatorFormatError, rf"cannot parse indicators.*'## {heading}' not found"),
            ):
                indicators.parse_indicators(VALID_MARKDOWN.replace(f"## {heading}", "## Renamed"))

    def test_raises_format_error_when_a_row_is_malformed(self) -> None:
        malformed_texts = {
            "file observable hash": VALID_MARKDOWN.replace(SHA_A, "A" * 64),
            "certificate role": VALID_MARKDOWN.replace("Nexus APK signer", "Mystery signer"),
            "certificate type": VALID_MARKDOWN.replace("| SHA256 |", "| SHA1 |"),
            "sdk identifier": VALID_MARKDOWN.replace("011655a0-5d06-4b43-8cc3-0dd659406a18", "café"),
            "network observable type": VALID_MARKDOWN.replace("| Domain |", "| Mystery |"),
            "network observable port": VALID_MARKDOWN.replace(":22345", ":70000"),
            "network observable header": VALID_MARKDOWN.replace("| Artifact / Component |", "| Component |"),
        }
        for description, markdown_text in malformed_texts.items():
            with (
                self.subTest(description=description),
                self.assertRaisesRegex(IndicatorFormatError, r"cannot parse indicators"),
            ):
                indicators.parse_indicators(markdown_text)

    def test_raises_format_error_when_file_observables_share_a_sha256(self) -> None:
        with self.assertRaisesRegex(
            IndicatorFormatError,
            rf"duplicate SHA-256 {SHA_A}.*'com\.abc\.nexus'.*'libbase\.so'",
        ):
            indicators.parse_indicators(VALID_MARKDOWN.replace(SHA_B, SHA_A))

    def test_raises_format_error_when_a_called_function_raises_format_error(self) -> None:
        callee_names = (
            "extract_markdown_table",
            "parse_file_observable",
            "parse_certificate_fingerprint",
            "parse_network_observable",
            "parse_sdk_identifier",
            "select_package_names",
        )
        for callee_name in callee_names:
            failure = IndicatorFormatError("callee failed")
            with (
                self.subTest(callee=callee_name),
                mock.patch.object(indicators, callee_name, side_effect=failure),
                self.assertRaisesRegex(IndicatorFormatError, r"cannot parse indicators.*callee failed") as raised,
            ):
                indicators.parse_indicators(VALID_MARKDOWN)
            self.assertIs(raised.exception.__cause__, failure)

    def test_raises_format_error_when_a_called_function_fails_unexpectedly(self) -> None:
        callee_names = (
            "extract_markdown_table",
            "parse_file_observable",
            "parse_certificate_fingerprint",
            "parse_network_observable",
            "parse_sdk_identifier",
            "select_package_names",
        )
        for callee_name in callee_names:
            with (
                self.subTest(callee=callee_name),
                mock.patch.object(indicators, callee_name, side_effect=UNEXPECTED_FAILURE),
                self.assertRaisesRegex(IndicatorFormatError, r"unexpected failure.*callee crashed") as raised,
            ):
                indicators.parse_indicators(VALID_MARKDOWN)
            self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_the_parsed_indicators_in_document_order(self) -> None:
        self.assertEqual(
            indicators.parse_indicators(VALID_MARKDOWN),
            Indicators(
                file_observables=(
                    FileObservable("com.abc.nexus", "1.4.6", "2025-03-12", SHA_A, "Nexus host."),
                    FileObservable("libbase.so", "N/A", "N/A", SHA_B, "Native library."),
                ),
                certificate_fingerprints=(
                    CertificateFingerprint(
                        "Nexus APK signer", CertificateTarget.APK_SIGNER, SHA_C, "VS development certificate"
                    ),
                    CertificateFingerprint(
                        "Backup router TLS", CertificateTarget.SERVER_TLS, SHA_D, "Router certificate"
                    ),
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
            ),
        )

    def test_returns_tuples_and_a_frozenset(self) -> None:
        parsed = indicators.parse_indicators(VALID_MARKDOWN)
        self.assertIsInstance(parsed.file_observables, tuple)
        self.assertIsInstance(parsed.certificate_fingerprints, tuple)
        self.assertIsInstance(parsed.sdk_identifiers, tuple)
        self.assertIsInstance(parsed.package_names, frozenset)
        self.assertIsInstance(parsed.network_observables, tuple)

    def test_returns_indicators_when_certificate_and_file_hashes_coincide(self) -> None:
        parsed = indicators.parse_indicators(VALID_MARKDOWN.replace(SHA_C, SHA_A))
        self.assertEqual(parsed.certificate_fingerprints[0].sha256, SHA_A)


class LoadIndicatorsTest(unittest.TestCase):
    def test_rejects_arguments(self) -> None:
        unexpected_arguments: list[Any] = ["unexpected"]
        with self.assertRaises(TypeError):
            indicators.load_indicators(*unexpected_arguments)

    def test_raises_format_error_when_the_data_file_cannot_be_read(self) -> None:
        failures = (
            OSError("disk on fire"),
            FileNotFoundError("gone"),
            UnicodeDecodeError("utf-8", b"\xff", 0, 1, "invalid start byte"),
        )
        for failure in failures:
            with (
                self.subTest(failure=failure),
                mock.patch.object(indicators, "files") as mocked_files,
            ):
                mocked_files.return_value.joinpath.return_value.read_text.side_effect = failure
                with self.assertRaisesRegex(IndicatorFormatError, r"cannot read.*synthient_readme\.md") as raised:
                    indicators.load_indicators()
                self.assertIs(raised.exception.__cause__, failure)

    def test_raises_format_error_when_locating_the_data_file_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(indicators, "files", side_effect=UNEXPECTED_FAILURE),
            self.assertRaisesRegex(IndicatorFormatError, r"unexpected failure.*callee crashed") as raised,
        ):
            indicators.load_indicators()
        self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_raises_format_error_when_the_data_file_is_blank(self) -> None:
        for blank_text in ("", "  \n\t\n"):
            with self.subTest(blank_text=blank_text), mock.patch.object(indicators, "files") as mocked_files:
                mocked_files.return_value.joinpath.return_value.read_text.return_value = blank_text
                with self.assertRaisesRegex(
                    IndicatorFormatError, r"synthient_readme\.md.*is invalid.*indicator file is empty"
                ) as raised:
                    indicators.load_indicators()
                self.assertNotIn("unexpected failure", str(raised.exception))

    def test_raises_format_error_when_parse_indicators_raises_format_error(self) -> None:
        failure = IndicatorFormatError("callee failed")
        with (
            mock.patch.object(indicators, "parse_indicators", side_effect=failure),
            self.assertRaisesRegex(IndicatorFormatError, r"synthient_readme\.md.*callee failed") as raised,
        ):
            indicators.load_indicators()
        self.assertIs(raised.exception.__cause__, failure)

    def test_raises_format_error_when_parse_indicators_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(indicators, "parse_indicators", side_effect=UNEXPECTED_FAILURE),
            self.assertRaisesRegex(IndicatorFormatError, r"unexpected failure.*callee crashed") as raised,
        ):
            indicators.load_indicators()
        self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_the_result_of_parsing_the_text_read_from_the_data_file(self) -> None:
        with mock.patch.object(indicators, "files") as mocked_files:
            mocked_files.return_value.joinpath.return_value.read_text.return_value = VALID_MARKDOWN
            loaded = indicators.load_indicators()
        self.assertEqual(loaded, indicators.parse_indicators(VALID_MARKDOWN))

    def test_returns_the_real_published_indicators(self) -> None:
        loaded = indicators.load_indicators()
        targets = [fingerprint.target for fingerprint in loaded.certificate_fingerprints]
        self.assertEqual(len(loaded.file_observables), 179)
        self.assertEqual(len(loaded.certificate_fingerprints), 5)
        self.assertEqual(targets.count(CertificateTarget.SERVER_TLS), 2)
        self.assertEqual(targets.count(CertificateTarget.APK_SIGNER), 2)
        self.assertEqual(targets.count(CertificateTarget.OTA), 1)
        self.assertEqual(len(loaded.sdk_identifiers), 4)
        self.assertEqual(loaded.package_names, frozenset({"com.abc.nexus", "x.cpe", "com.oemservice"}))

    def test_returns_the_real_published_network_observables(self) -> None:
        observables = indicators.load_indicators().network_observables
        kinds = [observable.kind for observable in observables]
        self.assertEqual(len(observables), 133)
        self.assertEqual(kinds.count(NetworkObservableKind.DOMAIN), 40)
        self.assertEqual(kinds.count(NetworkObservableKind.HOST_PORT), 17)
        self.assertEqual(kinds.count(NetworkObservableKind.IP_ADDRESS), 6)
        self.assertEqual(kinds.count(NetworkObservableKind.URL), 69)
        self.assertEqual(kinds.count(NetworkObservableKind.URL_PATTERN), 1)
        self.assertTrue(all(observable.host for observable in observables))

        host_and_port_by_value = {observable.value: (observable.host, observable.port) for observable in observables}
        expected_host_and_port_by_value = {
            "gitlab.paigod.work": ("gitlab.paigod.work", None),
            "121.4.8.146:22345": ("121.4.8.146", 22345),
            "newstun.linkfog.cn:3478": ("newstun.linkfog.cn", 3478),
            "219.134.163.210": ("219.134.163.210", None),
            "https://ott.szbboys.com": ("ott.szbboys.com", None),
            "http://img.amhib.com/imp.php": ("img.amhib.com", None),
            "https://api.dgjm.online/lib?pageNumber=1&pageSize=10000&status=1": ("api.dgjm.online", None),
            "http://ott.szbboys.com:8000": ("ott.szbboys.com", 8000),
            "http://ota{ver}{model}.szbboys.com/otaupgrade/update": ("szbboys.com", None),
        }
        for value, expected in expected_host_and_port_by_value.items():
            with self.subTest(value=value):
                self.assertEqual(host_and_port_by_value[value], expected)


if __name__ == "__main__":
    unittest.main()
