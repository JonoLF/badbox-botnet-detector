import dataclasses
import os
import tempfile
import unittest
from pathlib import Path
from typing import Any
from unittest import mock

from videostrong_botnet_detector import network
from videostrong_botnet_detector.indicators import NetworkObservable, NetworkObservableKind, load_indicators
from videostrong_botnet_detector.network import (
    SHARED_HOSTS,
    NetworkCaptureError,
    NetworkMatch,
    NetworkObservation,
    ObservationKind,
)

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "tcpdump_capture_sample.txt"

NON_STRING_VALUES: tuple[Any, ...] = (None, 123, 1.5, True, b"bytes", ["list"], ("tuple",), {"key": "value"}, object())
NON_TUPLE_VALUES: tuple[Any, ...] = (None, 123, True, "string", ["a", "b"], {"a"}, b"bytes", {"key": "value"})
NON_PATH_VALUES: tuple[Any, ...] = (None, 123, True, "capture.txt", b"capture.txt", ["capture.txt"], object())
UNEXPECTED_FAILURE = RuntimeError("callee crashed")

TIMESTAMP = "2026-11-15 17:15:39.007901"
BOX_ADDRESS = "192.168.77.14"
DHCP_REQUEST_LINE = (
    f"{TIMESTAMP} IP 0.0.0.0.68 > 255.255.255.255.67: BOOTP/DHCP, Request from 00:11:22:33:44:55, length 300"
)

DNS_OBSERVATION = NetworkObservation(
    ObservationKind.DNS_QUERY, TIMESTAMP, BOX_ADDRESS, "192.168.77.1", 53, "ott.szbboys.com", "A"
)
TCP_OBSERVATION = NetworkObservation(
    ObservationKind.TCP_CONNECTION, TIMESTAMP, BOX_ADDRESS, "121.4.8.146", 22345, None, None
)
UDP_OBSERVATION = NetworkObservation(
    ObservationKind.UDP_PACKET, TIMESTAMP, BOX_ADDRESS, "121.4.8.146", 22345, None, None
)

DOMAIN_OBSERVABLE = NetworkObservable(
    "Nexus", NetworkObservableKind.DOMAIN, "ott.szbboys.com", "Domain row", "ott.szbboys.com", None
)
URL_OBSERVABLE = NetworkObservable(
    "Nexus", NetworkObservableKind.URL, "http://ott.szbboys.com:8000", "URL row", "ott.szbboys.com", 8000
)
PATTERN_OBSERVABLE = NetworkObservable(
    "OTA",
    NetworkObservableKind.URL_PATTERN,
    "http://ota{ver}{model}.szbboys.com/otaupgrade/update",
    "Pattern row",
    "szbboys.com",
    None,
)
SIBLING_OBSERVABLE = NetworkObservable(
    "Nexus", NetworkObservableKind.DOMAIN, "mqtt.szbboys.com", "Sibling row", "mqtt.szbboys.com", None
)
IP_OBSERVABLE = NetworkObservable(
    "Agent", NetworkObservableKind.IP_ADDRESS, "121.4.8.146", "IP row", "121.4.8.146", None
)
HOST_PORT_OBSERVABLE = NetworkObservable(
    "Agent", NetworkObservableKind.HOST_PORT, "121.4.8.146:22345", "Host and port row", "121.4.8.146", 22345
)
OTHER_IP_OBSERVABLE = NetworkObservable(
    "Agent", NetworkObservableKind.IP_ADDRESS, "219.134.163.210", "Other IP row", "219.134.163.210", None
)
SHARED_GITHUB_OBSERVABLE = NetworkObservable(
    "Dropper", NetworkObservableKind.URL, "https://github.com/x/y/z.apk", "Shared row", "github.com", None
)
SHARED_RAW_OBSERVABLE = NetworkObservable(
    "Dropper",
    NetworkObservableKind.URL,
    "https://raw.githubusercontent.com/x/y/z.tar.gz",
    "Shared row",
    "raw.githubusercontent.com",
    None,
)
HAND_BUILT_OBSERVABLES = (
    DOMAIN_OBSERVABLE,
    URL_OBSERVABLE,
    PATTERN_OBSERVABLE,
    SIBLING_OBSERVABLE,
    IP_OBSERVABLE,
    HOST_PORT_OBSERVABLE,
    OTHER_IP_OBSERVABLE,
    SHARED_GITHUB_OBSERVABLE,
    SHARED_RAW_OBSERVABLE,
)

NON_TUPLE_OBSERVABLES: tuple[Any, ...] = NON_TUPLE_VALUES + ([DOMAIN_OBSERVABLE], frozenset({DOMAIN_OBSERVABLE}))
NON_TUPLE_OBSERVATIONS: tuple[Any, ...] = NON_TUPLE_VALUES + ([DNS_OBSERVATION], frozenset({DNS_OBSERVATION}))
WRONG_OBSERVABLE_ITEMS: tuple[Any, ...] = (None, "ott.szbboys.com", 123, DNS_OBSERVATION)
WRONG_OBSERVATION_ITEMS: tuple[Any, ...] = (None, "ott.szbboys.com", 123, DOMAIN_OBSERVABLE)

FIXTURE_OBSERVATIONS = (
    NetworkObservation(
        ObservationKind.DNS_QUERY, "2026-11-15 17:15:39.007901", BOX_ADDRESS, "192.168.77.1", 53, "ott.szbboys.com", "A"
    ),
    NetworkObservation(
        ObservationKind.DNS_QUERY,
        "2026-11-15 17:15:39.007927",
        BOX_ADDRESS,
        "192.168.77.1",
        53,
        "connectivitycheck.gstatic.com",
        "AAAA",
    ),
    NetworkObservation(
        ObservationKind.DNS_QUERY,
        "2026-11-15 17:15:39.007941",
        BOX_ADDRESS,
        "224.0.0.251",
        5353,
        "_googlecast._tcp.local",
        "PTR",
    ),
    NetworkObservation(
        ObservationKind.DNS_QUERY, "2026-11-15 17:15:39.007948", BOX_ADDRESS, "8.8.8.8", 53, "example.org", "Type65"
    ),
    NetworkObservation(
        ObservationKind.UDP_PACKET, "2026-11-15 17:15:39.007951", BOX_ADDRESS, "121.4.8.146", 22345, None, None
    ),
    NetworkObservation(
        ObservationKind.UDP_PACKET, "2026-11-15 17:15:39.007955", BOX_ADDRESS, "239.255.255.250", 1900, None, None
    ),
    NetworkObservation(
        ObservationKind.TCP_CONNECTION, "2026-11-15 17:15:39.007980", BOX_ADDRESS, "121.4.8.146", 22345, None, None
    ),
    NetworkObservation(
        ObservationKind.TCP_CONNECTION, "2026-11-15 17:15:39.308559", BOX_ADDRESS, "192.168.77.1", 443, None, None
    ),
    NetworkObservation(
        ObservationKind.TCP_CONNECTION, "2026-11-15 17:15:39.308732", BOX_ADDRESS, "8.8.8.8", 853, None, None
    ),
)


def build_capture_line(
    payload: str,
    source: str = f"{BOX_ADDRESS}.47145",
    destination: str = "192.168.77.1.53",
    timestamp: str = TIMESTAMP,
) -> str:
    return f"{timestamp} IP {source} > {destination}: {payload}"


def parse_single_line(line: str) -> NetworkObservation | None:
    """Return the one observation of a line, or None when the line has none; a line of two questions is refused."""
    observations = network.parse_capture_line(line)
    assert len(observations) <= 1, observations
    return observations[0] if observations else None


def read_fixture_lines() -> list[str]:
    return FIXTURE_PATH.read_text(encoding="utf-8").splitlines()


class DataTypesTest(unittest.TestCase):
    def test_network_capture_error_is_a_runtime_error(self) -> None:
        self.assertTrue(issubclass(NetworkCaptureError, RuntimeError))

    def test_observation_kind_has_exactly_the_four_documented_members(self) -> None:
        self.assertEqual(
            {member.name for member in ObservationKind}, {"DNS_QUERY", "TCP_CONNECTION", "UDP_PACKET", "OTHER_PACKET"}
        )

    def test_dataclasses_are_frozen(self) -> None:
        instances: tuple[Any, ...] = (DNS_OBSERVATION, NetworkMatch(DNS_OBSERVATION, DOMAIN_OBSERVABLE))
        for instance in instances:
            first_field_name = dataclasses.fields(instance)[0].name
            with self.subTest(type=type(instance).__name__), self.assertRaises(dataclasses.FrozenInstanceError):
                setattr(instance, first_field_name, "changed")

    def test_shared_hosts_are_the_two_github_hosts(self) -> None:
        self.assertEqual(SHARED_HOSTS, frozenset({"github.com", "raw.githubusercontent.com"}))
        self.assertIsInstance(SHARED_HOSTS, frozenset)

    def test_shared_hosts_cover_36_of_the_published_network_observables(self) -> None:
        observables = load_indicators().network_observables
        self.assertEqual(sum(1 for observable in observables if observable.host in SHARED_HOSTS), 36)


class ParseCaptureLineTest(unittest.TestCase):
    def test_rejects_line_that_is_not_a_string(self) -> None:
        for line in NON_STRING_VALUES:
            with self.subTest(line=line), self.assertRaisesRegex(TypeError, r"line must be a str, got"):
                parse_single_line(line)

    def test_rejects_line_that_contains_a_newline(self) -> None:
        valid_line = build_capture_line("UDP, length 5")
        for line in (valid_line + "\n", "\n" + valid_line, valid_line + "\n" + valid_line, "\n"):
            with (
                self.subTest(line=line[:30]),
                self.assertRaisesRegex(ValueError, r"line must not contain a newline"),
            ):
                parse_single_line(line)

    def test_raises_runtime_error_when_a_called_function_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(network, "ip_address", side_effect=UNEXPECTED_FAILURE),
            self.assertRaisesRegex(
                RuntimeError, r"unexpected failure while parsing capture line.*callee crashed"
            ) as raised,
        ):
            parse_single_line(build_capture_line("UDP, length 5"))
        self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)
        self.assertNotIsInstance(raised.exception, NetworkCaptureError)

    def test_returns_none_when_the_line_cannot_be_classified(self) -> None:
        lines = {
            "empty": "",
            "blank": "   ",
            "tab only": "\t",
            "ipv6": f"{TIMESTAMP} IP6 fe80::1.5353 > ff02::fb.5353: UDP, length 20",
            "missing arrow": f"{TIMESTAMP} IP {BOX_ADDRESS}.47145 192.168.77.1.53: UDP, length 5",
            "missing colon": f"{TIMESTAMP} IP {BOX_ADDRESS}.47145 > 192.168.77.1.53 UDP, length 5",
            "missing timestamp": f"IP {BOX_ADDRESS}.47145 > 192.168.77.1.53: UDP, length 5",
            "date without time": f"2026-11-15 IP {BOX_ADDRESS}.47145 > 192.168.77.1.53: UDP, length 5",
            "tab separated": build_capture_line("UDP, length 5").replace(" > ", "\t>\t"),
            "listening banner": "tcpdump: listening on eno1, link-type EN10MB (Ethernet), snapshot length 262144 bytes",
            "packet summary": "12 packets captured",
        }
        for description, line in lines.items():
            with self.subTest(description=description):
                self.assertIsNone(parse_single_line(line))

    def test_returns_an_other_packet_for_every_payload_that_is_not_dns_udp_length_or_a_syn(self) -> None:
        payloads = {
            "dhcp request": "BOOTP/DHCP, Request from 00:11:22:33:44:55, length 300",
            "ntp": "NTPv4, Client, length 48",
            "quic": "quic, initial, length 1200",
            "first fragment with a bad length": "UDP, bad length 3000 > 1472",
            "udp without a length": "UDP, length",
            "syn and ack": "Flags [S.], seq 1, ack 2, win 1, length 0",
            "ack only": "Flags [.], ack 1, win 1, length 0",
            "finish": "Flags [F.], seq 1, ack 2, win 1, length 0",
            "reset": "Flags [R], seq 1, win 0, length 0",
            "empty flags": "Flags [], seq 1, win 0, length 0",
            "dns response": "4660 1/0/0 A 1.2.3.4 (49)",
            "dns for the root": "4660+ NS? . (17)",
            "dns name without a trailing dot": "4660+ A? ott.szbboys.com (33)",
            "dns without a length": "4660+ A? ott.szbboys.com.",
            "dns with a question and more text": "4660+ A? ott.szbboys.com. 1/0/0 A 1.2.3.4 (50)",
            "empty": "",
        }
        for description, payload in payloads.items():
            with self.subTest(description=description):
                observation = parse_single_line(build_capture_line(payload, destination="121.4.8.146.123"))
                assert observation is not None
                self.assertIs(observation.kind, ObservationKind.OTHER_PACKET)
                self.assertEqual((observation.destination_address, observation.destination_port), ("121.4.8.146", 123))
                self.assertEqual((observation.query_name, observation.query_type), (None, None))

    def test_returns_an_observation_for_a_line_without_ports_such_as_a_fragment_or_an_icmp_packet(self) -> None:
        lines = {
            "later fragment": (
                f"{TIMESTAMP} IP {BOX_ADDRESS} > 121.4.8.146: ip-proto-17",
                ObservationKind.OTHER_PACKET,
            ),
            "icmp": (f"{TIMESTAMP} IP {BOX_ADDRESS} > 121.4.8.146: ICMP echo request, id 1, seq 1, length 64", None),
            "udp without ports": (
                f"{TIMESTAMP} IP {BOX_ADDRESS} > 121.4.8.146: UDP, length 5",
                ObservationKind.UDP_PACKET,
            ),
        }
        for description, (line, expected_kind) in lines.items():
            with self.subTest(description=description):
                observation = parse_single_line(line)
                assert observation is not None
                self.assertEqual((observation.destination_address, observation.destination_port), ("121.4.8.146", 0))
                self.assertIs(observation.kind, expected_kind or ObservationKind.OTHER_PACKET)

    def test_returns_one_dns_query_for_every_question_of_a_line(self) -> None:
        payloads = {
            "4660+ [2q] A? connectivitycheck.gstatic.com. A? mqtt.szbboys.com. (60)": (
                ("connectivitycheck.gstatic.com", "A"),
                ("mqtt.szbboys.com", "A"),
            ),
            "0 [2q] PTR (QM)? a.local. AAAA? B.local. (45)": (("a.local", "PTR"), ("b.local", "AAAA")),
            "4660+ A CHAOS? mqtt.szbboys.com. (34)": (("mqtt.szbboys.com", "A"),),
            "4660+ [1au] TXT CHAOS? version.bind. (40)": (("version.bind", "TXT"),),
        }
        for payload, expected in payloads.items():
            with self.subTest(payload=payload):
                observations = network.parse_capture_line(build_capture_line(payload))
                self.assertEqual(tuple((item.query_name, item.query_type) for item in observations), expected)
                self.assertTrue(all(item.kind is ObservationKind.DNS_QUERY for item in observations))

    def test_returns_a_udp_packet_only_for_the_plain_udp_length_payload_and_an_other_packet_for_decoded_ones(
        self,
    ) -> None:
        for payload, expected_kind in (
            ("UDP, length 1200", ObservationKind.UDP_PACKET),
            ("NTPv4, Client, length 48", ObservationKind.OTHER_PACKET),
        ):
            with self.subTest(payload=payload):
                observation = parse_single_line(build_capture_line(payload, destination="47.252.2.77.123"))
                assert observation is not None
                self.assertIs(observation.kind, expected_kind)
                self.assertEqual(observation.destination_address, "47.252.2.77")

    def test_returns_none_until_the_payload_starts_and_then_an_other_packet_when_the_line_is_truncated(self) -> None:
        fixture_lines = read_fixture_lines()
        for line_number in (0, 1, 2, 3, 4):
            line = fixture_lines[line_number]
            payload_start = line.index("> ") + line[line.index("> ") :].index(": ") + len(": ")
            for length in range(len(line)):
                with self.subTest(line_number=line_number + 1, length=length):
                    observation = parse_single_line(line[:length])
                    if length < payload_start:
                        self.assertIsNone(observation)
                    else:
                        assert observation is not None
                        self.assertIs(observation.kind, ObservationKind.OTHER_PACKET)

    def test_returns_an_other_packet_when_a_truncated_connection_line_stops_before_its_flags(self) -> None:
        line = read_fixture_lines()[6]
        flags_end = line.index("Flags [S]") + len("Flags [S]")
        payload_start = line.index("Flags")
        for length in range(flags_end):
            with self.subTest(length=length):
                observation = parse_single_line(line[:length])
                if length < payload_start:
                    self.assertIsNone(observation)
                else:
                    assert observation is not None
                    self.assertIs(observation.kind, ObservationKind.OTHER_PACKET)

    def test_returns_none_when_the_line_is_hostile(self) -> None:
        long_digits = "9" * 100_000
        lines = {
            "source port that is not a number": build_capture_line("UDP, length 5", source=f"{BOX_ADDRESS}.4714x"),
            "destination port that is not a number": build_capture_line("UDP, length 5", destination="1.2.3.4.5x3"),
            "destination port above 65535": build_capture_line("UDP, length 5", destination="1.2.3.4.65536"),
            "destination port with a sign": build_capture_line("UDP, length 5", destination="1.2.3.4.-53"),
            "destination port that is empty": build_capture_line("UDP, length 5", destination="1.2.3.4."),
            "destination port in full-width digits": build_capture_line("UDP, length 5", destination="1.2.3.4.５３"),
            "destination port of absurd length": build_capture_line(
                "UDP, length 5", destination=f"1.2.3.4.{long_digits}"
            ),
            "octet above 255": build_capture_line("UDP, length 5", destination="999.1.1.1.53"),
            "octet with a leading zero": build_capture_line("UDP, length 5", destination="01.2.3.4.53"),
            "source that is not an address": build_capture_line("UDP, length 5", source="evil.example.47145"),
            "destination that is not an address": build_capture_line("UDP, length 5", destination="evil.example.53"),
            "timestamp in full-width digits": build_capture_line(
                "UDP, length 5", timestamp="２026-11-15 17:15:39.007901"
            ),
            "line of nothing but letters": "a" * 2_000_000,
            "line of control characters": "\x00\x01\x02\x1b" * 100_000,
            "very long digit run in the timestamp": (
                f"2026-11-15 17:15:39.{long_digits} IP {BOX_ADDRESS}.1 > 1.2.3.4.5: UDP, length 5"
            ),
        }
        for description, line in lines.items():
            with self.subTest(description=description):
                self.assertIsNone(parse_single_line(line))

    def test_returns_an_other_packet_for_a_hostile_payload_so_that_the_destination_is_still_matched(self) -> None:
        payloads = {
            "escape sequence in the name": "4660+ A? \x1b[31mevil.com. (33)",
            "nul in the name": "4660+ A? ott\x00.szbboys.com. (33)",
            "carriage return in the name": "4660+ A? ott\r.szbboys.com. (33)",
            "bell in the name": "4660+ A? ott\x07.com. (33)",
            "non-ascii name": "4660+ A? ött.szbboys.com. (33)",
            "right to left override in the name": "4660+ A? \u202eott.com. (33)",
            "space in the name": "4660+ A? ott .com. (33)",
            "control characters in the type": "4660+ \x1bA? ott.com. (33)",
            "valid start then a very long tail": "UDP, length 5" + "x" * 2_000_000,
            "very long label": f"4660+ A? {'a' * 2_000_000} (33)",
            "very many questions that never end": "4660+ " + "A? a. " * 200_000,
        }
        for description, payload in payloads.items():
            with self.subTest(description=description):
                observation = parse_single_line(build_capture_line(payload))
                assert observation is not None
                self.assertIs(observation.kind, ObservationKind.OTHER_PACKET)
                self.assertEqual(observation.destination_address, "192.168.77.1")

    def test_returns_the_observation_for_every_line_of_the_fixture(self) -> None:
        fixture_lines = read_fixture_lines()
        self.assertEqual(len(fixture_lines), len(FIXTURE_OBSERVATIONS) + 1)
        for line, expected in zip(fixture_lines, FIXTURE_OBSERVATIONS, strict=False):
            with self.subTest(line=line):
                self.assertEqual(parse_single_line(line), expected)

    def test_returns_none_for_the_blank_last_line_of_the_fixture(self) -> None:
        self.assertEqual(read_fixture_lines()[-1], "")
        self.assertIsNone(parse_single_line(read_fixture_lines()[-1]))

    def test_returns_a_dns_query_whatever_the_destination_port(self) -> None:
        for destination_port in (53, 5353, 5000, 1, 65535, 0):
            line = build_capture_line("4660+ A? ott.szbboys.com. (33)", destination=f"8.8.8.8.{destination_port}")
            with self.subTest(destination_port=destination_port):
                observation = parse_single_line(line)
                assert observation is not None
                self.assertIs(observation.kind, ObservationKind.DNS_QUERY)
                self.assertEqual(observation.destination_port, destination_port)

    def test_returns_a_dns_query_with_a_lower_case_name_without_the_trailing_dot(self) -> None:
        payloads = {
            "4660+ A? OTT.SzbBoys.COM. (33)": ("ott.szbboys.com", "A"),
            "4660+ [1au] AAAA? ott.szbboys.com. (44)": ("ott.szbboys.com", "AAAA"),
            "4660 A? ott.szbboys.com. (33)": ("ott.szbboys.com", "A"),
            "4660+ HTTPS? ott.szbboys.com. (33)": ("ott.szbboys.com", "HTTPS"),
            "4660+ PTR (QU)? _x._tcp.local. (40)": ("_x._tcp.local", "PTR"),
            "4660+ A? a\\032b.example.com. (33)": ("a\\032b.example.com", "A"),
            "4660+ A? localhost. (28)": ("localhost", "A"),
            "4660+ A? 121.4.8.146. (28)": ("121.4.8.146", "A"),
        }
        for payload, (expected_name, expected_type) in payloads.items():
            with self.subTest(payload=payload):
                observation = parse_single_line(build_capture_line(payload))
                assert observation is not None
                self.assertEqual((observation.query_name, observation.query_type), (expected_name, expected_type))

    def test_returns_none_query_fields_unless_the_kind_is_a_dns_query(self) -> None:
        for payload, expected_kind in (
            ("UDP, length 5", ObservationKind.UDP_PACKET),
            ("Flags [S], seq 1, win 64240, length 0", ObservationKind.TCP_CONNECTION),
        ):
            with self.subTest(kind=expected_kind):
                observation = parse_single_line(build_capture_line(payload))
                assert observation is not None
                self.assertIs(observation.kind, expected_kind)
                self.assertIsNone(observation.query_name)
                self.assertIsNone(observation.query_type)

    def test_returns_a_tcp_connection_for_a_syn_with_other_flags_but_no_ack(self) -> None:
        for flags in ("S", "SEW", "SE", "SW"):
            with self.subTest(flags=flags):
                observation = parse_single_line(build_capture_line(f"Flags [{flags}], seq 1, win 1, length 0"))
                assert observation is not None
                self.assertIs(observation.kind, ObservationKind.TCP_CONNECTION)

    def test_returns_the_addresses_and_timestamp_as_written(self) -> None:
        observation = parse_single_line(
            build_capture_line(
                "UDP, length 5",
                source="10.1.2.3.1",
                destination="203.0.113.9.2",
                timestamp="2027-01-02 03:04:05.123456789",
            )
        )
        self.assertEqual(
            observation,
            NetworkObservation(
                ObservationKind.UDP_PACKET, "2027-01-02 03:04:05.123456789", "10.1.2.3", "203.0.113.9", 2, None, None
            ),
        )

    def test_returns_the_observation_for_a_very_long_valid_dns_name(self) -> None:
        long_name = "a" * 100_000 + ".com"
        observation = parse_single_line(build_capture_line(f"4660+ A? {long_name}. (33)"))
        assert observation is not None
        self.assertEqual(observation.query_name, long_name)


class ReadCaptureTest(unittest.TestCase):
    def setUp(self) -> None:
        temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(temporary_directory.cleanup)
        self.directory = Path(temporary_directory.name)

    def write_capture(self, content: bytes | str) -> Path:
        capture_path = self.directory / "capture.txt"
        capture_path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return capture_path

    def test_rejects_capture_path_that_is_not_a_path(self) -> None:
        for capture_path in NON_PATH_VALUES:
            with (
                self.subTest(capture_path=capture_path),
                self.assertRaisesRegex(TypeError, r"capture_path must be a Path, got"),
            ):
                network.read_capture(capture_path)

    def test_rejects_capture_path_that_contains_a_nul_character(self) -> None:
        with self.assertRaisesRegex(ValueError, r"capture_path must not contain a NUL character"):
            network.read_capture(Path("capture\x00.txt"))

    def test_raises_capture_error_when_the_file_is_missing(self) -> None:
        missing_path = self.directory / "missing.txt"
        with self.assertRaisesRegex(NetworkCaptureError, r"cannot read capture file.*missing\.txt") as raised:
            network.read_capture(missing_path)
        self.assertIsInstance(raised.exception.__cause__, FileNotFoundError)

    def test_raises_capture_error_when_the_path_is_a_directory(self) -> None:
        with self.assertRaisesRegex(NetworkCaptureError, r"cannot read capture file") as raised:
            network.read_capture(self.directory)
        self.assertIsInstance(raised.exception.__cause__, OSError)

    @unittest.skipIf(os.geteuid() == 0, "root can read any file")
    def test_raises_capture_error_when_the_file_is_unreadable(self) -> None:
        capture_path = self.write_capture("anything\n")
        capture_path.chmod(0)
        self.addCleanup(capture_path.chmod, 0o600)
        with self.assertRaisesRegex(NetworkCaptureError, r"cannot read capture file.*capture\.txt") as raised:
            network.read_capture(capture_path)
        self.assertIsInstance(raised.exception.__cause__, PermissionError)

    def test_raises_capture_error_when_reading_fails(self) -> None:
        failure = OSError("disk on fire")
        with (
            mock.patch.object(Path, "read_bytes", side_effect=failure),
            self.assertRaisesRegex(NetworkCaptureError, r"cannot read capture file.*disk on fire") as raised,
        ):
            network.read_capture(self.write_capture(""))
        self.assertIs(raised.exception.__cause__, failure)

    def test_raises_runtime_error_when_reading_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(Path, "read_bytes", side_effect=UNEXPECTED_FAILURE),
            self.assertRaisesRegex(
                RuntimeError, r"unexpected failure while reading capture file.*callee crashed"
            ) as raised,
        ):
            network.read_capture(self.write_capture(""))
        self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)
        self.assertNotIsInstance(raised.exception, NetworkCaptureError)

    def test_raises_runtime_error_when_parse_capture_line_fails_unexpectedly(self) -> None:
        capture_path = self.write_capture(build_capture_line("UDP, length 5") + "\n")
        with (
            mock.patch.object(network, "parse_capture_line", side_effect=UNEXPECTED_FAILURE),
            self.assertRaisesRegex(
                RuntimeError, r"unexpected failure while reading capture file.*callee crashed"
            ) as raised,
        ):
            network.read_capture(capture_path)
        self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)
        self.assertNotIsInstance(raised.exception, NetworkCaptureError)

    def test_counts_lines_that_cannot_be_classified(self) -> None:
        content = "\n".join(
            (
                build_capture_line("UDP, length 5"),
                DHCP_REQUEST_LINE,
                "garbage",
                build_capture_line("4660+ A? ott.szbboys.com. (33)"),
                build_capture_line("4660+ A? \x1b[31mevil.com. (33)"),
                build_capture_line("UDP, length 5", destination="1.2.3.4.5x3"),
                "a" * 1_000_000,
                build_capture_line("Flags [S], seq 1, win 1, length 0"),
            )
        )
        observations, unclassified_count = network.read_capture(self.write_capture(content))
        self.assertEqual(len(observations), 5)
        self.assertEqual(unclassified_count, 3)

    def test_returns_a_truncated_last_line_without_a_newline_as_an_other_packet(self) -> None:
        content = build_capture_line("UDP, length 5") + "\n" + build_capture_line("4660+ A? ott.szbboys.com. (3")
        observations, unclassified_count = network.read_capture(self.write_capture(content))
        self.assertEqual((len(observations), unclassified_count), (2, 0))
        self.assertIs(observations[1].kind, ObservationKind.OTHER_PACKET)

    def test_counts_lines_with_bytes_that_are_not_utf8(self) -> None:
        content = (
            build_capture_line("UDP, length 5").encode("utf-8")
            + b"\n\xff\xfe\xfd\n"
            + build_capture_line("4660+ A? ott\xff.com. (33)").encode("latin-1")
            + b"\n"
        )
        observations, unclassified_count = network.read_capture(self.write_capture(content))
        self.assertEqual((len(observations), unclassified_count), (2, 1))

    def test_keeps_a_carriage_return_inside_a_line_without_splitting_the_line(self) -> None:
        first_line = build_capture_line("UDP, length 5")
        second_line = build_capture_line("UDP, length 6")
        observations, unclassified_count = network.read_capture(self.write_capture(f"{first_line}\r{second_line}\n"))
        self.assertEqual((len(observations), unclassified_count), (1, 0))
        self.assertIs(observations[0].kind, ObservationKind.OTHER_PACKET)

    def test_returns_the_observations_of_the_fixture_in_file_order(self) -> None:
        observations, unclassified_count = network.read_capture(FIXTURE_PATH)
        self.assertEqual(observations, FIXTURE_OBSERVATIONS)
        self.assertEqual(unclassified_count, 0)

    def test_returns_a_tuple_of_observations_and_an_integer(self) -> None:
        observations, unclassified_count = network.read_capture(FIXTURE_PATH)
        self.assertIsInstance(observations, tuple)
        self.assertIs(type(unclassified_count), int)

    def test_returns_nothing_for_an_empty_file(self) -> None:
        self.assertEqual(network.read_capture(self.write_capture(b"")), ((), 0))

    def test_returns_nothing_counted_for_blank_lines(self) -> None:
        self.assertEqual(network.read_capture(self.write_capture("\n   \n\t\n\n")), ((), 0))

    def test_returns_the_observations_when_lines_end_with_carriage_return_and_newline(self) -> None:
        content = "\r\n".join(read_fixture_lines())
        observations, unclassified_count = network.read_capture(self.write_capture(content))
        self.assertEqual(observations, FIXTURE_OBSERVATIONS)
        self.assertEqual(unclassified_count, 0)

    def test_returns_the_observations_when_the_file_has_no_final_newline(self) -> None:
        content = "\n".join(read_fixture_lines()).rstrip("\n")
        observations, unclassified_count = network.read_capture(self.write_capture(content))
        self.assertEqual(observations, FIXTURE_OBSERVATIONS)
        self.assertEqual(unclassified_count, 0)


class IsExternalAddressTest(unittest.TestCase):
    def test_rejects_address_that_is_not_a_string(self) -> None:
        for address in NON_STRING_VALUES:
            with self.subTest(address=address), self.assertRaisesRegex(TypeError, r"address must be a str, got"):
                network.is_external_address(address)

    def test_rejects_address_that_is_not_an_ip_address(self) -> None:
        bad_addresses = (
            "",
            "evil.example.com",
            "999.1.1.1",
            "1.2.3",
            "1.2.3.4.5",
            "01.2.3.4",
            "1.2.3.4/24",
            "1.2.3.4:80",
            " 1.2.3.4",
            "1.2.3.4\n",
            "1.2.3.4\x00",
            "１.2.3.4",
            "a" * 100_000,
        )
        for address in bad_addresses:
            with (
                self.subTest(address=address[:20]),
                self.assertRaisesRegex(ValueError, r"address must be an IPv4 or IPv6 address, got"),
            ):
                network.is_external_address(address)

    def test_raises_runtime_error_when_a_called_function_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(network, "ip_address", side_effect=UNEXPECTED_FAILURE),
            self.assertRaisesRegex(
                RuntimeError, r"unexpected failure while classifying address.*callee crashed"
            ) as raised,
        ):
            network.is_external_address("8.8.8.8")
        self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_false_for_local_addresses(self) -> None:
        local_addresses = (
            "192.168.77.14",
            "192.168.77.255",
            "10.0.0.1",
            "172.16.5.5",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.251",
            "239.255.255.250",
            "255.255.255.255",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "ff02::fb",
            "::",
            "fd00::1",
        )
        for address in local_addresses:
            with self.subTest(address=address):
                self.assertIs(network.is_external_address(address), False)

    def test_returns_true_for_internet_addresses(self) -> None:
        for address in ("8.8.8.8", "121.4.8.146", "219.134.163.210", "1.1.1.1", "2001:4860:4860::8888"):
            with self.subTest(address=address):
                self.assertIs(network.is_external_address(address), True)


class IsSameOrSubdomainTest(unittest.TestCase):
    def test_rejects_name_that_is_not_a_string(self) -> None:
        for name in NON_STRING_VALUES:
            with self.subTest(name=name), self.assertRaisesRegex(TypeError, r"name must be a str, got"):
                network.is_same_or_subdomain(name, "szbboys.com")

    def test_rejects_domain_that_is_not_a_string(self) -> None:
        for domain in NON_STRING_VALUES:
            with self.subTest(domain=domain), self.assertRaisesRegex(TypeError, r"domain must be a str, got"):
                network.is_same_or_subdomain("ott.szbboys.com", domain)

    def test_rejects_empty_name(self) -> None:
        with self.assertRaisesRegex(ValueError, r"name must not be empty"):
            network.is_same_or_subdomain("", "szbboys.com")

    def test_rejects_empty_domain(self) -> None:
        with self.assertRaisesRegex(ValueError, r"domain must not be empty"):
            network.is_same_or_subdomain("ott.szbboys.com", "")

    def test_returns_false_when_the_name_only_looks_like_the_domain(self) -> None:
        cases = (
            ("evilszbboys.com", "szbboys.com"),
            ("szbboys.com.evil.org", "szbboys.com"),
            ("szbboys.community", "szbboys.com"),
            ("szbboys.com", "ott.szbboys.com"),
            ("ott.szbboys.com.", "szbboys.com"),
            (".szbboys.com", "szbboys.com.x"),
            ("com", "szbboys.com"),
            ("a" * 100_000, "szbboys.com"),
            ("ott\x00.szbboys.com", "ott.szbboys.com"),
        )
        for name, domain in cases:
            with self.subTest(name=name[:30], domain=domain):
                self.assertIs(network.is_same_or_subdomain(name, domain), False)

    def test_returns_true_for_the_domain_itself_and_for_subdomains(self) -> None:
        cases = (
            ("szbboys.com", "szbboys.com"),
            ("ott.szbboys.com", "szbboys.com"),
            ("a.b.c.szbboys.com", "szbboys.com"),
            ("ott.szbboys.com", "ott.szbboys.com"),
            ("OTT.SzbBoys.COM", "szbboys.com"),
            ("ott.szbboys.com", "SZBBOYS.com"),
            ("a" * 100_000 + ".szbboys.com", "szbboys.com"),
            ("_googlecast._tcp.local", "local"),
        )
        for name, domain in cases:
            with self.subTest(name=name[:30], domain=domain):
                self.assertIs(network.is_same_or_subdomain(name, domain), True)


class MatchObservationTest(unittest.TestCase):
    def test_rejects_observation_that_is_not_a_network_observation(self) -> None:
        not_observations: tuple[Any, ...] = (None, "ott.szbboys.com", 123, DOMAIN_OBSERVABLE, object())
        for observation in not_observations:
            with (
                self.subTest(observation=observation),
                self.assertRaisesRegex(TypeError, r"observation must be a NetworkObservation, got"),
            ):
                network.match_observation(observation, ())

    def test_rejects_observation_with_a_kind_that_is_not_an_observation_kind(self) -> None:
        for kind in (None, "dns", 1, True):
            observation: Any = dataclasses.replace(DNS_OBSERVATION, kind=kind)
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(TypeError, r"observation\.kind must be an ObservationKind, got"),
            ):
                network.match_observation(observation, ())

    def test_rejects_observation_with_a_destination_address_that_is_not_a_string(self) -> None:
        for destination_address in (None, 123, b"1.2.3.4", True):
            observation: Any = dataclasses.replace(TCP_OBSERVATION, destination_address=destination_address)
            with (
                self.subTest(destination_address=destination_address),
                self.assertRaisesRegex(TypeError, r"observation\.destination_address must be a str, got"),
            ):
                network.match_observation(observation, ())

    def test_rejects_dns_observation_with_a_query_name_that_is_not_a_string(self) -> None:
        for query_name in (None, 123, b"ott.szbboys.com", True):
            observation: Any = dataclasses.replace(DNS_OBSERVATION, query_name=query_name)
            with (
                self.subTest(query_name=query_name),
                self.assertRaisesRegex(TypeError, r"observation\.query_name must be a str for a DNS_QUERY, got"),
            ):
                network.match_observation(observation, ())

    def test_rejects_dns_observation_with_an_empty_query_name(self) -> None:
        with self.assertRaisesRegex(ValueError, r"observation\.query_name must not be empty"):
            network.match_observation(dataclasses.replace(DNS_OBSERVATION, query_name=""), ())

    def test_rejects_observables_that_are_not_a_tuple(self) -> None:
        for observables in NON_TUPLE_OBSERVABLES:
            with (
                self.subTest(observables=observables),
                self.assertRaisesRegex(TypeError, r"observables must be a tuple, got"),
            ):
                network.match_observation(DNS_OBSERVATION, observables)

    def test_rejects_observables_with_an_item_that_is_not_a_network_observable(self) -> None:
        for item in WRONG_OBSERVABLE_ITEMS:
            with (
                self.subTest(item=item),
                self.assertRaisesRegex(TypeError, r"observables\[1\] must be a NetworkObservable, got"),
            ):
                network.match_observation(DNS_OBSERVATION, (DOMAIN_OBSERVABLE, item))

    def test_rejects_observables_with_a_host_that_is_not_a_string(self) -> None:
        for host in (None, 123, b"ott.szbboys.com"):
            observable: Any = dataclasses.replace(DOMAIN_OBSERVABLE, host=host)
            with (
                self.subTest(host=host),
                self.assertRaisesRegex(TypeError, r"observables\[0\]\.host must be a str, got"),
            ):
                network.match_observation(DNS_OBSERVATION, (observable,))

    def test_rejects_observables_with_an_empty_host(self) -> None:
        with self.assertRaisesRegex(ValueError, r"observables\[0\]\.host must not be empty"):
            network.match_observation(DNS_OBSERVATION, (dataclasses.replace(DOMAIN_OBSERVABLE, host=""),))

    def test_raises_runtime_error_when_a_called_function_fails_unexpectedly(self) -> None:
        for callee_name, observation in (
            ("ip_address", DNS_OBSERVATION),
            ("ip_address", TCP_OBSERVATION),
            ("is_same_or_subdomain", DNS_OBSERVATION),
        ):
            with (
                self.subTest(callee=callee_name, kind=observation.kind),
                mock.patch.object(network, callee_name, side_effect=UNEXPECTED_FAILURE),
                self.assertRaisesRegex(RuntimeError, r"unexpected failure while matching.*callee crashed") as raised,
            ):
                network.match_observation(observation, (DOMAIN_OBSERVABLE,))
            self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_nothing_when_there_are_no_observables(self) -> None:
        for observation in (DNS_OBSERVATION, TCP_OBSERVATION, UDP_OBSERVATION):
            with self.subTest(kind=observation.kind):
                self.assertEqual(network.match_observation(observation, ()), ())

    def test_returns_the_observables_whose_host_is_the_queried_name_or_a_parent_of_it(self) -> None:
        self.assertEqual(
            network.match_observation(DNS_OBSERVATION, HAND_BUILT_OBSERVABLES),
            (DOMAIN_OBSERVABLE, URL_OBSERVABLE, PATTERN_OBSERVABLE),
        )

    def test_returns_the_observables_for_a_query_of_a_subdomain(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name="ota1234model.szbboys.com", query_type="AAAA")
        self.assertEqual(network.match_observation(observation, HAND_BUILT_OBSERVABLES), (PATTERN_OBSERVABLE,))

    def test_returns_the_observables_for_a_query_in_any_letter_case(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name="MQTT.SZBBOYS.COM")
        self.assertEqual(
            network.match_observation(observation, HAND_BUILT_OBSERVABLES), (PATTERN_OBSERVABLE, SIBLING_OBSERVABLE)
        )

    def test_returns_nothing_for_a_query_of_a_shared_hosting_domain(self) -> None:
        for query_name in ("github.com", "raw.githubusercontent.com", "api.github.com", "objects.github.com"):
            observation = dataclasses.replace(DNS_OBSERVATION, query_name=query_name)
            with self.subTest(query_name=query_name):
                self.assertEqual(network.match_observation(observation, HAND_BUILT_OBSERVABLES), ())

    def test_returns_nothing_for_a_query_of_an_unrelated_name(self) -> None:
        for query_name in ("example.org", "evilszbboys.com", "com", "szbboys.com.evil.org", "121.4.8.146"):
            observation = dataclasses.replace(DNS_OBSERVATION, query_name=query_name)
            with self.subTest(query_name=query_name):
                self.assertEqual(network.match_observation(observation, HAND_BUILT_OBSERVABLES), ())

    def test_returns_the_observables_for_the_query_of_a_name_that_is_a_parent_domain_row(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name="szbboys.com")
        self.assertEqual(network.match_observation(observation, HAND_BUILT_OBSERVABLES), (PATTERN_OBSERVABLE,))

    def test_returns_the_observables_whose_host_is_the_ip_address_a_connection_or_packet_reached(self) -> None:
        for observation in (TCP_OBSERVATION, UDP_OBSERVATION):
            with self.subTest(kind=observation.kind):
                self.assertEqual(
                    network.match_observation(observation, HAND_BUILT_OBSERVABLES),
                    (IP_OBSERVABLE, HOST_PORT_OBSERVABLE),
                )

    def test_returns_the_observables_whatever_the_port_seen(self) -> None:
        for observation_class_port in (1, 80, 22345, 65535):
            observation = dataclasses.replace(TCP_OBSERVATION, destination_port=observation_class_port)
            with self.subTest(port=observation_class_port):
                self.assertEqual(
                    network.match_observation(observation, HAND_BUILT_OBSERVABLES),
                    (IP_OBSERVABLE, HOST_PORT_OBSERVABLE),
                )

    def test_returns_nothing_for_a_connection_to_an_address_that_no_observable_names(self) -> None:
        for observation in (
            dataclasses.replace(TCP_OBSERVATION, destination_address="8.8.8.8"),
            dataclasses.replace(UDP_OBSERVATION, destination_address="121.4.8.147"),
            dataclasses.replace(UDP_OBSERVATION, destination_address="121.4.8.14"),
            dataclasses.replace(UDP_OBSERVATION, destination_address="21.4.8.146"),
        ):
            with self.subTest(destination_address=observation.destination_address):
                self.assertEqual(network.match_observation(observation, HAND_BUILT_OBSERVABLES), ())

    def test_returns_nothing_for_a_connection_to_an_address_text_that_equals_a_hostname_row(self) -> None:
        observation = dataclasses.replace(TCP_OBSERVATION, destination_address="ott.szbboys.com")
        self.assertEqual(network.match_observation(observation, HAND_BUILT_OBSERVABLES), ())

    def test_returns_the_observables_whose_host_is_the_ip_address_a_dns_query_was_sent_to(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, destination_address="121.4.8.146", query_name="example.org")
        self.assertEqual(
            network.match_observation(observation, HAND_BUILT_OBSERVABLES), (IP_OBSERVABLE, HOST_PORT_OBSERVABLE)
        )

    def test_returns_the_observables_for_any_other_packet_by_its_destination_address(self) -> None:
        observation = dataclasses.replace(UDP_OBSERVATION, kind=ObservationKind.OTHER_PACKET, destination_port=0)
        self.assertEqual(
            network.match_observation(observation, HAND_BUILT_OBSERVABLES), (IP_OBSERVABLE, HOST_PORT_OBSERVABLE)
        )

    def test_returns_nothing_for_a_dns_query_of_an_ip_address_row_name(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name="219.134.163.210")
        self.assertEqual(network.match_observation(observation, (OTHER_IP_OBSERVABLE,)), ())

    def test_returns_a_tuple_in_the_order_of_the_observables(self) -> None:
        observables = (URL_OBSERVABLE, DOMAIN_OBSERVABLE, PATTERN_OBSERVABLE)
        matched = network.match_observation(DNS_OBSERVATION, observables)
        self.assertIsInstance(matched, tuple)
        self.assertEqual(matched, observables)


class MatchObservationsTest(unittest.TestCase):
    def test_rejects_observations_that_are_not_a_tuple(self) -> None:
        for observations in NON_TUPLE_OBSERVATIONS:
            with (
                self.subTest(observations=observations),
                self.assertRaisesRegex(TypeError, r"observations must be a tuple, got"),
            ):
                network.match_observations(observations, ())

    def test_rejects_observations_with_an_item_that_is_not_a_network_observation(self) -> None:
        for item in WRONG_OBSERVATION_ITEMS:
            with (
                self.subTest(item=item),
                self.assertRaisesRegex(TypeError, r"observations\[1\] must be a NetworkObservation, got"),
            ):
                network.match_observations((DNS_OBSERVATION, item), ())

    def test_rejects_observables_that_are_not_a_tuple(self) -> None:
        for observables in NON_TUPLE_OBSERVABLES:
            with (
                self.subTest(observables=observables),
                self.assertRaisesRegex(TypeError, r"observables must be a tuple, got"),
            ):
                network.match_observations((DNS_OBSERVATION,), observables)

    def test_rejects_observables_with_an_item_that_is_not_a_network_observable(self) -> None:
        for item in WRONG_OBSERVABLE_ITEMS:
            with (
                self.subTest(item=item),
                self.assertRaisesRegex(TypeError, r"observables\[1\] must be a NetworkObservable, got"),
            ):
                network.match_observations((DNS_OBSERVATION,), (DOMAIN_OBSERVABLE, item))

    def test_rejects_observables_with_a_host_that_is_not_a_string(self) -> None:
        observable: Any = dataclasses.replace(DOMAIN_OBSERVABLE, host=None)
        with self.assertRaisesRegex(TypeError, r"observables\[0\]\.host must be a str, got"):
            network.match_observations((DNS_OBSERVATION,), (observable,))

    def test_raises_value_error_when_an_observation_is_malformed(self) -> None:
        malformed = dataclasses.replace(DNS_OBSERVATION, query_name="")
        with self.assertRaisesRegex(
            ValueError, r"observations\[1\] cannot be matched.*query_name must not be empty"
        ) as raised:
            network.match_observations((DNS_OBSERVATION, malformed), HAND_BUILT_OBSERVABLES)
        self.assertIsInstance(raised.exception.__cause__, ValueError)

    def test_raises_type_error_when_an_observation_has_a_field_of_the_wrong_type(self) -> None:
        malformed: Any = dataclasses.replace(DNS_OBSERVATION, kind=None)
        with self.assertRaisesRegex(TypeError, r"observations\[1\] cannot be matched.*observation\.kind") as raised:
            network.match_observations((DNS_OBSERVATION, malformed), HAND_BUILT_OBSERVABLES)
        self.assertIsInstance(raised.exception.__cause__, TypeError)

    def test_raises_runtime_error_when_match_observation_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(network, "match_observation", side_effect=UNEXPECTED_FAILURE),
            self.assertRaisesRegex(
                RuntimeError, r"unexpected failure while matching observations\[0\].*callee crashed"
            ) as raised,
        ):
            network.match_observations((DNS_OBSERVATION,), HAND_BUILT_OBSERVABLES)
        self.assertIs(raised.exception.__cause__, UNEXPECTED_FAILURE)

    def test_returns_nothing_when_there_are_no_observations(self) -> None:
        self.assertEqual(network.match_observations((), HAND_BUILT_OBSERVABLES), ())

    def test_returns_nothing_when_there_are_no_observables(self) -> None:
        self.assertEqual(network.match_observations((DNS_OBSERVATION, TCP_OBSERVATION), ()), ())

    def test_returns_one_match_per_observation_and_observable_pair_in_observation_order(self) -> None:
        matches = network.match_observations(
            (TCP_OBSERVATION, DNS_OBSERVATION, UDP_OBSERVATION), HAND_BUILT_OBSERVABLES
        )
        self.assertEqual(
            matches,
            (
                NetworkMatch(TCP_OBSERVATION, IP_OBSERVABLE),
                NetworkMatch(TCP_OBSERVATION, HOST_PORT_OBSERVABLE),
                NetworkMatch(DNS_OBSERVATION, DOMAIN_OBSERVABLE),
                NetworkMatch(DNS_OBSERVATION, URL_OBSERVABLE),
                NetworkMatch(DNS_OBSERVATION, PATTERN_OBSERVABLE),
                NetworkMatch(UDP_OBSERVATION, IP_OBSERVABLE),
                NetworkMatch(UDP_OBSERVATION, HOST_PORT_OBSERVABLE),
            ),
        )

    def test_returns_a_tuple(self) -> None:
        self.assertIsInstance(network.match_observations((DNS_OBSERVATION,), HAND_BUILT_OBSERVABLES), tuple)

    def test_matches_the_published_table_whatever_shape_tcpdump_prints_the_packet_in(self) -> None:
        published = load_indicators().network_observables
        lines = {
            "ntp": build_capture_line("NTPv4, Client, length 48", destination="47.252.2.77.123"),
            "bad length": build_capture_line("UDP, bad length 3000 > 1472", destination="121.4.8.146.22345"),
            "quic": build_capture_line("quic, initial, length 1200", destination="121.4.8.146.443"),
            "later fragment": f"{TIMESTAMP} IP {BOX_ADDRESS} > 121.4.8.146: ip-proto-17",
            "second question": build_capture_line(
                "4660+ [2q] A? connectivitycheck.gstatic.com. A? mqtt.szbboys.com. (60)"
            ),
            "chaos class": build_capture_line("4660+ A CHAOS? mqtt.szbboys.com. (34)"),
            "dns query sent to a published address": build_capture_line(
                "4660+ A? example.org. (29)", destination="47.252.2.77.53"
            ),
        }
        for description, line in lines.items():
            with self.subTest(description=description):
                observations = network.parse_capture_line(line)
                self.assertGreater(len(observations), 0)
                self.assertGreater(len(network.match_observations(observations, published)), 0)

    def test_returns_the_matches_for_the_fixture_capture(self) -> None:
        observations, _ = network.read_capture(FIXTURE_PATH)
        matches = network.match_observations(observations, HAND_BUILT_OBSERVABLES)
        self.assertEqual(
            [(match.observation.timestamp, match.observable) for match in matches],
            [
                ("2026-11-15 17:15:39.007901", DOMAIN_OBSERVABLE),
                ("2026-11-15 17:15:39.007901", URL_OBSERVABLE),
                ("2026-11-15 17:15:39.007901", PATTERN_OBSERVABLE),
                ("2026-11-15 17:15:39.007951", IP_OBSERVABLE),
                ("2026-11-15 17:15:39.007951", HOST_PORT_OBSERVABLE),
                ("2026-11-15 17:15:39.007980", IP_OBSERVABLE),
                ("2026-11-15 17:15:39.007980", HOST_PORT_OBSERVABLE),
            ],
        )


if __name__ == "__main__":
    unittest.main()
