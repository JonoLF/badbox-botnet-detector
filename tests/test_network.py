import dataclasses
import os
from pathlib import Path
from typing import Any
from unittest import mock

import pytest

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


def short_id(value: Any) -> str:
    """Return a readable, bounded test id for one parametrized value."""
    if type(value) is object:
        return "object"
    return repr(value)[:40]


LONG_DIGITS = "9" * 100_000

FIXTURE_LINES = read_fixture_lines()
TRUNCATED_LINE_CASES = [
    pytest.param(line_number, length, id=f"line{line_number + 1}-length{length}")
    for line_number in (0, 1, 2, 3, 4)
    for length in range(len(FIXTURE_LINES[line_number]))
]
TRUNCATED_CONNECTION_LINE = FIXTURE_LINES[6]
TRUNCATED_CONNECTION_FLAGS_END = TRUNCATED_CONNECTION_LINE.index("Flags [S]") + len("Flags [S]")

UNCLASSIFIABLE_LINES = {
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

OTHER_PACKET_PAYLOADS = {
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

LINES_WITHOUT_PORTS = {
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

MULTIPLE_QUESTION_PAYLOADS = {
    "4660+ [2q] A? connectivitycheck.gstatic.com. A? mqtt.szbboys.com. (60)": (
        ("connectivitycheck.gstatic.com", "A"),
        ("mqtt.szbboys.com", "A"),
    ),
    "0 [2q] PTR (QM)? a.local. AAAA? B.local. (45)": (("a.local", "PTR"), ("b.local", "AAAA")),
    "4660+ A CHAOS? mqtt.szbboys.com. (34)": (("mqtt.szbboys.com", "A"),),
    "4660+ [1au] TXT CHAOS? version.bind. (40)": (("version.bind", "TXT"),),
}

HOSTILE_LINES = {
    "source port that is not a number": build_capture_line("UDP, length 5", source=f"{BOX_ADDRESS}.4714x"),
    "destination port that is not a number": build_capture_line("UDP, length 5", destination="1.2.3.4.5x3"),
    "destination port above 65535": build_capture_line("UDP, length 5", destination="1.2.3.4.65536"),
    "destination port with a sign": build_capture_line("UDP, length 5", destination="1.2.3.4.-53"),
    "destination port that is empty": build_capture_line("UDP, length 5", destination="1.2.3.4."),
    "destination port in full-width digits": build_capture_line("UDP, length 5", destination="1.2.3.4.５３"),
    "destination port of absurd length": build_capture_line("UDP, length 5", destination=f"1.2.3.4.{LONG_DIGITS}"),
    "octet above 255": build_capture_line("UDP, length 5", destination="999.1.1.1.53"),
    "octet with a leading zero": build_capture_line("UDP, length 5", destination="01.2.3.4.53"),
    "source that is not an address": build_capture_line("UDP, length 5", source="evil.example.47145"),
    "destination that is not an address": build_capture_line("UDP, length 5", destination="evil.example.53"),
    "timestamp in full-width digits": build_capture_line("UDP, length 5", timestamp="２026-11-15 17:15:39.007901"),
    "line of nothing but letters": "a" * 2_000_000,
    "line of control characters": "\x00\x01\x02\x1b" * 100_000,
    "very long digit run in the timestamp": (
        f"2026-11-15 17:15:39.{LONG_DIGITS} IP {BOX_ADDRESS}.1 > 1.2.3.4.5: UDP, length 5"
    ),
}

HOSTILE_PAYLOADS = {
    "escape sequence in the name": "4660+ A? \x1b[31mevil.com. (33)",
    "nul in the name": "4660+ A? ott\x00.szbboys.com. (33)",
    "carriage return in the name": "4660+ A? ott\r.szbboys.com. (33)",
    "bell in the name": "4660+ A? ott\x07.com. (33)",
    "non-ascii name": "4660+ A? ött.szbboys.com. (33)",
    "right to left override in the name": "4660+ A? ‮ott.com. (33)",
    "space in the name": "4660+ A? ott .com. (33)",
    "control characters in the type": "4660+ \x1bA? ott.com. (33)",
    "valid start then a very long tail": "UDP, length 5" + "x" * 2_000_000,
    "very long label": f"4660+ A? {'a' * 2_000_000} (33)",
    "very many questions that never end": "4660+ " + "A? a. " * 200_000,
}

LOWER_CASE_NAME_PAYLOADS = {
    "4660+ A? OTT.SzbBoys.COM. (33)": ("ott.szbboys.com", "A"),
    "4660+ [1au] AAAA? ott.szbboys.com. (44)": ("ott.szbboys.com", "AAAA"),
    "4660 A? ott.szbboys.com. (33)": ("ott.szbboys.com", "A"),
    "4660+ HTTPS? ott.szbboys.com. (33)": ("ott.szbboys.com", "HTTPS"),
    "4660+ PTR (QU)? _x._tcp.local. (40)": ("_x._tcp.local", "PTR"),
    "4660+ A? a\\032b.example.com. (33)": ("a\\032b.example.com", "A"),
    "4660+ A? localhost. (28)": ("localhost", "A"),
    "4660+ A? 121.4.8.146. (28)": ("121.4.8.146", "A"),
}

PUBLISHED_TABLE_LINES = {
    "ntp": build_capture_line("NTPv4, Client, length 48", destination="47.252.2.77.123"),
    "bad length": build_capture_line("UDP, bad length 3000 > 1472", destination="121.4.8.146.22345"),
    "quic": build_capture_line("quic, initial, length 1200", destination="121.4.8.146.443"),
    "later fragment": f"{TIMESTAMP} IP {BOX_ADDRESS} > 121.4.8.146: ip-proto-17",
    "second question": build_capture_line("4660+ [2q] A? connectivitycheck.gstatic.com. A? mqtt.szbboys.com. (60)"),
    "chaos class": build_capture_line("4660+ A CHAOS? mqtt.szbboys.com. (34)"),
    "dns query sent to a published address": build_capture_line(
        "4660+ A? example.org. (29)", destination="47.252.2.77.53"
    ),
}

BAD_ADDRESSES = (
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

LOCAL_ADDRESSES = (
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

NAME_ONLY_LOOKS_LIKE_DOMAIN_CASES = (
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

SAME_OR_SUBDOMAIN_CASES = (
    ("szbboys.com", "szbboys.com"),
    ("ott.szbboys.com", "szbboys.com"),
    ("a.b.c.szbboys.com", "szbboys.com"),
    ("ott.szbboys.com", "ott.szbboys.com"),
    ("OTT.SzbBoys.COM", "szbboys.com"),
    ("ott.szbboys.com", "SZBBOYS.com"),
    ("a" * 100_000 + ".szbboys.com", "szbboys.com"),
    ("_googlecast._tcp.local", "local"),
)


class TestDataTypes:
    def test_network_capture_error_is_a_runtime_error(self) -> None:
        assert issubclass(NetworkCaptureError, RuntimeError)

    def test_observation_kind_has_exactly_the_four_documented_members(self) -> None:
        assert {member.name for member in ObservationKind} == {
            "DNS_QUERY",
            "TCP_CONNECTION",
            "UDP_PACKET",
            "OTHER_PACKET",
        }

    @pytest.mark.parametrize(
        "instance",
        [DNS_OBSERVATION, NetworkMatch(DNS_OBSERVATION, DOMAIN_OBSERVABLE)],
        ids=["NetworkObservation", "NetworkMatch"],
    )
    def test_dataclasses_are_frozen(self, instance: Any) -> None:
        first_field_name = dataclasses.fields(instance)[0].name
        with pytest.raises(dataclasses.FrozenInstanceError):
            setattr(instance, first_field_name, "changed")

    def test_shared_hosts_are_the_two_github_hosts(self) -> None:
        assert frozenset({"github.com", "raw.githubusercontent.com"}) == SHARED_HOSTS
        assert isinstance(SHARED_HOSTS, frozenset)

    def test_shared_hosts_cover_36_of_the_published_network_observables(self) -> None:
        observables = load_indicators().network_observables
        assert sum(1 for observable in observables if observable.host in SHARED_HOSTS) == 36


class TestParseCaptureLine:
    @pytest.mark.parametrize("line", NON_STRING_VALUES, ids=short_id)
    def test_rejects_line_that_is_not_a_string(self, line: Any) -> None:
        with pytest.raises(TypeError, match=r"line must be a str, got"):
            parse_single_line(line)

    @pytest.mark.parametrize(
        "line",
        [
            build_capture_line("UDP, length 5") + "\n",
            "\n" + build_capture_line("UDP, length 5"),
            build_capture_line("UDP, length 5") + "\n" + build_capture_line("UDP, length 5"),
            "\n",
        ],
        ids=lambda line: repr(line[:30]),
    )
    def test_rejects_line_that_contains_a_newline(self, line: str) -> None:
        with pytest.raises(ValueError, match=r"line must not contain a newline"):
            parse_single_line(line)

    def test_raises_runtime_error_when_a_called_function_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(network, "ip_address", side_effect=UNEXPECTED_FAILURE),
            pytest.raises(
                RuntimeError, match=r"unexpected failure while parsing capture line.*callee crashed"
            ) as raised,
        ):
            parse_single_line(build_capture_line("UDP, length 5"))
        assert raised.value.__cause__ is UNEXPECTED_FAILURE
        assert not isinstance(raised.value, NetworkCaptureError)

    @pytest.mark.parametrize("line", list(UNCLASSIFIABLE_LINES.values()), ids=list(UNCLASSIFIABLE_LINES))
    def test_returns_none_when_the_line_cannot_be_classified(self, line: str) -> None:
        assert parse_single_line(line) is None

    @pytest.mark.parametrize("payload", list(OTHER_PACKET_PAYLOADS.values()), ids=list(OTHER_PACKET_PAYLOADS))
    def test_returns_an_other_packet_for_every_payload_that_is_not_dns_udp_length_or_a_syn(self, payload: str) -> None:
        observation = parse_single_line(build_capture_line(payload, destination="121.4.8.146.123"))
        assert observation is not None
        assert observation.kind is ObservationKind.OTHER_PACKET
        assert (observation.destination_address, observation.destination_port) == ("121.4.8.146", 123)
        assert (observation.query_name, observation.query_type) == (None, None)

    @pytest.mark.parametrize(
        ("line", "expected_kind"), list(LINES_WITHOUT_PORTS.values()), ids=list(LINES_WITHOUT_PORTS)
    )
    def test_returns_an_observation_for_a_line_without_ports_such_as_a_fragment_or_an_icmp_packet(
        self, line: str, expected_kind: ObservationKind | None
    ) -> None:
        observation = parse_single_line(line)
        assert observation is not None
        assert (observation.destination_address, observation.destination_port) == ("121.4.8.146", 0)
        assert observation.kind is (expected_kind or ObservationKind.OTHER_PACKET)

    @pytest.mark.parametrize(
        ("payload", "expected"), list(MULTIPLE_QUESTION_PAYLOADS.items()), ids=list(MULTIPLE_QUESTION_PAYLOADS)
    )
    def test_returns_one_dns_query_for_every_question_of_a_line(
        self, payload: str, expected: tuple[tuple[str, str], ...]
    ) -> None:
        observations = network.parse_capture_line(build_capture_line(payload))
        assert tuple((item.query_name, item.query_type) for item in observations) == expected
        assert all(item.kind is ObservationKind.DNS_QUERY for item in observations)

    @pytest.mark.parametrize(
        ("payload", "expected_kind"),
        [
            ("UDP, length 1200", ObservationKind.UDP_PACKET),
            ("NTPv4, Client, length 48", ObservationKind.OTHER_PACKET),
        ],
        ids=["UDP, length 1200", "NTPv4, Client, length 48"],
    )
    def test_returns_a_udp_packet_only_for_the_plain_udp_length_payload_and_an_other_packet_for_decoded_ones(
        self, payload: str, expected_kind: ObservationKind
    ) -> None:
        observation = parse_single_line(build_capture_line(payload, destination="47.252.2.77.123"))
        assert observation is not None
        assert observation.kind is expected_kind
        assert observation.destination_address == "47.252.2.77"

    @pytest.mark.parametrize(("line_number", "length"), TRUNCATED_LINE_CASES)
    def test_returns_none_until_the_payload_starts_and_then_an_other_packet_when_the_line_is_truncated(
        self, line_number: int, length: int
    ) -> None:
        line = FIXTURE_LINES[line_number]
        payload_start = line.index("> ") + line[line.index("> ") :].index(": ") + len(": ")
        observation = parse_single_line(line[:length])
        if length < payload_start:
            assert observation is None
        else:
            assert observation is not None
            assert observation.kind is ObservationKind.OTHER_PACKET

    @pytest.mark.parametrize("length", range(TRUNCATED_CONNECTION_FLAGS_END), ids=lambda length: f"length{length}")
    def test_returns_an_other_packet_when_a_truncated_connection_line_stops_before_its_flags(self, length: int) -> None:
        payload_start = TRUNCATED_CONNECTION_LINE.index("Flags")
        observation = parse_single_line(TRUNCATED_CONNECTION_LINE[:length])
        if length < payload_start:
            assert observation is None
        else:
            assert observation is not None
            assert observation.kind is ObservationKind.OTHER_PACKET

    @pytest.mark.parametrize("line", list(HOSTILE_LINES.values()), ids=list(HOSTILE_LINES))
    def test_returns_none_when_the_line_is_hostile(self, line: str) -> None:
        assert parse_single_line(line) is None

    @pytest.mark.parametrize("payload", list(HOSTILE_PAYLOADS.values()), ids=list(HOSTILE_PAYLOADS))
    def test_returns_an_other_packet_for_a_hostile_payload_so_that_the_destination_is_still_matched(
        self, payload: str
    ) -> None:
        observation = parse_single_line(build_capture_line(payload))
        assert observation is not None
        assert observation.kind is ObservationKind.OTHER_PACKET
        assert observation.destination_address == "192.168.77.1"

    @pytest.mark.parametrize(
        ("line", "expected"),
        list(zip(FIXTURE_LINES, FIXTURE_OBSERVATIONS, strict=False)),
        ids=[f"line{number}" for number in range(1, len(FIXTURE_OBSERVATIONS) + 1)],
    )
    def test_returns_the_observation_for_every_line_of_the_fixture(
        self, line: str, expected: NetworkObservation
    ) -> None:
        assert len(FIXTURE_LINES) == len(FIXTURE_OBSERVATIONS) + 1
        assert parse_single_line(line) == expected

    def test_returns_none_for_the_blank_last_line_of_the_fixture(self) -> None:
        assert read_fixture_lines()[-1] == ""
        assert parse_single_line(read_fixture_lines()[-1]) is None

    @pytest.mark.parametrize("destination_port", [53, 5353, 5000, 1, 65535, 0])
    def test_returns_a_dns_query_whatever_the_destination_port(self, destination_port: int) -> None:
        line = build_capture_line("4660+ A? ott.szbboys.com. (33)", destination=f"8.8.8.8.{destination_port}")
        observation = parse_single_line(line)
        assert observation is not None
        assert observation.kind is ObservationKind.DNS_QUERY
        assert observation.destination_port == destination_port

    @pytest.mark.parametrize(
        ("payload", "expected_name", "expected_type"),
        [(payload, name, query_type) for payload, (name, query_type) in LOWER_CASE_NAME_PAYLOADS.items()],
        ids=list(LOWER_CASE_NAME_PAYLOADS),
    )
    def test_returns_a_dns_query_with_a_lower_case_name_without_the_trailing_dot(
        self, payload: str, expected_name: str, expected_type: str
    ) -> None:
        observation = parse_single_line(build_capture_line(payload))
        assert observation is not None
        assert (observation.query_name, observation.query_type) == (expected_name, expected_type)

    @pytest.mark.parametrize(
        ("payload", "expected_kind"),
        [
            ("UDP, length 5", ObservationKind.UDP_PACKET),
            ("Flags [S], seq 1, win 64240, length 0", ObservationKind.TCP_CONNECTION),
        ],
        ids=["UDP_PACKET", "TCP_CONNECTION"],
    )
    def test_returns_none_query_fields_unless_the_kind_is_a_dns_query(
        self, payload: str, expected_kind: ObservationKind
    ) -> None:
        observation = parse_single_line(build_capture_line(payload))
        assert observation is not None
        assert observation.kind is expected_kind
        assert observation.query_name is None
        assert observation.query_type is None

    @pytest.mark.parametrize("flags", ["S", "SEW", "SE", "SW"])
    def test_returns_a_tcp_connection_for_a_syn_with_other_flags_but_no_ack(self, flags: str) -> None:
        observation = parse_single_line(build_capture_line(f"Flags [{flags}], seq 1, win 1, length 0"))
        assert observation is not None
        assert observation.kind is ObservationKind.TCP_CONNECTION

    def test_returns_the_addresses_and_timestamp_as_written(self) -> None:
        observation = parse_single_line(
            build_capture_line(
                "UDP, length 5",
                source="10.1.2.3.1",
                destination="203.0.113.9.2",
                timestamp="2027-01-02 03:04:05.123456789",
            )
        )
        assert observation == NetworkObservation(
            ObservationKind.UDP_PACKET, "2027-01-02 03:04:05.123456789", "10.1.2.3", "203.0.113.9", 2, None, None
        )

    def test_returns_the_observation_for_a_very_long_valid_dns_name(self) -> None:
        long_name = "a" * 100_000 + ".com"
        observation = parse_single_line(build_capture_line(f"4660+ A? {long_name}. (33)"))
        assert observation is not None
        assert observation.query_name == long_name


@pytest.fixture
def write_capture(tmp_path: Path) -> Any:
    def write(content: bytes | str) -> Path:
        capture_path = tmp_path / "capture.txt"
        capture_path.write_bytes(content if isinstance(content, bytes) else content.encode("utf-8"))
        return capture_path

    return write


class TestReadCapture:
    @pytest.mark.parametrize("capture_path", NON_PATH_VALUES, ids=short_id)
    def test_rejects_capture_path_that_is_not_a_path(self, capture_path: Any) -> None:
        with pytest.raises(TypeError, match=r"capture_path must be a Path, got"):
            network.read_capture(capture_path)

    def test_rejects_capture_path_that_contains_a_nul_character(self) -> None:
        with pytest.raises(ValueError, match=r"capture_path must not contain a NUL character"):
            network.read_capture(Path("capture\x00.txt"))

    def test_raises_capture_error_when_the_file_is_missing(self, tmp_path: Path) -> None:
        missing_path = tmp_path / "missing.txt"
        with pytest.raises(NetworkCaptureError, match=r"cannot read capture file.*missing\.txt") as raised:
            network.read_capture(missing_path)
        assert isinstance(raised.value.__cause__, FileNotFoundError)

    def test_raises_capture_error_when_the_path_is_a_directory(self, tmp_path: Path) -> None:
        with pytest.raises(NetworkCaptureError, match=r"cannot read capture file") as raised:
            network.read_capture(tmp_path)
        assert isinstance(raised.value.__cause__, OSError)

    @pytest.mark.skipif(os.geteuid() == 0, reason="root can read any file")
    def test_raises_capture_error_when_the_file_is_unreadable(self, write_capture: Any) -> None:
        capture_path = write_capture("anything\n")
        capture_path.chmod(0)
        try:
            with pytest.raises(NetworkCaptureError, match=r"cannot read capture file.*capture\.txt") as raised:
                network.read_capture(capture_path)
            assert isinstance(raised.value.__cause__, PermissionError)
        finally:
            capture_path.chmod(0o600)

    def test_raises_capture_error_when_reading_fails(self, write_capture: Any) -> None:
        failure = OSError("disk on fire")
        capture_path = write_capture("")
        with (
            mock.patch.object(Path, "read_bytes", side_effect=failure),
            pytest.raises(NetworkCaptureError, match=r"cannot read capture file.*disk on fire") as raised,
        ):
            network.read_capture(capture_path)
        assert raised.value.__cause__ is failure

    def test_raises_runtime_error_when_reading_fails_unexpectedly(self, write_capture: Any) -> None:
        capture_path = write_capture("")
        with (
            mock.patch.object(Path, "read_bytes", side_effect=UNEXPECTED_FAILURE),
            pytest.raises(
                RuntimeError, match=r"unexpected failure while reading capture file.*callee crashed"
            ) as raised,
        ):
            network.read_capture(capture_path)
        assert raised.value.__cause__ is UNEXPECTED_FAILURE
        assert not isinstance(raised.value, NetworkCaptureError)

    def test_raises_runtime_error_when_parse_capture_line_fails_unexpectedly(self, write_capture: Any) -> None:
        capture_path = write_capture(build_capture_line("UDP, length 5") + "\n")
        with (
            mock.patch.object(network, "parse_capture_line", side_effect=UNEXPECTED_FAILURE),
            pytest.raises(
                RuntimeError, match=r"unexpected failure while reading capture file.*callee crashed"
            ) as raised,
        ):
            network.read_capture(capture_path)
        assert raised.value.__cause__ is UNEXPECTED_FAILURE
        assert not isinstance(raised.value, NetworkCaptureError)

    def test_counts_lines_that_cannot_be_classified(self, write_capture: Any) -> None:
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
        observations, unclassified_count = network.read_capture(write_capture(content))
        assert len(observations) == 5
        assert unclassified_count == 3

    def test_returns_a_truncated_last_line_without_a_newline_as_an_other_packet(self, write_capture: Any) -> None:
        content = build_capture_line("UDP, length 5") + "\n" + build_capture_line("4660+ A? ott.szbboys.com. (3")
        observations, unclassified_count = network.read_capture(write_capture(content))
        assert (len(observations), unclassified_count) == (2, 0)
        assert observations[1].kind is ObservationKind.OTHER_PACKET

    def test_counts_lines_with_bytes_that_are_not_utf8(self, write_capture: Any) -> None:
        content = (
            build_capture_line("UDP, length 5").encode("utf-8")
            + b"\n\xff\xfe\xfd\n"
            + build_capture_line("4660+ A? ott\xff.com. (33)").encode("latin-1")
            + b"\n"
        )
        observations, unclassified_count = network.read_capture(write_capture(content))
        assert (len(observations), unclassified_count) == (2, 1)

    def test_keeps_a_carriage_return_inside_a_line_without_splitting_the_line(self, write_capture: Any) -> None:
        first_line = build_capture_line("UDP, length 5")
        second_line = build_capture_line("UDP, length 6")
        observations, unclassified_count = network.read_capture(write_capture(f"{first_line}\r{second_line}\n"))
        assert (len(observations), unclassified_count) == (1, 0)
        assert observations[0].kind is ObservationKind.OTHER_PACKET

    def test_returns_the_observations_of_the_fixture_in_file_order(self) -> None:
        observations, unclassified_count = network.read_capture(FIXTURE_PATH)
        assert observations == FIXTURE_OBSERVATIONS
        assert unclassified_count == 0

    def test_returns_a_tuple_of_observations_and_an_integer(self) -> None:
        observations, unclassified_count = network.read_capture(FIXTURE_PATH)
        assert isinstance(observations, tuple)
        assert type(unclassified_count) is int

    def test_returns_nothing_for_an_empty_file(self, write_capture: Any) -> None:
        assert network.read_capture(write_capture(b"")) == ((), 0)

    def test_returns_nothing_counted_for_blank_lines(self, write_capture: Any) -> None:
        assert network.read_capture(write_capture("\n   \n\t\n\n")) == ((), 0)

    def test_returns_the_observations_when_lines_end_with_carriage_return_and_newline(self, write_capture: Any) -> None:
        content = "\r\n".join(read_fixture_lines())
        observations, unclassified_count = network.read_capture(write_capture(content))
        assert observations == FIXTURE_OBSERVATIONS
        assert unclassified_count == 0

    def test_returns_the_observations_when_the_file_has_no_final_newline(self, write_capture: Any) -> None:
        content = "\n".join(read_fixture_lines()).rstrip("\n")
        observations, unclassified_count = network.read_capture(write_capture(content))
        assert observations == FIXTURE_OBSERVATIONS
        assert unclassified_count == 0


class TestIsExternalAddress:
    @pytest.mark.parametrize("address", NON_STRING_VALUES, ids=short_id)
    def test_rejects_address_that_is_not_a_string(self, address: Any) -> None:
        with pytest.raises(TypeError, match=r"address must be a str, got"):
            network.is_external_address(address)

    @pytest.mark.parametrize("address", BAD_ADDRESSES, ids=lambda address: repr(address[:20]))
    def test_rejects_address_that_is_not_an_ip_address(self, address: str) -> None:
        with pytest.raises(ValueError, match=r"address must be an IPv4 or IPv6 address, got"):
            network.is_external_address(address)

    def test_raises_runtime_error_when_a_called_function_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(network, "ip_address", side_effect=UNEXPECTED_FAILURE),
            pytest.raises(
                RuntimeError, match=r"unexpected failure while classifying address.*callee crashed"
            ) as raised,
        ):
            network.is_external_address("8.8.8.8")
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    @pytest.mark.parametrize("address", LOCAL_ADDRESSES)
    def test_returns_false_for_local_addresses(self, address: str) -> None:
        assert network.is_external_address(address) is False

    @pytest.mark.parametrize(
        "address", ["8.8.8.8", "121.4.8.146", "219.134.163.210", "1.1.1.1", "2001:4860:4860::8888"]
    )
    def test_returns_true_for_internet_addresses(self, address: str) -> None:
        assert network.is_external_address(address) is True


class TestIsSameOrSubdomain:
    @pytest.mark.parametrize("name", NON_STRING_VALUES, ids=short_id)
    def test_rejects_name_that_is_not_a_string(self, name: Any) -> None:
        with pytest.raises(TypeError, match=r"name must be a str, got"):
            network.is_same_or_subdomain(name, "szbboys.com")

    @pytest.mark.parametrize("domain", NON_STRING_VALUES, ids=short_id)
    def test_rejects_domain_that_is_not_a_string(self, domain: Any) -> None:
        with pytest.raises(TypeError, match=r"domain must be a str, got"):
            network.is_same_or_subdomain("ott.szbboys.com", domain)

    def test_rejects_empty_name(self) -> None:
        with pytest.raises(ValueError, match=r"name must not be empty"):
            network.is_same_or_subdomain("", "szbboys.com")

    def test_rejects_empty_domain(self) -> None:
        with pytest.raises(ValueError, match=r"domain must not be empty"):
            network.is_same_or_subdomain("ott.szbboys.com", "")

    @pytest.mark.parametrize(("name", "domain"), NAME_ONLY_LOOKS_LIKE_DOMAIN_CASES, ids=short_id)
    def test_returns_false_when_the_name_only_looks_like_the_domain(self, name: str, domain: str) -> None:
        assert network.is_same_or_subdomain(name, domain) is False

    @pytest.mark.parametrize(("name", "domain"), SAME_OR_SUBDOMAIN_CASES, ids=short_id)
    def test_returns_true_for_the_domain_itself_and_for_subdomains(self, name: str, domain: str) -> None:
        assert network.is_same_or_subdomain(name, domain) is True


NOT_OBSERVATIONS: tuple[Any, ...] = (None, "ott.szbboys.com", 123, DOMAIN_OBSERVABLE, object())


class TestMatchObservation:
    @pytest.mark.parametrize("observation", NOT_OBSERVATIONS, ids=short_id)
    def test_rejects_observation_that_is_not_a_network_observation(self, observation: Any) -> None:
        with pytest.raises(TypeError, match=r"observation must be a NetworkObservation, got"):
            network.match_observation(observation, ())

    @pytest.mark.parametrize("kind", [None, "dns", 1, True], ids=short_id)
    def test_rejects_observation_with_a_kind_that_is_not_an_observation_kind(self, kind: Any) -> None:
        observation: Any = dataclasses.replace(DNS_OBSERVATION, kind=kind)
        with pytest.raises(TypeError, match=r"observation\.kind must be an ObservationKind, got"):
            network.match_observation(observation, ())

    @pytest.mark.parametrize("destination_address", [None, 123, b"1.2.3.4", True], ids=short_id)
    def test_rejects_observation_with_a_destination_address_that_is_not_a_string(
        self, destination_address: Any
    ) -> None:
        observation: Any = dataclasses.replace(TCP_OBSERVATION, destination_address=destination_address)
        with pytest.raises(TypeError, match=r"observation\.destination_address must be a str, got"):
            network.match_observation(observation, ())

    @pytest.mark.parametrize("query_name", [None, 123, b"ott.szbboys.com", True], ids=short_id)
    def test_rejects_dns_observation_with_a_query_name_that_is_not_a_string(self, query_name: Any) -> None:
        observation: Any = dataclasses.replace(DNS_OBSERVATION, query_name=query_name)
        with pytest.raises(TypeError, match=r"observation\.query_name must be a str for a DNS_QUERY, got"):
            network.match_observation(observation, ())

    def test_rejects_dns_observation_with_an_empty_query_name(self) -> None:
        with pytest.raises(ValueError, match=r"observation\.query_name must not be empty"):
            network.match_observation(dataclasses.replace(DNS_OBSERVATION, query_name=""), ())

    @pytest.mark.parametrize("observables", NON_TUPLE_OBSERVABLES, ids=short_id)
    def test_rejects_observables_that_are_not_a_tuple(self, observables: Any) -> None:
        with pytest.raises(TypeError, match=r"observables must be a tuple, got"):
            network.match_observation(DNS_OBSERVATION, observables)

    @pytest.mark.parametrize("item", WRONG_OBSERVABLE_ITEMS, ids=short_id)
    def test_rejects_observables_with_an_item_that_is_not_a_network_observable(self, item: Any) -> None:
        with pytest.raises(TypeError, match=r"observables\[1\] must be a NetworkObservable, got"):
            network.match_observation(DNS_OBSERVATION, (DOMAIN_OBSERVABLE, item))

    @pytest.mark.parametrize("host", [None, 123, b"ott.szbboys.com"], ids=short_id)
    def test_rejects_observables_with_a_host_that_is_not_a_string(self, host: Any) -> None:
        observable: Any = dataclasses.replace(DOMAIN_OBSERVABLE, host=host)
        with pytest.raises(TypeError, match=r"observables\[0\]\.host must be a str, got"):
            network.match_observation(DNS_OBSERVATION, (observable,))

    def test_rejects_observables_with_an_empty_host(self) -> None:
        with pytest.raises(ValueError, match=r"observables\[0\]\.host must not be empty"):
            network.match_observation(DNS_OBSERVATION, (dataclasses.replace(DOMAIN_OBSERVABLE, host=""),))

    @pytest.mark.parametrize(
        ("callee_name", "observation"),
        [
            ("ip_address", DNS_OBSERVATION),
            ("ip_address", TCP_OBSERVATION),
            ("is_same_or_subdomain", DNS_OBSERVATION),
        ],
        ids=["ip_address-dns", "ip_address-tcp", "is_same_or_subdomain-dns"],
    )
    def test_raises_runtime_error_when_a_called_function_fails_unexpectedly(
        self, callee_name: str, observation: NetworkObservation
    ) -> None:
        with (
            mock.patch.object(network, callee_name, side_effect=UNEXPECTED_FAILURE),
            pytest.raises(RuntimeError, match=r"unexpected failure while matching.*callee crashed") as raised,
        ):
            network.match_observation(observation, (DOMAIN_OBSERVABLE,))
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    @pytest.mark.parametrize(
        "observation", [DNS_OBSERVATION, TCP_OBSERVATION, UDP_OBSERVATION], ids=["dns", "tcp", "udp"]
    )
    def test_returns_nothing_when_there_are_no_observables(self, observation: NetworkObservation) -> None:
        assert network.match_observation(observation, ()) == ()

    def test_returns_the_observables_whose_host_is_the_queried_name_or_a_parent_of_it(self) -> None:
        assert network.match_observation(DNS_OBSERVATION, HAND_BUILT_OBSERVABLES) == (
            DOMAIN_OBSERVABLE,
            URL_OBSERVABLE,
            PATTERN_OBSERVABLE,
        )

    def test_returns_the_observables_for_a_query_of_a_subdomain(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name="ota1234model.szbboys.com", query_type="AAAA")
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == (PATTERN_OBSERVABLE,)

    def test_returns_the_observables_for_a_query_in_any_letter_case(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name="MQTT.SZBBOYS.COM")
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == (
            PATTERN_OBSERVABLE,
            SIBLING_OBSERVABLE,
        )

    @pytest.mark.parametrize(
        "query_name", ["github.com", "raw.githubusercontent.com", "api.github.com", "objects.github.com"]
    )
    def test_returns_nothing_for_a_query_of_a_shared_hosting_domain(self, query_name: str) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name=query_name)
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == ()

    @pytest.mark.parametrize(
        "query_name", ["example.org", "evilszbboys.com", "com", "szbboys.com.evil.org", "121.4.8.146"]
    )
    def test_returns_nothing_for_a_query_of_an_unrelated_name(self, query_name: str) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name=query_name)
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == ()

    def test_returns_the_observables_for_the_query_of_a_name_that_is_a_parent_domain_row(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name="szbboys.com")
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == (PATTERN_OBSERVABLE,)

    @pytest.mark.parametrize("observation", [TCP_OBSERVATION, UDP_OBSERVATION], ids=["tcp", "udp"])
    def test_returns_the_observables_whose_host_is_the_ip_address_a_connection_or_packet_reached(
        self, observation: NetworkObservation
    ) -> None:
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == (IP_OBSERVABLE, HOST_PORT_OBSERVABLE)

    @pytest.mark.parametrize("observation_class_port", [1, 80, 22345, 65535])
    def test_returns_the_observables_whatever_the_port_seen(self, observation_class_port: int) -> None:
        observation = dataclasses.replace(TCP_OBSERVATION, destination_port=observation_class_port)
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == (IP_OBSERVABLE, HOST_PORT_OBSERVABLE)

    @pytest.mark.parametrize(
        "observation",
        [
            dataclasses.replace(TCP_OBSERVATION, destination_address="8.8.8.8"),
            dataclasses.replace(UDP_OBSERVATION, destination_address="121.4.8.147"),
            dataclasses.replace(UDP_OBSERVATION, destination_address="121.4.8.14"),
            dataclasses.replace(UDP_OBSERVATION, destination_address="21.4.8.146"),
        ],
        ids=["8.8.8.8", "121.4.8.147", "121.4.8.14", "21.4.8.146"],
    )
    def test_returns_nothing_for_a_connection_to_an_address_that_no_observable_names(
        self, observation: NetworkObservation
    ) -> None:
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == ()

    def test_returns_nothing_for_a_connection_to_an_address_text_that_equals_a_hostname_row(self) -> None:
        observation = dataclasses.replace(TCP_OBSERVATION, destination_address="ott.szbboys.com")
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == ()

    def test_returns_the_observables_whose_host_is_the_ip_address_a_dns_query_was_sent_to(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, destination_address="121.4.8.146", query_name="example.org")
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == (IP_OBSERVABLE, HOST_PORT_OBSERVABLE)

    def test_returns_the_observables_for_any_other_packet_by_its_destination_address(self) -> None:
        observation = dataclasses.replace(UDP_OBSERVATION, kind=ObservationKind.OTHER_PACKET, destination_port=0)
        assert network.match_observation(observation, HAND_BUILT_OBSERVABLES) == (IP_OBSERVABLE, HOST_PORT_OBSERVABLE)

    def test_returns_nothing_for_a_dns_query_of_an_ip_address_row_name(self) -> None:
        observation = dataclasses.replace(DNS_OBSERVATION, query_name="219.134.163.210")
        assert network.match_observation(observation, (OTHER_IP_OBSERVABLE,)) == ()

    def test_returns_a_tuple_in_the_order_of_the_observables(self) -> None:
        observables = (URL_OBSERVABLE, DOMAIN_OBSERVABLE, PATTERN_OBSERVABLE)
        matched = network.match_observation(DNS_OBSERVATION, observables)
        assert isinstance(matched, tuple)
        assert matched == observables


class TestMatchObservations:
    @pytest.mark.parametrize("observations", NON_TUPLE_OBSERVATIONS, ids=short_id)
    def test_rejects_observations_that_are_not_a_tuple(self, observations: Any) -> None:
        with pytest.raises(TypeError, match=r"observations must be a tuple, got"):
            network.match_observations(observations, ())

    @pytest.mark.parametrize("item", WRONG_OBSERVATION_ITEMS, ids=short_id)
    def test_rejects_observations_with_an_item_that_is_not_a_network_observation(self, item: Any) -> None:
        with pytest.raises(TypeError, match=r"observations\[1\] must be a NetworkObservation, got"):
            network.match_observations((DNS_OBSERVATION, item), ())

    @pytest.mark.parametrize("observables", NON_TUPLE_OBSERVABLES, ids=short_id)
    def test_rejects_observables_that_are_not_a_tuple(self, observables: Any) -> None:
        with pytest.raises(TypeError, match=r"observables must be a tuple, got"):
            network.match_observations((DNS_OBSERVATION,), observables)

    @pytest.mark.parametrize("item", WRONG_OBSERVABLE_ITEMS, ids=short_id)
    def test_rejects_observables_with_an_item_that_is_not_a_network_observable(self, item: Any) -> None:
        with pytest.raises(TypeError, match=r"observables\[1\] must be a NetworkObservable, got"):
            network.match_observations((DNS_OBSERVATION,), (DOMAIN_OBSERVABLE, item))

    def test_rejects_observables_with_a_host_that_is_not_a_string(self) -> None:
        observable: Any = dataclasses.replace(DOMAIN_OBSERVABLE, host=None)
        with pytest.raises(TypeError, match=r"observables\[0\]\.host must be a str, got"):
            network.match_observations((DNS_OBSERVATION,), (observable,))

    def test_raises_value_error_when_an_observation_is_malformed(self) -> None:
        malformed = dataclasses.replace(DNS_OBSERVATION, query_name="")
        with pytest.raises(
            ValueError, match=r"observations\[1\] cannot be matched.*query_name must not be empty"
        ) as raised:
            network.match_observations((DNS_OBSERVATION, malformed), HAND_BUILT_OBSERVABLES)
        assert isinstance(raised.value.__cause__, ValueError)

    def test_raises_type_error_when_an_observation_has_a_field_of_the_wrong_type(self) -> None:
        malformed: Any = dataclasses.replace(DNS_OBSERVATION, kind=None)
        with pytest.raises(TypeError, match=r"observations\[1\] cannot be matched.*observation\.kind") as raised:
            network.match_observations((DNS_OBSERVATION, malformed), HAND_BUILT_OBSERVABLES)
        assert isinstance(raised.value.__cause__, TypeError)

    def test_raises_runtime_error_when_match_observation_fails_unexpectedly(self) -> None:
        with (
            mock.patch.object(network, "match_observation", side_effect=UNEXPECTED_FAILURE),
            pytest.raises(
                RuntimeError, match=r"unexpected failure while matching observations\[0\].*callee crashed"
            ) as raised,
        ):
            network.match_observations((DNS_OBSERVATION,), HAND_BUILT_OBSERVABLES)
        assert raised.value.__cause__ is UNEXPECTED_FAILURE

    def test_returns_nothing_when_there_are_no_observations(self) -> None:
        assert network.match_observations((), HAND_BUILT_OBSERVABLES) == ()

    def test_returns_nothing_when_there_are_no_observables(self) -> None:
        assert network.match_observations((DNS_OBSERVATION, TCP_OBSERVATION), ()) == ()

    def test_returns_one_match_per_observation_and_observable_pair_in_observation_order(self) -> None:
        matches = network.match_observations(
            (TCP_OBSERVATION, DNS_OBSERVATION, UDP_OBSERVATION), HAND_BUILT_OBSERVABLES
        )
        assert matches == (
            NetworkMatch(TCP_OBSERVATION, IP_OBSERVABLE),
            NetworkMatch(TCP_OBSERVATION, HOST_PORT_OBSERVABLE),
            NetworkMatch(DNS_OBSERVATION, DOMAIN_OBSERVABLE),
            NetworkMatch(DNS_OBSERVATION, URL_OBSERVABLE),
            NetworkMatch(DNS_OBSERVATION, PATTERN_OBSERVABLE),
            NetworkMatch(UDP_OBSERVATION, IP_OBSERVABLE),
            NetworkMatch(UDP_OBSERVATION, HOST_PORT_OBSERVABLE),
        )

    def test_returns_a_tuple(self) -> None:
        assert isinstance(network.match_observations((DNS_OBSERVATION,), HAND_BUILT_OBSERVABLES), tuple)

    @pytest.mark.parametrize("line", list(PUBLISHED_TABLE_LINES.values()), ids=list(PUBLISHED_TABLE_LINES))
    def test_matches_the_published_table_whatever_shape_tcpdump_prints_the_packet_in(self, line: str) -> None:
        published = load_indicators().network_observables
        observations = network.parse_capture_line(line)
        assert len(observations) > 0
        assert len(network.match_observations(observations, published)) > 0

    def test_returns_the_matches_for_the_fixture_capture(self) -> None:
        observations, _ = network.read_capture(FIXTURE_PATH)
        matches = network.match_observations(observations, HAND_BUILT_OBSERVABLES)
        assert [(match.observation.timestamp, match.observable) for match in matches] == [
            ("2026-11-15 17:15:39.007901", DOMAIN_OBSERVABLE),
            ("2026-11-15 17:15:39.007901", URL_OBSERVABLE),
            ("2026-11-15 17:15:39.007901", PATTERN_OBSERVABLE),
            ("2026-11-15 17:15:39.007951", IP_OBSERVABLE),
            ("2026-11-15 17:15:39.007951", HOST_PORT_OBSERVABLE),
            ("2026-11-15 17:15:39.007980", IP_OBSERVABLE),
            ("2026-11-15 17:15:39.007980", HOST_PORT_OBSERVABLE),
        ]
