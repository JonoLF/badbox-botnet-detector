"""Read a tcpdump capture of what the box sends and match it against the published network observables.

Only IPv4 lines ("IP a > b") are read. A line of an IPv6 packet ("IP6 ...") is counted as not classified.
"""

import re
from dataclasses import dataclass
from enum import Enum
from ipaddress import ip_address
from pathlib import Path

from videostrong_botnet_detector.indicators import NetworkObservable

# 36 of the published URL rows live on these hosts. Many unrelated software projects use them, so a lookup of one
# of them says nothing about the box.
SHARED_HOSTS = frozenset({"github.com", "raw.githubusercontent.com"})

MAXIMUM_PORT = 65535
ADDRESS_PATTERN = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3}"
CAPTURE_LINE_PATTERN = re.compile(
    rf"(?P<timestamp>[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}\.[0-9]{{6,9}}) "
    rf"IP (?P<source_address>{ADDRESS_PATTERN})(?:\.(?P<source_port>[0-9]{{1,5}}))? > "
    rf"(?P<destination_address>{ADDRESS_PATTERN})(?:\.(?P<destination_port>[0-9]{{1,5}}))?: (?P<payload>.*)"
)
# The port is missing on a later fragment and on an ICMP packet, so such a packet is read with port 0.
NO_PORT = 0
DNS_HEADER_PATTERN = re.compile(r"[!-~]+ (?:\[[^\]]*\] )*")
# One question: the type, an optional class such as CHAOS or (QM), then the name. Each match is anchored, so a long
# hostile payload cannot make the search slow.
DNS_QUESTION_PATTERN = re.compile(
    r"(?P<query_type>[A-Za-z0-9]+)(?: (?:\((?:QM|QU)\)|[A-Z][A-Z0-9]*))?\? (?P<query_name>[!-~]+)\. "
)
DNS_LENGTH_PATTERN = re.compile(r"\([0-9]+\)")
UDP_PAYLOAD_PATTERN = re.compile(r"UDP, length [0-9]+")
TCP_SYN_PAYLOAD_PATTERN = re.compile(r"Flags \[(?=[A-Z]*S)[A-Z]+\],.*")


class NetworkCaptureError(RuntimeError):
    """Raised when the capture file cannot be read."""


class ObservationKind(Enum):
    """What the box did: look up a name, open a TCP connection, send a UDP packet or send any other packet.

    OTHER_PACKET is every packet that tcpdump decoded in another way, such as NTP or QUIC, so its destination address
    is still matched.
    """

    DNS_QUERY = "dns_query"
    TCP_CONNECTION = "tcp_connection"
    UDP_PACKET = "udp_packet"
    OTHER_PACKET = "other_packet"


@dataclass(frozen=True)
class NetworkObservation:
    """One packet the box sent, as recorded in the capture."""

    kind: ObservationKind
    timestamp: str
    source_address: str
    destination_address: str
    destination_port: int
    query_name: str | None
    query_type: str | None


@dataclass(frozen=True)
class NetworkMatch:
    """A packet the box sent that matches a published network observable."""

    observation: NetworkObservation
    observable: NetworkObservable


def find_dns_questions(payload: str) -> list[tuple[str, str]]:
    """Return (lower-case name, type) for every question of a DNS query payload, or [] when it is not a DNS query."""
    header_match = DNS_HEADER_PATTERN.match(payload)
    if header_match is None:
        return []
    questions: list[tuple[str, str]] = []
    position = header_match.end()
    while True:
        question_match = DNS_QUESTION_PATTERN.match(payload, position)
        if question_match is None:
            break
        questions.append((question_match["query_name"].lower(), question_match["query_type"]))
        position = question_match.end()
    if not questions or DNS_LENGTH_PATTERN.fullmatch(payload, position) is None:
        return []
    return questions


def parse_capture_line(line: str) -> tuple[NetworkObservation, ...]:
    """Return one observation per DNS question, or one for any other IPv4 packet; () when the line is not one."""
    if not isinstance(line, str):
        raise TypeError(f"line must be a str, got {type(line).__name__}: {line!r}")
    if "\n" in line:
        raise ValueError(f"line must not contain a newline, got {line[:200]!r}")

    line_match = CAPTURE_LINE_PATTERN.fullmatch(line)
    if line_match is None:
        return ()
    source_address = line_match["source_address"]
    destination_address = line_match["destination_address"]
    source_port = int(line_match["source_port"] or NO_PORT)
    destination_port = int(line_match["destination_port"] or NO_PORT)
    if source_port > MAXIMUM_PORT or destination_port > MAXIMUM_PORT:
        return ()

    try:
        ip_address(source_address)
        ip_address(destination_address)
    except ValueError:
        # The text has the shape of an address but is not one, such as 999.1.1.1, so the line is not classifiable.
        return ()
    except Exception as error:
        raise RuntimeError(f"unexpected failure while parsing capture line {line[:200]!r}: {error!r}") from error

    def build_observation(kind: ObservationKind, query_name: str | None, query_type: str | None) -> NetworkObservation:
        return NetworkObservation(
            kind=kind,
            timestamp=line_match["timestamp"],
            source_address=source_address,
            destination_address=destination_address,
            destination_port=destination_port,
            query_name=query_name,
            query_type=query_type,
        )

    payload = line_match["payload"]
    dns_questions = find_dns_questions(payload)
    if dns_questions:
        return tuple(
            build_observation(ObservationKind.DNS_QUERY, query_name, query_type)
            for query_name, query_type in dns_questions
        )
    if UDP_PAYLOAD_PATTERN.fullmatch(payload) is not None:
        return (build_observation(ObservationKind.UDP_PACKET, None, None),)
    if TCP_SYN_PAYLOAD_PATTERN.fullmatch(payload) is not None:
        return (build_observation(ObservationKind.TCP_CONNECTION, None, None),)
    # Any other payload still names the destination, and a published address must match whatever tcpdump decoded.
    return (build_observation(ObservationKind.OTHER_PACKET, None, None),)


def read_capture(capture_path: Path) -> tuple[tuple[NetworkObservation, ...], int]:
    """Return the observations in a capture file, in file order, and the count of non-blank lines not classified."""
    if not isinstance(capture_path, Path):
        raise TypeError(f"capture_path must be a Path, got {type(capture_path).__name__}: {capture_path!r}")
    if "\x00" in str(capture_path):
        raise ValueError(f"capture_path must not contain a NUL character, got {str(capture_path)!r}")

    try:
        capture_text = capture_path.read_bytes().decode("utf-8", errors="replace")
    except OSError as error:
        raise NetworkCaptureError(f"cannot read capture file {capture_path}: {error}") from error
    except Exception as error:
        raise RuntimeError(f"unexpected failure while reading capture file {capture_path}: {error!r}") from error

    observations: list[NetworkObservation] = []
    unclassified_line_count = 0
    try:
        # Split on newlines only: str.splitlines would also split on characters a hostile device may put in a name.
        for raw_line in capture_text.split("\n"):
            line = raw_line.rstrip("\r")
            if not line.strip():
                continue
            line_observations = parse_capture_line(line)
            if not line_observations:
                unclassified_line_count += 1
            observations.extend(line_observations)
    except Exception as error:
        raise RuntimeError(f"unexpected failure while reading capture file {capture_path}: {error!r}") from error
    return tuple(observations), unclassified_line_count


def is_external_address(address: str) -> bool:
    """Return whether the address is outside local chatter: not private, loopback, link-local, multicast or unset."""
    if not isinstance(address, str):
        raise TypeError(f"address must be a str, got {type(address).__name__}: {address!r}")

    try:
        parsed_address = ip_address(address)
    except ValueError as error:
        raise ValueError(f"address must be an IPv4 or IPv6 address, got {address[:200]!r}") from error
    except Exception as error:
        raise RuntimeError(f"unexpected failure while classifying address {address[:200]!r}: {error!r}") from error

    # The limited broadcast address 255.255.255.255 counts as private in the ipaddress module.
    return not (
        parsed_address.is_private
        or parsed_address.is_loopback
        or parsed_address.is_link_local
        or parsed_address.is_multicast
        or parsed_address.is_unspecified
    )


def is_same_or_subdomain(name: str, domain: str) -> bool:
    """Return whether name is domain or a subdomain of it, ignoring letter case."""
    if not isinstance(name, str):
        raise TypeError(f"name must be a str, got {type(name).__name__}: {name!r}")
    if not isinstance(domain, str):
        raise TypeError(f"domain must be a str, got {type(domain).__name__}: {domain!r}")
    if not name:
        raise ValueError("name must not be empty")
    if not domain:
        raise ValueError("domain must not be empty")

    lower_case_name = name.lower()
    lower_case_domain = domain.lower()
    return lower_case_name == lower_case_domain or lower_case_name.endswith("." + lower_case_domain)


def match_observation(
    observation: NetworkObservation, observables: tuple[NetworkObservable, ...]
) -> tuple[NetworkObservable, ...]:
    """Return the observables that one observation matches: by IP address, and also by name for a DNS query."""
    if not isinstance(observation, NetworkObservation):
        raise TypeError(f"observation must be a NetworkObservation, got {type(observation).__name__}: {observation!r}")
    if not isinstance(observation.kind, ObservationKind):
        raise TypeError(
            f"observation.kind must be an ObservationKind, got {type(observation.kind).__name__}: {observation.kind!r}"
        )
    if not isinstance(observation.destination_address, str):
        raise TypeError(
            f"observation.destination_address must be a str, "
            f"got {type(observation.destination_address).__name__}: {observation.destination_address!r}"
        )
    dns_query_name: str | None = None
    if observation.kind is ObservationKind.DNS_QUERY:
        if not isinstance(observation.query_name, str):
            raise TypeError(
                f"observation.query_name must be a str for a DNS_QUERY, "
                f"got {type(observation.query_name).__name__}: {observation.query_name!r}"
            )
        if not observation.query_name:
            raise ValueError("observation.query_name must not be empty")
        dns_query_name = observation.query_name
    if not isinstance(observables, tuple):
        raise TypeError(f"observables must be a tuple, got {type(observables).__name__}: {observables!r}")
    for index, observable in enumerate(observables):
        if not isinstance(observable, NetworkObservable):
            raise TypeError(
                f"observables[{index}] must be a NetworkObservable, got {type(observable).__name__}: {observable!r}"
            )
        if not isinstance(observable.host, str):
            raise TypeError(
                f"observables[{index}].host must be a str, got {type(observable.host).__name__}: {observable.host!r}"
            )
        if not observable.host:
            raise ValueError(f"observables[{index}].host must not be empty")

    matched_observables: list[NetworkObservable] = []
    try:
        for observable in observables:
            try:
                ip_address(observable.host)
            except ValueError:
                host_is_ip_address = False
            else:
                host_is_ip_address = True

            if host_is_ip_address:
                # Every kind of packet, a DNS query too, is matched by the address it was sent to.
                is_match = observable.host == observation.destination_address
            elif dns_query_name is not None:
                is_match = observable.host not in SHARED_HOSTS and is_same_or_subdomain(dns_query_name, observable.host)
            else:
                is_match = False
            if is_match:
                matched_observables.append(observable)
    except Exception as error:
        raise RuntimeError(
            f"unexpected failure while matching a {observation.kind.name} observation: {error!r}"
        ) from error
    return tuple(matched_observables)


def match_observations(
    observations: tuple[NetworkObservation, ...], observables: tuple[NetworkObservable, ...]
) -> tuple[NetworkMatch, ...]:
    """Return a match for every pair of an observation and an observable that match, in observation order."""
    if not isinstance(observations, tuple):
        raise TypeError(f"observations must be a tuple, got {type(observations).__name__}: {observations!r}")
    for index, observation in enumerate(observations):
        if not isinstance(observation, NetworkObservation):
            raise TypeError(
                f"observations[{index}] must be a NetworkObservation, got {type(observation).__name__}: {observation!r}"
            )
    if not isinstance(observables, tuple):
        raise TypeError(f"observables must be a tuple, got {type(observables).__name__}: {observables!r}")
    for index, observable in enumerate(observables):
        if not isinstance(observable, NetworkObservable):
            raise TypeError(
                f"observables[{index}] must be a NetworkObservable, got {type(observable).__name__}: {observable!r}"
            )
        if not isinstance(observable.host, str):
            raise TypeError(
                f"observables[{index}].host must be a str, got {type(observable.host).__name__}: {observable.host!r}"
            )

    matches: list[NetworkMatch] = []
    for index, observation in enumerate(observations):
        try:
            matched_observables = match_observation(observation, observables)
        except TypeError as error:
            raise TypeError(f"observations[{index}] cannot be matched: {error}") from error
        except ValueError as error:
            raise ValueError(f"observations[{index}] cannot be matched: {error}") from error
        except Exception as error:
            raise RuntimeError(f"unexpected failure while matching observations[{index}]: {error!r}") from error
        matches.extend(
            NetworkMatch(observation=observation, observable=observable) for observable in matched_observables
        )
    return tuple(matches)
