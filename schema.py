"""Read and validate an IDS configuration using ``docs/ids-config.schema.json``.

The two public entry points are :func:`load_config` (read a file) and
:func:`parse_config` (parse an already decoded JSON object).  Both return an
:class:`IDSConfig` whose ``rules`` are :class:`MatchRule` objects.

Every matching object inherits from the abstract :class:`Rule` base class and
implements ``matches(packet) -> bool``.  A configured rule is an AND of small
leaf rules (address, protocol, port, regex, ...), so new criteria can be added
by subclassing ``Rule`` without changing the parser.

Packets are duck-typed: rules read ``source_ip``, ``dest_ip``, ``transport``,
``source_port``, ``dest_port`` and ``data`` from either an object or a mapping
(which is exactly what ``packet_parser.Packet`` offers).  Optional ``raw`` /
``raw_bytes`` and ``tcp_flags`` attributes enable raw-packet regexes, packet
size limits and TCP flag checks; see :func:`_raw_bytes`.
"""

from __future__ import annotations

import ipaddress
import json
import re
import time
from abc import ABC, abstractmethod
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from jsonschema import Draft202012Validator

try:
    import pyjson5  # handles the comments/trailing commas in the example config
except ImportError:  # pragma: no cover - pyjson5 is installed in ./.venv
    pyjson5 = None  # type: ignore[assignment]

JSON = Mapping[str, Any] | list[Any] | str | int | float | bool | None
Network = ipaddress.IPv4Network | ipaddress.IPv6Network
Address = ipaddress.IPv4Address | ipaddress.IPv6Address

SCHEMA_PATH = Path(__file__).resolve().parent / "docs" / "ids-config.schema.json"

__all__ = [
    "SCHEMA_PATH",
    "Rule",
    "rule",
    "AddressRule",
    "ProtocolRule",
    "PortRule",
    "RegexRule",
    "TcpFlagsRule",
    "SizeRule",
    "AllOfRule",
    "MatchRule",
    "Threshold",
    "CaptureConfig",
    "LoggingConfig",
    "IDSConfig",
    "Config",
    "load_config",
    "parse_config",
    "validate_config",
]


# ---------------------------------------------------------------------------
# Packet access helpers
# ---------------------------------------------------------------------------

# Alternate spellings accepted for each criterion's packet field.
_SIDES = {
    "source": ("source_ip", "src"),
    "destination": ("dest_ip", "destination_ip", "dst"),
    "source_port": ("source_port", "sport"),
    "destination_port": ("dest_port", "destination_port", "dport"),
}

_PROTOCOL_NUMBERS = {1: "icmp", 6: "tcp", 17: "udp", 58: "icmpv6"}
_FLAG_BITS = {
    "FIN": 0x01,
    "SYN": 0x02,
    "RST": 0x04,
    "PSH": 0x08,
    "ACK": 0x10,
    "URG": 0x20,
    "ECE": 0x40,
    "CWR": 0x80,
}
_REGEX_FLAGS = {"i": re.IGNORECASE, "m": re.MULTILINE, "s": re.DOTALL, "x": re.VERBOSE}


def _value(packet: Any, *names: str, default: Any = None) -> Any:
    """Read the first available attribute/key from a packet-like object."""
    for name in names:
        if isinstance(packet, Mapping) and name in packet:
            return packet[name]
        if hasattr(packet, name):
            return getattr(packet, name)
    return default


def _as_ip(value: Any) -> Address | None:
    """Turn a packet address (string or ``(version, address)``) into an IP."""
    if value is None:
        return None
    if isinstance(value, (list, tuple)) and len(value) == 2:
        version, address = value
        if version == 4 and isinstance(address, (list, tuple)):
            address = ".".join(str(part) for part in address)
        value = address
    try:
        return ipaddress.ip_address(value)
    except ValueError:
        return None


def _network(value: Any, context: str) -> Network | None:
    """Parse one configured address/CIDR; ``None`` means the sentinel 'any'."""
    if value == "any":
        return None
    try:
        return ipaddress.ip_network(value, strict=False)
    except ValueError as exc:
        raise ValueError(f"{context}: invalid address {value!r}") from exc


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return list(value) if isinstance(value, (list, tuple)) else [value]


def _raw_bytes(packet: Any) -> bytes:
    """Full packet bytes, if supplied (parsed packets only carry the payload)."""
    raw = _value(packet, "raw", "raw_bytes", default=b"")
    if isinstance(raw, (bytes, bytearray, memoryview)):
        return bytes(raw)
    return b""


def _text(value: Any, *, encoding: str = "utf-8") -> str:
    """Decode bytes for regex matching without failing on binary content."""
    if isinstance(value, str):
        return value
    if value is None:
        return ""
    return bytes(value).decode(encoding, errors="replace")


def _packet_protocols(packet: Any) -> set[str]:
    names: set[str] = set()
    transport = _value(packet, "transport", "protocol", "proto")
    if isinstance(transport, str):
        names.add(transport.lower())
    elif isinstance(transport, int):
        if transport in _PROTOCOL_NUMBERS:
            names.add(_PROTOCOL_NUMBERS[transport])
    for extra in _as_list(_value(packet, "protocols")):
        if isinstance(extra, str):
            names.add(extra.lower())
    for side in ("source", "destination"):
        ip = _as_ip(_value(packet, *_SIDES[side]))
        if ip is not None:
            names.update({"ip", "ipv4" if ip.version == 4 else "ipv6"})
    return names


def _packet_tcp_flags(packet: Any) -> set[str]:
    flags = _value(packet, "tcp_flags")
    if isinstance(flags, int):
        return {name for name, bit in _FLAG_BITS.items() if flags & bit}
    if flags is not None:
        items = [flags] if isinstance(flags, str) else _as_list(flags)
        return {str(item).strip().upper() for item in items}

    # No explicit flags: read the TCP header from a full Ethernet frame.
    frame = _raw_bytes(packet)
    if len(frame) < 14:
        return set()
    ethertype = int.from_bytes(frame[12:14], "big")
    if ethertype == 0x0800:  # IPv4
        if len(frame) < 34 or frame[23] != 6:
            return set()
        offset = 14 + (frame[14] & 0x0F) * 4
    elif ethertype == 0x86DD:  # IPv6 (without extension headers)
        if len(frame) < 54 or frame[20] != 6:
            return set()
        offset = 54
    else:
        return set()
    if len(frame) < offset + 14:
        return set()
    bits = frame[offset + 13] & 0x3F
    return {name for name, bit in _FLAG_BITS.items() if bits & bit}


def _packet_size(packet: Any) -> int:
    size = _value(packet, "size")
    if isinstance(size, int):
        return size
    raw = _raw_bytes(packet)
    if raw:
        return len(raw)
    return len(_value(packet, "data", "payload", default=b"") or b"")


# ---------------------------------------------------------------------------
# Rule hierarchy
# ---------------------------------------------------------------------------


class Rule(ABC):
    """Abstract base class: anything that can decide if a packet matches.

    Subclasses implement :meth:`matches`, which must return a ``bool``.
    """

    @abstractmethod
    def matches(self, packet: Any) -> bool:
        """Return ``True`` when *packet* satisfies this rule."""


# Lowercase alias for code that prefers the spelling used in the docs.
rule = Rule


@dataclass(frozen=True)
class AddressRule(Rule):
    """Match a source/destination against include and exclude CIDR blocks."""

    side: str
    include: tuple[Network, ...] | None = None  # None means 'any'
    exclude: tuple[Network, ...] = ()

    def matches(self, packet: Any) -> bool:
        ip = _as_ip(_value(packet, *_SIDES[self.side]))
        if ip is None:
            return False
        if self.include is not None and not any(ip in net for net in self.include):
            return False
        return not any(ip in net for net in self.exclude)


@dataclass(frozen=True)
class ProtocolRule(Rule):
    """Match a packet's protocol against one or more allowed names."""

    protocols: frozenset[str]

    def matches(self, packet: Any) -> bool:
        if "any" in self.protocols:
            return True
        return bool(self.protocols & _packet_protocols(packet))


@dataclass(frozen=True)
class PortRule(Rule):
    """Match a source/destination port against inclusive ranges."""

    side: str
    ranges: tuple[tuple[int, int], ...]

    def matches(self, packet: Any) -> bool:
        port = _value(packet, *_SIDES[self.side])
        try:
            port = int(port)
        except (TypeError, ValueError):
            return False
        return any(low <= port <= high for low, high in self.ranges)


@dataclass(frozen=True)
class RegexRule(Rule):
    """Search packet payload, raw bytes, or either for a regular expression."""

    pattern: re.Pattern[str]
    target: str = "payload"
    negate: bool = False

    def matches(self, packet: Any) -> bool:
        texts: list[str] = []
        if self.target in ("payload", "any"):
            texts.append(_text(_value(packet, "data", "payload", default=b"")))
        if self.target in ("packet", "any"):
            texts.append(_text(_raw_bytes(packet), encoding="latin-1"))
        found = any(self.pattern.search(text) for text in texts)
        return not found if self.negate else found


@dataclass(frozen=True)
class TcpFlagsRule(Rule):
    """Require all listed TCP flags to be set."""

    flags: frozenset[str]

    def matches(self, packet: Any) -> bool:
        return self.flags <= _packet_tcp_flags(packet)


@dataclass(frozen=True)
class SizeRule(Rule):
    """Require the packet size to fall within optional bounds."""

    minimum: int | None = None
    maximum: int | None = None

    def matches(self, packet: Any) -> bool:
        size = _packet_size(packet)
        return (self.minimum is None or size >= self.minimum) and (
            self.maximum is None or size <= self.maximum
        )


@dataclass(frozen=True)
class AllOfRule(Rule):
    """Composite rule: all child rules must match (logical AND)."""

    children: tuple[Rule, ...]

    def matches(self, packet: Any) -> bool:
        return all(child.matches(packet) for child in self.children)


@dataclass
class Threshold:
    """Rolling window used to delay an alert until ``count`` matches occur."""

    count: int
    window: int
    _times: deque[float] = field(default_factory=deque, init=False, repr=False)

    def record(self, now: float | None = None) -> bool:
        """Record one match; return whether the threshold has been reached."""
        now = time.monotonic() if now is None else now
        self._times.append(now)
        cutoff = now - self.window
        while self._times and self._times[0] < cutoff:
            self._times.popleft()
        return len(self._times) >= self.count


@dataclass
class MatchRule(Rule):
    """A configured rule: metadata, an AND of criteria, and an optional threshold."""

    id: str
    criteria: AllOfRule
    name: str | None = None
    description: str | None = None
    enabled: bool = True
    threshold: Threshold | None = None

    def criteria_matches(self, packet: Any) -> bool:
        """Check only the packet criteria, ignoring ``enabled``/``threshold``."""
        return self.criteria.matches(packet)

    def matches(self, packet: Any) -> bool:
        """Whether this (enabled) rule matches the packet, before throttling."""
        return self.enabled and self.criteria_matches(packet)

    def should_alert(self, packet: Any, *, now: float | None = None) -> bool:
        """Match, honour the threshold, and record a hit when it fires."""
        if not self.matches(packet):
            return False
        return self.threshold is None or self.threshold.record(now)


@dataclass(frozen=True)
class CaptureConfig:
    """Packet source: exactly one of ``interface`` or ``pcap_file``."""

    interface: str | None = None
    pcap_file: str | None = None
    filter: str | None = None
    snaplen: int = 65535
    promiscuous: bool = True


@dataclass(frozen=True)
class LoggingConfig:
    """Where alerts and diagnostic messages are written."""

    level: str = "info"
    format: str = "text"
    file: str | None = None
    alert_file: str | None = None


@dataclass
class IDSConfig:
    """Fully parsed configuration."""

    version: str
    capture: CaptureConfig
    rules: list[MatchRule]
    logging: LoggingConfig = field(default_factory=LoggingConfig)

    def enabled_rules(self) -> list[MatchRule]:
        return [rule for rule in self.rules if rule.enabled]

    def rule_by_id(self, rule_id: str) -> MatchRule | None:
        return next((rule for rule in self.rules if rule.id == rule_id), None)


# Convenient shorter name for callers.
Config = IDSConfig


# ---------------------------------------------------------------------------
# Parsing / validation
# ---------------------------------------------------------------------------


def _decode_json(text: str) -> Any:
    if pyjson5 is not None:
        return pyjson5.decode(text)
    return json.loads(text)  # pragma: no cover


def validate_config(data: JSON, schema_path: str | Path = SCHEMA_PATH) -> None:
    """Validate a decoded config against the JSON Schema.

    Raises ``jsonschema.ValidationError`` on the first violation.
    """
    schema = json.loads(Path(schema_path).read_text(encoding="utf-8"))
    Draft202012Validator(schema).validate(data)


def _parse_address_spec(spec: JSON, side: str) -> AddressRule:
    if isinstance(spec, Mapping):
        include, exclude = spec.get("include"), spec.get("exclude")
    else:
        include, exclude = spec, None

    # 'any' (alone or in a list) means no restriction on that side.
    include_values = _as_list(include)
    include_nets = (
        None
        if not include_values or "any" in include_values
        else tuple(_network(value, f"{side}: include") for value in include_values)
    )
    exclude_nets = tuple(
        net
        for value in _as_list(exclude)
        if (net := _network(value, f"{side}: exclude")) is not None
    )
    return AddressRule(side=side, include=include_nets, exclude=exclude_nets)


def _parse_ports(spec: JSON) -> tuple[tuple[int, int], ...]:
    if isinstance(spec, Mapping):
        return ((int(spec["min"]), int(spec["max"])),)

    ranges: list[tuple[int, int]] = []
    for atom in _as_list(spec):
        if isinstance(atom, int):
            ranges.append((atom, atom))
        else:
            for part in str(atom).split(","):
                low, _, high = part.strip().partition("-")
                ranges.append((int(low), int(high) if high else int(low)))
    return tuple(ranges)


def _parse_regex(spec: JSON) -> RegexRule:
    if isinstance(spec, str):
        pattern, target, flags, negate = spec, "payload", [], False
    else:
        pattern = spec["pattern"]
        target = spec.get("target", "payload")
        flags = spec.get("flags", [])
        negate = spec.get("negate", False)

    options = 0
    for flag in flags:
        options |= _REGEX_FLAGS[flag]
    try:
        compiled = re.compile(pattern, options)
    except re.error as exc:
        raise ValueError(f"invalid regular expression {pattern!r}: {exc}") from exc
    return RegexRule(pattern=compiled, target=target, negate=negate)


def _parse_rule(data: Mapping[str, Any]) -> MatchRule:
    match = data["match"]
    criteria: list[Rule] = []

    if "source" in match:
        criteria.append(_parse_address_spec(match["source"], "source"))
    if "destination" in match:
        criteria.append(_parse_address_spec(match["destination"], "destination"))
    if "protocol" in match:
        criteria.append(ProtocolRule(frozenset(_as_list(match["protocol"]))))
    if "source_port" in match:
        criteria.append(PortRule("source_port", _parse_ports(match["source_port"])))
    if "destination_port" in match:
        criteria.append(PortRule("destination_port", _parse_ports(match["destination_port"])))
    if "regex" in match:
        criteria.append(_parse_regex(match["regex"]))
    if "min_packet_size" in match or "max_packet_size" in match:
        criteria.append(
            SizeRule(
                minimum=match.get("min_packet_size"), maximum=match.get("max_packet_size")
            )
        )
    if "tcp_flags" in match:
        criteria.append(TcpFlagsRule(frozenset(match["tcp_flags"])))

    threshold_data = data.get("threshold")
    threshold = (
        Threshold(count=threshold_data["count"], window=threshold_data["window"])
        if threshold_data is not None
        else None
    )
    return MatchRule(
        id=data["id"],
        criteria=AllOfRule(tuple(criteria)),
        name=data.get("name"),
        description=data.get("description"),
        enabled=data.get("enabled", True),
        threshold=threshold,
    )


def parse_config(
    data: JSON, *, schema_path: str | Path = SCHEMA_PATH
) -> IDSConfig:
    """Validate and turn a decoded configuration object into an :class:`IDSConfig`."""
    if not isinstance(data, Mapping):
        raise TypeError("configuration must be a JSON object")
    validate_config(data, schema_path)

    capture_data = data["capture"]
    logging_data = data.get("logging", {})
    return IDSConfig(
        version=data["version"],
        capture=CaptureConfig(
            interface=capture_data.get("interface"),
            pcap_file=capture_data.get("pcap_file"),
            filter=capture_data.get("filter"),
            snaplen=capture_data.get("snaplen", 65535),
            promiscuous=capture_data.get("promiscuous", True),
        ),
        logging=LoggingConfig(
            level=logging_data.get("level", "info"),
            format=logging_data.get("format", "text"),
            file=logging_data.get("file"),
            alert_file=logging_data.get("alert_file"),
        ),
        rules=[_parse_rule(rule) for rule in data["rules"]],
    )


def load_config(
    path: str | Path, *, schema_path: str | Path = SCHEMA_PATH
) -> IDSConfig:
    """Read a JSON (or JSON-with-comments) config file and parse it."""
    text = Path(path).read_text(encoding="utf-8")
    return parse_config(_decode_json(text), schema_path=schema_path)
