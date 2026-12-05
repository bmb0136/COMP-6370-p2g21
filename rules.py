import ipaddress
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping
from config_types import ConfigError, JSON, has_no_errors
from packet_parser import IP, Packet, TransportProtocol
from typing import Literal, TypeGuard, override

class RuleBase(ABC):
    name: str
    enabled: bool
    invert: bool

    def __init__(self, name: str, enabled: bool, invert: bool):
        self.name = name
        self.enabled = enabled
        self.invert = invert

    @classmethod
    def parse(cls, json: JSON, trace: str="root") -> RuleBase | list[ConfigError]:
        if not isinstance(json, Mapping):
            return [ConfigError("Expected object", trace)]

        if not "kind" in json:
            return [ConfigError("Missing 'kind' field", trace)]

        kind = json["kind"]
        if not isinstance(kind, str):
            return [ConfigError("'kind' must be a string", f"{trace}.kind")]

        if not "name" in json:
            return [ConfigError("Missing 'name' field", trace)]
        name = json["name"]
        if not isinstance(name, str):
            return [ConfigError("'name' must be a string", f"{trace}.name")]

        enabled = json.get("enabled", True)
        if not isinstance(enabled, bool):
            return [ConfigError("'enabled' must be a boolean", f"{trace}.enabled")]

        invert = json.get("invert", False)
        if not isinstance(invert, bool):
            return [ConfigError("'invert' must be a boolean", f"{trace}.invert")]

        factory: type[RuleBase]
        match kind:
            case "ip":
                factory = IPRule
            case "regex":
                factory = RegexRule
            case "port":
                factory = PortRule
            case "and":
                factory = AndRule
            case "or":
                factory = OrRule
            case _:
                return [ConfigError(f"Unknown rule kind '{kind}'", f"{trace}.kind")]

        rule = factory(name, enabled, invert)
        if (err := rule.populate(json, trace)):
            return err
        
        return rule

    @abstractmethod
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        raise NotImplemented

    def matches(self, packet: Packet) -> bool:
        return self.enabled and (self._matches(packet) ^ self.invert)

    @abstractmethod
    def _matches(self, packet: Packet) -> bool:
        raise NotImplemented

type CIDR = tuple[Literal[4] | Literal[6], bytes, int]

def _parse_cidr(s: str, trace: str) -> CIDR | ConfigError:
    parts = s.split("/")
    if len(parts) != 2:
        return ConfigError("CIDR string must have one /", trace)

    raw_addres, raw_prefix = parts
    if not raw_prefix.isascii() or not raw_prefix.isdigit():
        return ConfigError("CIDR prefix must be a non-negative integer", trace)

    try:
        address = ipaddress.ip_address(raw_addres)
    except ValueError:
        return ConfigError("Invalid CIDR address", trace)

    try:
        prefix = int(raw_prefix)
    except ValueError:
        return ConfigError("Invalid CIDR address", trace)

    max_prefix = address.max_prefixlen
    if prefix > max_prefix:
        return ConfigError(f"CIDR prefix must be between 0 and {max_prefix}", trace)

    if isinstance(address, ipaddress.IPv4Address):
        return (4, address.packed, prefix)

    return (6, address.packed, prefix)
    
def _match_cidr(ip: IP, cidr: CIDR) -> bool:
    if ip[0] != cidr[0]:
        return False

    if ip[0] == 4:
        packed = bytes(ip[1])
    else:
        packed = ipaddress.ip_address(ip[1]).packed

    bits_left = cidr[2]
    i = 0
    while bits_left > 0:
        mask = (0xFF << (8 - min(bits_left, 8))) & 0xFF
        if (mask & packed[i]) != (mask & cidr[1][i]):
            return False
        i += 1
        bits_left -= 8

    return True

class IPRule(RuleBase):
    source: CIDR | None
    dest: CIDR | None

    @override
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        if not isinstance(json, Mapping):
            return [ConfigError("Expected object", trace)]

        source = None
        dest = None

        if "source" in json:
            source = json["source"]
            if not isinstance(source, str):
                return [ConfigError(f"'source' must be a string", f"{trace}.source")]

        if "dest" in json:
            dest = json["dest"]
            if not isinstance(dest, str):
                return [ConfigError(f"'dest' must be a string", f"{trace}.dest")]

        if source is None and dest is None:
            return [ConfigError(f"Must specify either 'source', 'dest', or both", trace)]

        if source is not None:
            source = _parse_cidr(source, f"{trace}.source")
            if isinstance(source, ConfigError):
                return [source]

        if dest is not None:
            dest = _parse_cidr(dest, f"{trace}.dest")
            if isinstance(dest, ConfigError):
                return [dest]

        self.source = source
        self.dest = dest

    @override
    def _matches(self, packet: Packet) -> bool:
        match (self.source is not None, self.dest is not None):
            case (False, True):
                assert self.dest is not None
                return _match_cidr(packet.dest_ip, self.dest)
            case (True, False):
                assert self.source is not None
                return _match_cidr(packet.source_ip, self.source)
            case (True, True):
                assert self.source is not None
                assert self.dest is not None
                return _match_cidr(packet.source_ip, self.source) and _match_cidr(packet.dest_ip, self.dest)
            case _:
                raise RuntimeError("BUG: IPRule.source and IPRule.dest were both None!")

class RegexRule(RuleBase):
    pattern: re.Pattern[bytes]

    @override
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        if not isinstance(json, Mapping):
            return [ConfigError("Expected object", trace)]

        if "pattern" not in json:
            return [ConfigError("Missing 'pattern' field", trace)]
        pattern = json["pattern"]
        if not isinstance(pattern, str):
            return [ConfigError("'pattern' must be a string", f"{trace}.pattern")]

        try:
            # use bytes pattern
            self.pattern = re.compile(pattern.encode())
        except:
            return [ConfigError("Invalid pattern", f"{trace}.pattern")]

    @override
    def _matches(self, packet: Packet) -> bool:
        return bool(re.search(self.pattern, packet.data))

def _is_all_ints[T](xs: list[T]) -> TypeGuard[list[int]]:
    return all(isinstance(x, int) for x in xs)

class PortRule(RuleBase):
    mode: Literal["source", "dest"]
    protocol: TransportProtocol
    ports: list[int]

    @override
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        if not isinstance(json, Mapping):
            return [ConfigError("Expected object", trace)]

        if "mode" not in json:
            return [ConfigError("Missing 'mode' field", trace)]
        mode = json["mode"]
        if not isinstance(mode, str):
            return [ConfigError("'mode' should be a string", f"{trace}.mode")]
        if mode != "source" and mode != "dest":
            return [ConfigError("'mode' should be either 'source' or 'dest'", f"{trace}.mode")]
        self.mode = mode
        
        has_tcp = "tcp" in json
        has_udp = "udp" in json
        match (has_tcp, has_udp):
            case (True, True):
                return [ConfigError("Only either 'tcp' or 'udp' may be specified, not both", trace)]
            case (True, False):
                key = "tcp"
                self.protocol = "TCP"
            case (False, True):
                key = "udp"
                self.protocol = "UDP"
            case (False, False):
                return [ConfigError("Missing either 'tcp' or 'udp'", trace)]



        ports = json[key]
        if not isinstance(ports, list):
            return [ConfigError(f"'{key}' must be a list", f"{trace}.{key}")]

        errors = [
            ConfigError(f"Port mut be an integer from 1-65535", f"{trace}.{key}[{i}]")
            for i, p in enumerate(ports)
            if not (isinstance(p, int) and (1 <= p <= 65535))
        ]
        if len(errors) > 0:
            return errors

        # Help type checker narrow list type
        assert _is_all_ints(ports)

        self.ports = ports

    @override
    def _matches(self, packet: Packet) -> bool:
        if self.mode == "source":
            port = packet.source_port
        else:
            port = packet.dest_port

        return packet.transport == self.protocol and port in self.ports

def _populate_children(json: JSON, trace: str) -> tuple[Literal[True], list[RuleBase]] | tuple[Literal[False], list[ConfigError]]:
    if not isinstance(json, Mapping):
        return False, [ConfigError("Expected object", trace)]

    if "children" not in json:
        return False, [ConfigError("Missing 'children' field", trace)]
    children = json["children"]
    if not isinstance(children, list):
        return False, [ConfigError("'children' must be a list", f"{trace}.children")]

    children = [RuleBase.parse(c, f"{trace}.children[{i}]") for i, c in enumerate(children)]

    errors = [e for errors in children if isinstance(errors, list) for e in errors]
    if len(errors) > 0:
        return False, errors

    # Help type checker narrow list element type
    assert has_no_errors(children)

    return True, children

class AndRule(RuleBase):
    children: list[RuleBase]

    @override
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        # Cannot unpack tuple (type checker won't narrow correct list type)
        t = _populate_children(json, trace)
        if t[0] is True:
            self.children = t[1]
        else:
            return t[1]

    @override
    def _matches(self, packet: Packet) -> bool:
        return all(r.matches(packet) for r in self.children)

class OrRule(RuleBase):
    children: list[RuleBase]

    @override
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        # Cannot unpack tuple (type checker won't narrow correct list type)
        t = _populate_children(json, trace)
        if t[0] is True:
            self.children = t[1]
        else:
            return t[1]

    @override
    def _matches(self, packet: Packet) -> bool:
        return any(r.matches(packet) for r in self.children)
