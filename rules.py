import ipaddress
import re
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from json_type import JSON
from packet_parser import Packet
from typing import Literal, override

@dataclass(frozen=True)
class RuleError:
    message: str
    trace: str

class RuleBase(ABC):
    name: str
    enabled: bool
    invert: bool

    def __init__(self, name: str, enabled: bool, invert: bool):
        self.name = name
        self.enabled = enabled
        self.invert = invert

    @classmethod
    def parse(cls, json: JSON, trace: str="root") -> RuleBase | list[RuleError]:
        if not isinstance(json, Mapping):
            return [RuleError("Expected object", trace)]

        if not "kind" in json:
            return [RuleError("Missing 'kind' field", trace)]

        kind = json["kind"]
        if not isinstance(kind, str):
            return [RuleError("'kind' must be a string", f"{trace}.kind")]

        if not "name" in json:
            return [RuleError("Missing 'name' field", trace)]
        name = json["name"]
        if not isinstance(name, str):
            return [RuleError("'name' must be a string", f"{trace}.name")]

        enabled = json.get("enabled", True)
        if not isinstance(enabled, bool):
            return [RuleError("'enabled' must be a boolean", f"{trace}.enabled")]

        invert = json.get("invert", True)
        if not isinstance(invert, bool):
            return [RuleError("'invert' must be a boolean", f"{trace}.invert")]

        factory: type[RuleBase]
        match kind:
            case "ip":
                factory = IPRule
            case "regex":
                factory = RegexRule
            case "and":
                factory = AndRule
            case "or":
                factory = OrRule
            case _:
                return [RuleError(f"Unknown rule kind '{kind}'", f"{trace}.kind")]

        rule = factory(name, enabled, invert)
        if (err := rule.populate(json, trace)):
            return err
        
        return rule

    @abstractmethod
    def populate(self, json: JSON, trace: str) -> list[RuleError] | None:
        raise NotImplemented

    def matches(self, packet: Packet) -> bool:
        return self.enabled and (self._matches(packet) ^ self.invert)

    @abstractmethod
    def _matches(self, packet: Packet) -> bool:
        raise NotImplemented

type CIDR = tuple[Literal[4] | Literal[6], bytes, int]

def _parse_cidr(s: str, trace: str) -> CIDR | RuleError:
    parts = s.split("/")
    if len(parts) != 2:
        return RuleError("CIDR string must have one /", trace)

    raw_addres, raw_prefix = parts
    if not raw_prefix.isascii() or not raw_prefix.isdigit():
        return RuleError("CIDR prefix must be a non-negative integer", trace)

    try:
        address = ipaddress.ip_address(raw_addres)
    except ValueError:
        return RuleError("Invalid CIDR address", trace)

    try:
        prefix = int(raw_prefix)
    except ValueError:
        return RuleError("Invalid CIDR address", trace)

    max_prefix = address.max_prefixlen
    if prefix > max_prefix:
        return RuleError(f"CIDR prefix must be between 0 and {max_prefix}", trace)

    if isinstance(address, ipaddress.IPv4Address):
        return (4, address.packed, prefix)

    return (6, address.packed, prefix)
    
    

class IPRule(RuleBase):
    source: CIDR | None
    dest: CIDR | None

    @override
    def populate(self, json: JSON, trace: str) -> list[RuleError] | None:
        if not isinstance(json, Mapping):
            return [RuleError("Expected object", trace)]

        source = None
        dest = None

        if "source" in json:
            source = json["source"]
            if not isinstance(source, str):
                return [RuleError(f"'source' must be a string", f"{trace}.source")]

        if "dest" in json:
            dest = json["dest"]
            if not isinstance(dest, str):
                return [RuleError(f"'dest' must be a string", f"{trace}.dest")]

        if source is None and dest is None:
            return [RuleError(f"Must specify either 'source', 'dest', or both", trace)]

        if source is not None:
            source = _parse_cidr(source, f"{trace}.source")
            if isinstance(source, RuleError):
                return [source]

        if dest is not None:
            dest = _parse_cidr(dest, f"{trace}.dest")
            if isinstance(dest, RuleError):
                return [dest]

        self.source = source
        self.dest = dest

    @override
    def _matches(self, packet: Packet) -> bool:
        raise NotImplemented

class RegexRule(RuleBase):
    pattern: re.Pattern[bytes]

    @override
    def populate(self, json: JSON, trace: str) -> list[RuleError] | None:
        if not isinstance(json, Mapping):
            return [RuleError("Expected object", trace)]

        if "pattern" not in json:
            return [RuleError("Missing 'pattern' field", trace)]
        pattern = json["pattern"]
        if not isinstance(pattern, str):
            return [RuleError("'pattern' must be a string", f"{trace}.pattern")]

        try:
            # use bytes pattern
            self.pattern = re.compile(pattern.encode())
        except:
            return [RuleError("Invalid pattern", f"{trace}.pattern")]

    @override
    def _matches(self, packet: Packet) -> bool:
        raise NotImplemented

class AndRule(RuleBase):
    children: list[RuleBase]

    @override
    def populate(self, json: JSON, trace: str) -> list[RuleError] | None:
        if not isinstance(json, Mapping):
            return [RuleError("Expected object", trace)]

        if "children" not in json:
            return [RuleError("Missing 'children' field", trace)]
        children = json["children"]
        if not isinstance(children, list):
            return [RuleError("'children' must be a list", f"{trace}.children")]

        children = [RuleBase.parse(c, f"{trace}.children[{i}]") for i, c in enumerate(children)]
        if any(isinstance(x, list) for x in children):
            errors = [x for x in children if isinstance(x, list)]
            return [e for lst in errors for e in lst]

    @override
    def _matches(self, packet: Packet) -> bool:
        raise NotImplemented

class OrRule(RuleBase):
    @override
    def populate(self, json: JSON, trace: str) -> list[RuleError] | None:
        if not isinstance(json, Mapping):
            return [RuleError("Expected object", trace)]

        if "children" not in json:
            return [RuleError("Missing 'children' field", trace)]
        children = json["children"]
        if not isinstance(children, list):
            return [RuleError("'children' must be a list", f"{trace}.children")]

        children = [RuleBase.parse(c, f"{trace}.children[{i}]") for i, c in enumerate(children)]
        if any(isinstance(x, list) for x in children):
            errors = [x for x in children if isinstance(x, list)]
            return [e for lst in errors for e in lst]

    @override
    def _matches(self, packet: Packet) -> bool:
        raise NotImplemented
