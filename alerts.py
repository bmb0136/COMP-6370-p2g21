import datetime
from abc import ABC, abstractmethod
from collections.abc import Mapping
from dataclasses import dataclass
from typing import override
from json_type import JSON
from packet_parser import Packet
from rules import RuleBase

@dataclass(frozen=True)
class AlertError:
    message: str
    trace: str

class AlertBase(ABC):
    enabled: bool

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    @classmethod
    def parse(cls, json: JSON, trace: str="root") -> list[AlertError] | AlertBase:
        if not isinstance(json, Mapping):
            return [AlertError("Expected object", trace)]

        if not "kind" in json:
            return [AlertError("Missing 'kind' field", trace)]

        kind = json["kind"]
        if not isinstance(kind, str):
            return [AlertError("'kind' must be a string", f"{trace}.kind")]

        enabled = json.get("enabled", True)
        if not isinstance(enabled, bool):
            return [AlertError("'enabled' must be a boolean", f"{trace}.enabled")]

        factory: type[AlertBase]
        match kind:
            case "stdout":
                factory = StdoutAlert
            case "file":
                factory = FileAlert
            case _:
                return [AlertError(f"Unknown alert kind '{kind}'", f"{trace}.kind")]

        a = factory(enabled)
        if (errs := a.populate(json, trace)) is not None:
            return errs
        return a
    
    @abstractmethod
    def populate(self, json: JSON, trace: str) -> list[AlertError] | None:
        raise NotImplemented

    def log(self, packet: Packet, rule: RuleBase) -> None:
        if self.enabled:
            self._log(packet, rule)

    @abstractmethod
    def _log(self, packet: Packet, rule: RuleBase) -> None:
        raise NotImplemented

class StdoutAlert(AlertBase):
    @override
    def populate(self, json: JSON, trace: str) -> list[AlertError] | None:
        return None

    @override
    def _log(self, packet: Packet, rule: RuleBase) -> None:
        print(f"[{datetime.datetime.now()}] Matched {rule.name}: {packet.data}")

class FileAlert(AlertBase):
    path: str

    @override
    def populate(self, json: JSON, trace: str) -> list[AlertError] | None:
        raise NotImplemented

    @override
    def _log(self, packet: Packet, rule: RuleBase) -> None:
        raise NotImplemented
