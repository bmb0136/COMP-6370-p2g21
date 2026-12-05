import datetime
from abc import ABC, abstractmethod
from collections.abc import Mapping
from typing import override
from packet_parser import Packet
from rules import RuleBase
from config_types import JSON, ConfigError


class AlertBase(ABC):
    enabled: bool

    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    @classmethod
    def parse(cls, json: JSON, trace: str = "root") -> list[ConfigError] | AlertBase:
        if not isinstance(json, Mapping):
            return [ConfigError("Expected object", trace)]

        if not "kind" in json:
            return [ConfigError("Missing 'kind' field", trace)]

        kind = json["kind"]
        if not isinstance(kind, str):
            return [ConfigError("'kind' must be a string", f"{trace}.kind")]

        enabled = json.get("enabled", True)
        if not isinstance(enabled, bool):
            return [ConfigError("'enabled' must be a boolean", f"{trace}.enabled")]

        factory: type[AlertBase]
        match kind:
            case "stdout":
                factory = StdoutAlert
            case "file":
                factory = FileAlert
            case _:
                return [ConfigError(f"Unknown alert kind '{kind}'", f"{trace}.kind")]

        a = factory(enabled)
        if (errs := a.populate(json, trace)) is not None:
            return errs
        return a

    @abstractmethod
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        raise NotImplementedError

    def log(self, packet: Packet, rule: RuleBase) -> None:
        if self.enabled:
            self._log(packet, rule)

    @abstractmethod
    def _log(self, packet: Packet, rule: RuleBase) -> None:
        raise NotImplementedError


class StdoutAlert(AlertBase):
    @override
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        return None

    @override
    def _log(self, packet: Packet, rule: RuleBase) -> None:
        print(f"[{datetime.datetime.now()}] Matched {rule.name}: {packet.data}")


class FileAlert(AlertBase):
    path: str

    @override
    def populate(self, json: JSON, trace: str) -> list[ConfigError] | None:
        if "path" not in json:
            return [ConfigError("Missing 'path' field", trace)]

        path = json["path"]
        if not isinstance(path, str):
            return [ConfigError("'path' must be a string", f"{trace}.path")]

        if not path:
            return [ConfigError("'path' cannot be empty", f"{trace}.path")]

        self.path = path
        return None

    @override
    def _log(self, packet: Packet, rule: RuleBase) -> None:
        timestamp = datetime.datetime.now()
        with open(self.path, "a", encoding="utf-8") as file:
            file.write(f"[{timestamp}] Matched {rule.name}: {packet.data}\n")
