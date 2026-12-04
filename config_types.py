from collections.abc import Mapping
from dataclasses import dataclass

type JSON = Mapping[str, JSON] | list[JSON] | str | int | float | bool | None

@dataclass(frozen=True)
class ConfigError:
    message: str
    trace: str
