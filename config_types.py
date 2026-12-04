from collections.abc import Mapping
from dataclasses import dataclass
from typing import TypeGuard

type JSON = Mapping[str, JSON] | list[JSON] | str | int | float | bool | None

@dataclass(frozen=True)
class ConfigError:
    message: str
    trace: str

def has_no_errors[T](xs: list[T | list[ConfigError]]) -> TypeGuard[list[T]]:
    return all(not isinstance(x, list) for x in xs)
