from collections.abc import Mapping

type JSON = Mapping[str, JSON] | list[JSON] | str | int | float | bool | None
