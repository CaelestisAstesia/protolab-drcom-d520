"""D520 decision events and conversion of offline evidence to JSON."""
import json
from dataclasses import asdict, is_dataclass
from enum import Enum
from ipaddress import IPv4Address
from typing import Any, Protocol


class TraceSink(Protocol):
    def emit(
        self,
        event: str,
        *,
        operation: str | None = None,
        endpoint: tuple[str, int] | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        ...


class NullTraceSink:
    def emit(
        self,
        event: str,
        *,
        operation: str | None = None,
        endpoint: tuple[str, int] | None = None,
        details: dict[str, Any] | None = None,
    ) -> None:
        return None


def to_json_value(value: Any) -> Any:
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, bytes):
        return value.hex()
    if isinstance(value, IPv4Address):
        return str(value)
    if isinstance(value, Enum):
        return to_json_value(value.value)
    if is_dataclass(value) and not isinstance(value, type):
        return to_json_value(asdict(value))
    if isinstance(value, dict):
        return {str(key): to_json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [to_json_value(item) for item in value]
    if isinstance(value, set):
        converted = [to_json_value(item) for item in value]
        return sorted(converted, key=lambda item: json.dumps(
            item, ensure_ascii=False, sort_keys=True))
    raise TypeError(f"unsupported trace value: {type(value).__name__}")
