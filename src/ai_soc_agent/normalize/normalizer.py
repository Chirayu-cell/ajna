"""Normalizer core — registry-based dispatch from raw dicts to LogEvent.

Adding a new mapper requires only:
  1. Create normalize/mappers/<name>.py and call @register("<source-type>").
  2. Import the module in normalize/__init__.py.
This file never needs to change.
"""
from __future__ import annotations

from typing import Callable

from ai_soc_agent.core.errors import NormalizationError
from ai_soc_agent.core.schema import LogEvent

MapperFn = Callable[[dict], LogEvent]

_REGISTRY: dict[str, MapperFn] = {}


def register(source_type: str) -> Callable[[MapperFn], MapperFn]:
    """Class/function decorator: register a mapper for the named source type."""

    def _decorator(fn: MapperFn) -> MapperFn:
        _REGISTRY[source_type] = fn
        return fn

    return _decorator


def normalize(raw: dict, source_type: str) -> LogEvent:
    """Map a raw event dict to a canonical LogEvent via the registered mapper."""
    mapper = _REGISTRY.get(source_type)
    if mapper is None:
        known = ", ".join(sorted(_REGISTRY)) or "(none registered)"
        raise NormalizationError(
            f"No mapper registered for source_type={source_type!r}. "
            f"Known types: {known}"
        )
    try:
        return mapper(raw)
    except (KeyError, ValueError, TypeError) as exc:
        raise NormalizationError(
            f"Mapper {source_type!r} failed: {exc}"
        ) from exc


def registered_types() -> list[str]:
    """Return sorted list of registered source-type names."""
    return sorted(_REGISTRY)
