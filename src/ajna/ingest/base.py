"""Abstract base for all log sources."""
from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Iterator

RawEvent = dict[str, object]


class LogSource(ABC):
    @abstractmethod
    def read(self) -> Iterator[RawEvent]:
        """Yield raw parsed events as plain dicts. No normalization."""
        ...
