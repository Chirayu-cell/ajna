"""Loaders for JSON log files: line-delimited (JSONL) and JSON array."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterator

from ai_soc_agent.core.errors import IngestError
from ai_soc_agent.ingest.base import LogSource, RawEvent


class JsonlLoader(LogSource):
    """Loads line-delimited JSON (JSONL / NDJSON), one object per line."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def read(self) -> Iterator[RawEvent]:
        try:
            text = self._path.read_text(encoding="utf-8")
        except OSError as exc:
            raise IngestError(f"Cannot read {self._path}: {exc}") from exc

        for lineno, line in enumerate(text.splitlines(), start=1):
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError as exc:
                raise IngestError(
                    f"{self._path}:{lineno}: invalid JSON — {exc}"
                ) from exc
            if not isinstance(obj, dict):
                raise IngestError(
                    f"{self._path}:{lineno}: expected JSON object, "
                    f"got {type(obj).__name__}"
                )
            yield obj


class JsonArrayLoader(LogSource):
    """Loads a JSON file whose top-level value is an array of objects."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def read(self) -> Iterator[RawEvent]:
        try:
            text = self._path.read_text(encoding="utf-8")
        except OSError as exc:
            raise IngestError(f"Cannot read {self._path}: {exc}") from exc

        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            raise IngestError(f"{self._path}: invalid JSON — {exc}") from exc

        if not isinstance(data, list):
            raise IngestError(
                f"{self._path}: expected a JSON array at the top level, "
                f"got {type(data).__name__}"
            )

        for idx, obj in enumerate(data):
            if not isinstance(obj, dict):
                raise IngestError(
                    f"{self._path}[{idx}]: expected JSON object, "
                    f"got {type(obj).__name__}"
                )
            yield obj
