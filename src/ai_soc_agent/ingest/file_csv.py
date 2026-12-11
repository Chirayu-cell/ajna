"""Loader for CSV log files with a header row."""
from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Iterator

from ai_soc_agent.core.errors import IngestError
from ai_soc_agent.ingest.base import LogSource, RawEvent


class CsvLoader(LogSource):
    """Loads a CSV file. Requires a header row; yields one dict per data row."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def read(self) -> Iterator[RawEvent]:
        try:
            text = self._path.read_text(encoding="utf-8")
        except OSError as exc:
            raise IngestError(f"Cannot read {self._path}: {exc}") from exc

        reader = csv.DictReader(io.StringIO(text))
        if reader.fieldnames is None:
            raise IngestError(
                f"{self._path}: CSV file is empty or has no header row"
            )

        for lineno, row in enumerate(reader, start=2):
            # csv.DictReader uses None as the key when a row has more fields
            # than the header — that indicates a malformed file.
            if None in row:
                raise IngestError(
                    f"{self._path}:{lineno}: row has more columns than the header"
                )
            yield dict(row)
