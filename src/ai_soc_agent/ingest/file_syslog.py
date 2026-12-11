"""Loader for RFC 3164 syslog files."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterator

from ai_soc_agent.core.errors import IngestError
from ai_soc_agent.ingest.base import LogSource, RawEvent

# RFC 3164: <PRI>TIMESTAMP HOSTNAME TAG[PID]: MSG
# PRI (<digits>) is optional in practice.
_RFC3164 = re.compile(
    r"^(?:<(?P<priority>\d{1,3})>)?"
    r"(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<hostname>\S+)\s+"
    r"(?P<tag>[^\[\s:]+)"
    r"(?:\[(?P<pid>\d+)\])?"
    r":\s*"
    r"(?P<message>.*)$"
)


class SyslogLoader(LogSource):
    """Loads an RFC 3164 syslog file, one event per non-empty line."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def read(self) -> Iterator[RawEvent]:
        try:
            text = self._path.read_text(encoding="utf-8")
        except OSError as exc:
            raise IngestError(f"Cannot read {self._path}: {exc}") from exc

        for lineno, line in enumerate(text.splitlines(), start=1):
            line = line.rstrip()
            if not line:
                continue
            m = _RFC3164.match(line)
            if m is None:
                raise IngestError(
                    f"{self._path}:{lineno}: line does not match RFC 3164 — {line!r}"
                )
            event: RawEvent = {
                "hostname": m.group("hostname"),
                "tag": m.group("tag"),
                "message": m.group("message"),
                "raw_timestamp": m.group("timestamp"),
            }
            if m.group("priority") is not None:
                pri = int(m.group("priority"))
                event["facility"] = pri >> 3
                event["severity"] = pri & 0x7
            if m.group("pid") is not None:
                event["pid"] = int(m.group("pid"))
            yield event
