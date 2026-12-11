"""Wazuh API connector — stub with interface pinned.

Design intent: Wazuh exposes a REST API that returns JSON alerts. The
real implementation will poll /wazuh/api/v1/alerts with pagination and
stream results into the pipeline. The file-based path (file_json.py
reading Wazuh JSONL exports) is the production path for this phase;
this connector exists so the interface contract is visible before we
need to implement it.
"""
from __future__ import annotations

from typing import Iterator

from ai_soc_agent.ingest.base import LogSource, RawEvent


class WazuhConnector(LogSource):
    """Streams alerts from a live Wazuh manager via its REST API."""

    def __init__(self, base_url: str, api_key: str) -> None:
        self._base_url = base_url
        self._api_key = api_key

    def read(self) -> Iterator[RawEvent]:
        raise NotImplementedError(
            "WazuhConnector is not yet implemented. "
            "Use JsonlLoader with a Wazuh JSONL export for now."
        )
