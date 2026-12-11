"""Splunk REST/SPL connector — stub.

Design intent: Splunk uses a job-polling model — submit a search job,
poll until done, then page through results. The real implementation
will use Splunk's REST API (/services/search/jobs) with SPL queries.
Unlike Wazuh, Splunk results come back as XML or JSON depending on the
output mode; plan for JSON (output_mode=json).
"""
from __future__ import annotations

from typing import Iterator

from ai_soc_agent.ingest.base import LogSource, RawEvent


class SplunkConnector(LogSource):
    """Streams search results from a Splunk instance via its REST API."""

    def __init__(self, base_url: str, token: str) -> None:
        self._base_url = base_url
        self._token = token

    def read(self) -> Iterator[RawEvent]:
        raise NotImplementedError(
            "SplunkConnector is not yet implemented. "
            "Export a CSV/JSON from Splunk and use the file loaders."
        )
