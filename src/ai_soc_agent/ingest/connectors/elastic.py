"""Elasticsearch / OpenSearch connector — stub.

Design intent: Elasticsearch uses a query DSL (JSON over HTTP). Results
are paginated via search_after or scroll API. The real implementation
will POST to /_search with a date-range filter, extract hits._source,
and yield them. Unlike Splunk, ES results are ECS-aligned when the
data comes from Elastic Agent or Filebeat, which reduces mapper work.
"""
from __future__ import annotations

from typing import Iterator

from ai_soc_agent.ingest.base import LogSource, RawEvent


class ElasticConnector(LogSource):
    """Streams documents from an Elasticsearch / OpenSearch index."""

    def __init__(self, url: str, index: str, api_key: str) -> None:
        self._url = url
        self._index = index
        self._api_key = api_key

    def read(self) -> Iterator[RawEvent]:
        raise NotImplementedError(
            "ElasticConnector is not yet implemented. "
            "Export NDJSON from Kibana Discover and use JsonlLoader."
        )
