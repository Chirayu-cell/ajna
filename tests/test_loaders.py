"""Tests for all four file-based log loaders."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ai_soc_agent.core.errors import IngestError
from ai_soc_agent.ingest.file_csv import CsvLoader
from ai_soc_agent.ingest.file_json import JsonArrayLoader, JsonlLoader
from ai_soc_agent.ingest.file_syslog import SyslogLoader

FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# JSONL loader
# ---------------------------------------------------------------------------


class TestJsonlLoader:
    def test_happy_path(self):
        events = list(JsonlLoader(FIXTURES / "sample.jsonl").read())
        assert len(events) == 3
        assert events[0]["@timestamp"] == "2024-04-28T10:00:00Z"
        assert events[0]["agent"]["name"] == "web-server-01"

    def test_malformed_raises(self, tmp_path):
        bad = tmp_path / "bad.jsonl"
        bad.write_text('{"valid": 1}\nnot-json-at-all\n{"valid": 3}\n')
        with pytest.raises(IngestError, match="invalid JSON"):
            list(JsonlLoader(bad).read())

    def test_non_object_line_raises(self, tmp_path):
        bad = tmp_path / "scalar.jsonl"
        bad.write_text('"just a string"\n')
        with pytest.raises(IngestError, match="expected JSON object"):
            list(JsonlLoader(bad).read())

    def test_empty_lines_skipped(self, tmp_path):
        f = tmp_path / "spaced.jsonl"
        f.write_text('\n{"a": 1}\n\n{"b": 2}\n\n')
        events = list(JsonlLoader(f).read())
        assert len(events) == 2

    def test_missing_file_raises(self, tmp_path):
        with pytest.raises(IngestError, match="Cannot read"):
            list(JsonlLoader(tmp_path / "ghost.jsonl").read())


# ---------------------------------------------------------------------------
# JSON array loader
# ---------------------------------------------------------------------------


class TestJsonArrayLoader:
    def test_happy_path(self):
        events = list(JsonArrayLoader(FIXTURES / "sample.json").read())
        assert len(events) == 2
        assert events[0]["userPrincipalName"] == "alice@contoso.com"
        assert events[1]["status"]["errorCode"] == 50126

    def test_malformed_json_raises(self, tmp_path):
        bad = tmp_path / "bad.json"
        bad.write_text("{not valid json}")
        with pytest.raises(IngestError, match="invalid JSON"):
            list(JsonArrayLoader(bad).read())

    def test_top_level_object_raises(self, tmp_path):
        bad = tmp_path / "object.json"
        bad.write_text('{"key": "value"}')
        with pytest.raises(IngestError, match="expected a JSON array"):
            list(JsonArrayLoader(bad).read())

    def test_array_with_non_object_raises(self, tmp_path):
        bad = tmp_path / "mixed.json"
        bad.write_text('[{"a": 1}, "oops"]')
        with pytest.raises(IngestError, match="expected JSON object"):
            list(JsonArrayLoader(bad).read())


# ---------------------------------------------------------------------------
# CSV loader
# ---------------------------------------------------------------------------


class TestCsvLoader:
    def test_happy_path(self):
        events = list(CsvLoader(FIXTURES / "sample.csv").read())
        assert len(events) == 3
        assert events[0]["hostname"] == "proxy-01"
        assert events[0]["source_ip"] == "203.0.113.10"

    def test_all_header_keys_present(self):
        events = list(CsvLoader(FIXTURES / "sample.csv").read())
        expected_keys = {
            "timestamp", "hostname", "source_ip", "destination_ip",
            "destination_port", "action", "user", "process",
        }
        assert set(events[0].keys()) == expected_keys

    def test_extra_columns_raise(self, tmp_path):
        bad = tmp_path / "bad.csv"
        bad.write_text("a,b\n1,2,3\n")
        with pytest.raises(IngestError, match="more columns than the header"):
            list(CsvLoader(bad).read())

    def test_empty_file_raises(self, tmp_path):
        bad = tmp_path / "empty.csv"
        bad.write_text("")
        with pytest.raises(IngestError, match="empty or has no header row"):
            list(CsvLoader(bad).read())


# ---------------------------------------------------------------------------
# Syslog loader
# ---------------------------------------------------------------------------


class TestSyslogLoader:
    def test_happy_path(self):
        events = list(SyslogLoader(FIXTURES / "sample.syslog").read())
        assert len(events) == 4
        assert events[0]["hostname"] == "webserver01"
        assert events[0]["tag"] == "sshd"
        assert events[0]["facility"] == 4   # <34> → facility 4 (auth)
        assert events[0]["severity"] == 2   # <34> → severity 2 (crit)
        assert events[0]["pid"] == 1234

    def test_no_pri_parses(self):
        events = list(SyslogLoader(FIXTURES / "sample.syslog").read())
        # Line 4 has no <PRI>
        no_pri = events[3]
        assert "facility" not in no_pri
        assert no_pri["tag"] == "sshd"

    def test_malformed_raises(self, tmp_path):
        bad = tmp_path / "bad.syslog"
        bad.write_text("this is not a valid syslog line at all\n")
        with pytest.raises(IngestError, match="RFC 3164"):
            list(SyslogLoader(bad).read())

    def test_empty_lines_skipped(self, tmp_path):
        f = tmp_path / "spaced.syslog"
        f.write_text(
            "\n<34>Apr 28 10:00:00 host sshd[1]: msg\n\n"
        )
        events = list(SyslogLoader(f).read())
        assert len(events) == 1
