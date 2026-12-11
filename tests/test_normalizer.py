"""Tests for the normalizer registry and all three built-in mappers."""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from ai_soc_agent.core.errors import NormalizationError
from ai_soc_agent.core.schema import LogEvent
from ai_soc_agent.ingest.file_json import JsonArrayLoader, JsonlLoader
from ai_soc_agent.ingest.file_syslog import SyslogLoader
from ai_soc_agent.normalize import normalize, registered_types

FIXTURES = Path(__file__).parent / "fixtures"


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------


class TestRegistry:
    def test_all_three_types_registered(self):
        types = registered_types()
        assert "wazuh" in types
        assert "azure-signin" in types
        assert "syslog" in types

    def test_unknown_type_raises(self):
        with pytest.raises(NormalizationError, match="No mapper registered"):
            normalize({"@timestamp": "2024-01-01T00:00:00Z"}, "not-a-real-type")


# ---------------------------------------------------------------------------
# Wazuh mapper
# ---------------------------------------------------------------------------


class TestWazuhMapper:
    def _load(self) -> list[LogEvent]:
        raws = list(JsonlLoader(FIXTURES / "sample.jsonl").read())
        return [normalize(r, "wazuh") for r in raws]

    def test_returns_log_events(self):
        events = self._load()
        assert all(isinstance(e, LogEvent) for e in events)

    def test_timestamp_parsed(self):
        events = self._load()
        assert events[0].timestamp == datetime(2024, 4, 28, 10, 0, 0, tzinfo=timezone.utc)

    def test_host_mapped(self):
        events = self._load()
        assert events[0].host is not None
        assert events[0].host.name == "web-server-01"
        assert events[0].host.ip == ["10.0.0.1"]

    def test_source_ip_mapped(self):
        events = self._load()
        assert events[0].source is not None
        assert events[0].source.ip == "1.2.3.4"

    def test_destination_port_mapped(self):
        events = self._load()
        assert events[0].destination is not None
        assert events[0].destination.port == 22

    def test_process_name_mapped(self):
        events = self._load()
        assert events[0].process is not None
        assert events[0].process.name == "sshd"

    def test_event_action_from_rule(self):
        events = self._load()
        assert events[0].event is not None
        assert events[0].event.action == "SSH authentication failed"

    def test_user_mapped(self):
        events = self._load()
        assert events[0].user is not None
        assert events[0].user.name == "root"

    def test_raw_preserved(self):
        events = self._load()
        assert events[0].raw["@timestamp"] == "2024-04-28T10:00:00Z"

    def test_unmapped_has_rule_level(self):
        events = self._load()
        assert events[0].unmapped["rule.level"] == 5

    def test_missing_timestamp_raises(self):
        with pytest.raises(NormalizationError):
            normalize({"agent": {"name": "x"}}, "wazuh")


# ---------------------------------------------------------------------------
# Azure sign-in mapper
# ---------------------------------------------------------------------------


class TestAzureSigninMapper:
    def _load(self) -> list[LogEvent]:
        raws = list(JsonArrayLoader(FIXTURES / "sample.json").read())
        return [normalize(r, "azure-signin") for r in raws]

    def test_returns_log_events(self):
        events = self._load()
        assert all(isinstance(e, LogEvent) for e in events)

    def test_timestamp_parsed(self):
        events = self._load()
        assert events[0].timestamp == datetime(2024, 4, 28, 10, 0, 0, tzinfo=timezone.utc)

    def test_user_mapped(self):
        events = self._load()
        assert events[0].user is not None
        assert events[0].user.name == "alice@contoso.com"

    def test_source_ip_mapped(self):
        events = self._load()
        assert events[0].source is not None
        assert events[0].source.ip == "203.0.113.10"

    def test_event_action_from_app(self):
        events = self._load()
        assert events[0].event is not None
        assert events[0].event.action == "Microsoft Office 365"

    def test_outcome_success(self):
        events = self._load()
        assert events[0].event.outcome == "success"

    def test_outcome_failure(self):
        events = self._load()
        assert events[1].event.outcome == "failure"

    def test_category_is_authentication(self):
        events = self._load()
        assert events[0].event.category == ["authentication"]

    def test_host_from_device_detail(self):
        events = self._load()
        assert events[0].host is not None
        assert events[0].host.name == "ALICE-LAPTOP"

    def test_unmapped_has_location(self):
        events = self._load()
        assert "location" in events[0].unmapped

    def test_missing_timestamp_raises(self):
        with pytest.raises(NormalizationError):
            normalize({"userPrincipalName": "x@y.com"}, "azure-signin")


# ---------------------------------------------------------------------------
# Generic syslog mapper
# ---------------------------------------------------------------------------


class TestGenericSyslogMapper:
    def _load(self) -> list[LogEvent]:
        raws = list(SyslogLoader(FIXTURES / "sample.syslog").read())
        return [normalize(r, "syslog") for r in raws]

    def test_returns_log_events(self):
        events = self._load()
        assert all(isinstance(e, LogEvent) for e in events)

    def test_host_mapped(self):
        events = self._load()
        assert events[0].host is not None
        assert events[0].host.name == "webserver01"

    def test_process_name_is_tag(self):
        events = self._load()
        assert events[0].process is not None
        assert events[0].process.name == "sshd"

    def test_ssh_failed_extracts_user_and_ip(self):
        events = self._load()
        assert events[0].user is not None
        assert events[0].user.name == "root"
        assert events[0].source is not None
        assert events[0].source.ip == "203.0.113.5"

    def test_ssh_failed_outcome(self):
        events = self._load()
        assert events[0].event.outcome == "failure"

    def test_ssh_accepted_outcome(self):
        events = self._load()
        # Line 4: Accepted publickey for bob
        assert events[3].event.outcome == "success"
        assert events[3].user.name == "bob"

    def test_unmapped_has_facility(self):
        events = self._load()
        assert "facility" in events[0].unmapped

    def test_category_authentication_for_sshd(self):
        events = self._load()
        assert events[0].event.category == ["authentication"]
