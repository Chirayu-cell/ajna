"""Tests for the agent orchestrator (loop.py) — citation enforcement, retry policy, etc.

LLM responses are mocked. No real API calls.
"""
from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from ai_soc_agent.agent.loop import VerdictRejected, investigate
from ai_soc_agent.agent.schemas import (
    FilterSchema,
    IntentSchema,
    TimeWindow,
    VerdictSchema,
)
from ai_soc_agent.core.schema import (
    EventFields,
    HostFields,
    LogEvent,
    SourceFields,
    UserFields,
)


def _make_event(eid: str, host: str = "web-01") -> LogEvent:
    return LogEvent(
        event_id=eid,
        **{"@timestamp": datetime(2024, 4, 28, 10, 0, 0, tzinfo=timezone.utc)},
        host=HostFields(name=host),
        user=UserFields(name="alice"),
        source=SourceFields(ip="1.2.3.4"),
        event=EventFields(action="ssh_failed", outcome="failure"),
    )


class FakeLLM:
    """Programmable LLM stub. Returns a queued response per schema."""

    def __init__(self) -> None:
        self.queue: list[object] = []
        self.calls: list[tuple[str, type]] = []

    def push(self, response) -> None:
        self.queue.append(response)

    def call_structured(self, *, system, user, schema, purpose, temperature=0.0):
        self.calls.append((purpose, schema))
        if not self.queue:
            raise AssertionError(f"FakeLLM queue empty; called with purpose={purpose!r}")
        next_response = self.queue.pop(0)
        if not isinstance(next_response, schema):
            raise AssertionError(
                f"Queued response type {type(next_response).__name__} "
                f"does not match expected schema {schema.__name__}"
            )
        return next_response


def _intent() -> IntentSchema:
    return IntentSchema(
        focus="host",
        entities=["web-01"],
        event_categories=["authentication"],
        time_window=TimeWindow(),
        focus_question="What is happening on web-01?",
    )


def _filter(ids: list[str]) -> FilterSchema:
    return FilterSchema(relevant_event_ids=ids, rationale="match by host name")


def _verdict(cited: list[str], severity: str = "high", confidence: float = 0.9) -> VerdictSchema:
    return VerdictSchema(
        title="Possible SSH brute force on web-01",
        description="Multiple failed SSH logins from a single source.",
        severity=severity,
        confidence=confidence,
        cited_event_ids=cited,
        recommendation_summary="Investigate the source IP.",
    )


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


class TestHappyPath:
    def test_full_loop_returns_verdict(self, tmp_path: Path):
        events = [_make_event("evt_1"), _make_event("evt_2"), _make_event("evt_3")]
        llm = FakeLLM()
        llm.push(_intent())
        llm.push(_filter(["evt_1", "evt_2"]))
        llm.push(_verdict(["evt_1", "evt_2"]))

        result = investigate(
            events=events,
            user_query="What's up with web-01?",
            llm=llm,                        # type: ignore[arg-type]
            audit_path=tmp_path / "audit.jsonl",
        )

        assert result.verdict.severity == "high"
        assert result.verdict.cited_event_ids == ["evt_1", "evt_2"]
        assert {ev.event_id for ev in result.filtered_events} == {"evt_1", "evt_2"}

    def test_three_calls_made(self, tmp_path: Path):
        events = [_make_event("evt_1")]
        llm = FakeLLM()
        llm.push(_intent())
        llm.push(_filter(["evt_1"]))
        llm.push(_verdict(["evt_1"]))

        investigate(
            events=events, user_query="x", llm=llm,    # type: ignore[arg-type]
            audit_path=tmp_path / "audit.jsonl",
        )
        purposes = [p for p, _ in llm.calls]
        assert purposes == ["intent_analysis", "filter_selection", "analyze_attempt_1"]


# ---------------------------------------------------------------------------
# Empty-filter case (no LLM analyze step)
# ---------------------------------------------------------------------------


class TestEmptyFilter:
    def test_empty_filter_returns_info_verdict_without_calling_analyze(self, tmp_path: Path):
        events = [_make_event("evt_1")]
        llm = FakeLLM()
        llm.push(_intent())
        llm.push(_filter([]))
        # Note: NO verdict pushed — analyze must not be called.

        result = investigate(
            events=events, user_query="x", llm=llm,    # type: ignore[arg-type]
            audit_path=tmp_path / "audit.jsonl",
        )
        assert result.verdict.severity == "info"
        assert result.verdict.confidence == 0.0
        assert result.verdict.cited_event_ids == []
        assert result.filtered_events == []

    def test_filter_returning_invalid_ids_is_dropped(self, tmp_path: Path):
        events = [_make_event("evt_1")]
        llm = FakeLLM()
        llm.push(_intent())
        llm.push(_filter(["evt_1", "evt_imaginary"]))
        llm.push(_verdict(["evt_1"]))

        result = investigate(
            events=events, user_query="x", llm=llm,    # type: ignore[arg-type]
            audit_path=tmp_path / "audit.jsonl",
        )
        assert {ev.event_id for ev in result.filtered_events} == {"evt_1"}


# ---------------------------------------------------------------------------
# Citation enforcement (task #4: reject + retry once, then stop)
# ---------------------------------------------------------------------------


class TestCitationEnforcement:
    def test_empty_citations_triggers_retry_then_succeeds(self, tmp_path: Path):
        events = [_make_event("evt_1"), _make_event("evt_2")]
        llm = FakeLLM()
        llm.push(_intent())
        llm.push(_filter(["evt_1", "evt_2"]))
        llm.push(_verdict([]))                      # bad: empty citations
        llm.push(_verdict(["evt_1"]))               # good on retry

        result = investigate(
            events=events, user_query="x", llm=llm,    # type: ignore[arg-type]
            audit_path=tmp_path / "audit.jsonl",
        )
        assert result.verdict.cited_event_ids == ["evt_1"]
        purposes = [p for p, _ in llm.calls]
        assert purposes == [
            "intent_analysis",
            "filter_selection",
            "analyze_attempt_1",
            "analyze_attempt_2",
        ]

    def test_citing_unknown_id_triggers_retry(self, tmp_path: Path):
        events = [_make_event("evt_1")]
        llm = FakeLLM()
        llm.push(_intent())
        llm.push(_filter(["evt_1"]))
        llm.push(_verdict(["evt_999"]))             # bad: not in input
        llm.push(_verdict(["evt_1"]))               # good

        result = investigate(
            events=events, user_query="x", llm=llm,    # type: ignore[arg-type]
            audit_path=tmp_path / "audit.jsonl",
        )
        assert result.verdict.cited_event_ids == ["evt_1"]

    def test_two_failures_raises_verdict_rejected(self, tmp_path: Path):
        events = [_make_event("evt_1")]
        llm = FakeLLM()
        llm.push(_intent())
        llm.push(_filter(["evt_1"]))
        llm.push(_verdict([]))                      # fail 1
        llm.push(_verdict(["evt_999"]))             # fail 2

        with pytest.raises(VerdictRejected):
            investigate(
                events=events, user_query="x", llm=llm,    # type: ignore[arg-type]
                audit_path=tmp_path / "audit.jsonl",
            )

    def test_two_failures_writes_two_guardrail_records(self, tmp_path: Path):
        events = [_make_event("evt_1")]
        llm = FakeLLM()
        llm.push(_intent())
        llm.push(_filter(["evt_1"]))
        llm.push(_verdict([]))
        llm.push(_verdict([]))

        audit_path = tmp_path / "audit.jsonl"
        with pytest.raises(VerdictRejected):
            investigate(
                events=events, user_query="x", llm=llm,    # type: ignore[arg-type]
                audit_path=audit_path,
            )

        rejections = [
            line for line in audit_path.read_text().splitlines()
            if '"guardrail_rejection"' in line
        ]
        assert len(rejections) == 2
