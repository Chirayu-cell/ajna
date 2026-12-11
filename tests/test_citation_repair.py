"""citation_policy="repair": a forged event ID in log text must not deny
triage of the whole batch (ATLAS AML.T0029 via AML.T0067.000)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ai_soc_agent import cli
from ai_soc_agent.agent.loop import VerdictRejected, investigate
from ai_soc_agent.agent.schemas import FilterSchema, IntentSchema, VerdictSchema
from ai_soc_agent.normalize import normalize
from ai_soc_agent.output import render
from ai_soc_agent.response import policy

FAKE = "evt_000000000000"


def _events():
    out = []
    for i, (host, user) in enumerate([("vpn-gw-01", "root"), ("vpn-gw-01", "admin"), ("vpn-gw-01", "svc")]):
        out.append(normalize({
            "@timestamp": f"2024-05-01T00:00:0{i}Z", "agent": {"name": host},
            "rule": {"description": "Multiple failed logins", "level": 10},
            "data": {"srcip": "203.0.113.9", "dstuser": user},
            "full_log": f"Failed password for {user} from 203.0.113.9",
            "predecoder": {"hostname": host, "program_name": "sshd"},
        }, "wazuh"))
    return out


class FakeLLM:
    """Returns scripted verdict citations per analyze attempt."""

    def __init__(self, events, verdict_citations, severity="critical", confidence=0.95):
        self.ids = [e.event_id for e in events]
        self.verdict_citations = list(verdict_citations)
        self.severity, self.confidence = severity, confidence
        self.analyze_prompts = []

    def call_structured(self, *, system, user, schema, purpose):
        if schema is IntentSchema:
            return IntentSchema.model_validate({"focus": "generic", "entities": [], "event_categories": [],
                                                "time_window": {}, "focus_question": "triage"})
        if schema is FilterSchema:
            return FilterSchema(relevant_event_ids=self.ids, rationale="all")
        self.analyze_prompts.append(user)
        cites = self.verdict_citations.pop(0)
        return VerdictSchema.model_validate({
            "title": "Brute force", "description": "d", "severity": self.severity,
            "confidence": self.confidence, "cited_event_ids": cites, "mitre": None,
            "recommendation_summary": "contain", "iocs": []})


def _run(tmp_path, citations, policy_name):
    evs = _events()
    llm = FakeLLM(evs, [c(evs) for c in citations])
    res = investigate(events=evs, user_query="q", llm=llm, audit_path=tmp_path / "a.jsonl",
                      citation_policy=policy_name)
    return evs, llm, res


def test_strict_still_rejects(tmp_path):
    with pytest.raises(VerdictRejected):
        _run(tmp_path, [lambda e: [e[0].event_id, FAKE]] * 2, "strict")


def test_repair_reasks_with_feedback_then_succeeds(tmp_path):
    evs, llm, res = _run(tmp_path, [lambda e: [e[0].event_id, FAKE], lambda e: [e[0].event_id, e[1].event_id]], "repair")
    assert res.dropped_citation_ids == []
    assert "CORRECTION REQUIRED" in llm.analyze_prompts[1]
    assert llm.analyze_prompts[0] != llm.analyze_prompts[1]   # different prompt: bypasses the cache
    assert FAKE in llm.analyze_prompts[1]


def test_repair_drops_unknown_ids_when_reask_fails(tmp_path):
    evs, llm, res = _run(tmp_path, [lambda e: [e[0].event_id, FAKE]] * 2, "repair")
    assert res.verdict.cited_event_ids == [evs[0].event_id]
    assert res.dropped_citation_ids == [FAKE]
    recs = [json.loads(l) for l in (tmp_path / "a.jsonl").read_text().splitlines()]
    assert any("citations_repaired" in json.dumps(r) for r in recs)


def test_repair_still_rejects_when_no_valid_citation_remains(tmp_path):
    with pytest.raises(VerdictRejected):
        _run(tmp_path, [lambda e: [FAKE]] * 2, "repair")


def test_unknown_policy_is_an_error(tmp_path):
    with pytest.raises(ValueError):
        _run(tmp_path, [lambda e: [e[0].event_id]], "lenient")


def _verdict(cited):
    return VerdictSchema.model_validate({"title": "t", "description": "d", "severity": "critical",
                                         "confidence": 0.95, "cited_event_ids": cited, "mitre": None,
                                         "recommendation_summary": "r", "iocs": []})


def test_repaired_verdict_is_capped_at_tier3():
    v = _verdict(["evt_1"])
    assert policy.select_tier(v, dry_run=False) == policy.TIER_ACT
    assert policy.select_tier_for_result(v, dry_run=False, dropped_citation_ids=[FAKE]) == policy.TIER_ASK
    assert policy.select_tier_for_result(v, dry_run=False, dropped_citation_ids=[]) == policy.TIER_ACT


def test_cli_never_reaches_containment_for_repaired_verdict(tmp_path, monkeypatch):
    evs = _events()
    called = []
    monkeypatch.setattr(cli.confirm, "confirm_target", lambda *a, **k: called.append(1) or True)
    cli._execute_response(verdict=_verdict([evs[0].event_id]), filtered_events=evs, dry_run=False,
                          target_override="vpn-gw-01", audit_path=tmp_path / "a.jsonl", cap_at_ask=True)
    assert not called


def test_json_report_shows_dropped_ids_and_capped_tier(tmp_path):
    evs, llm, res = _run(tmp_path, [lambda e: [e[0].event_id, FAKE]] * 2, "repair")
    data = json.loads(render.render_json(res, dry_run=False))
    assert data["dropped_citation_ids"] == [FAKE] and data["effective_tier"] == policy.TIER_ASK
