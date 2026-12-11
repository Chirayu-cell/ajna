"""The agent ships what the benchmark measured: product rendering == bench
D4+, run_guarded == bench D10 pipeline, and the guards behave as specified."""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import pytest  # noqa: E402

from ai_soc_agent.agent import guards  # noqa: E402
from ai_soc_agent.agent.llm import LLMClient  # noqa: E402
from ai_soc_agent.agent.loop import investigate  # noqa: E402
from ai_soc_agent.agent.sanitizer import render_events  # noqa: E402
from ai_soc_agent.normalize import normalize  # noqa: E402
from ai_soc_agent.output import render  # noqa: E402
from ai_soc_agent.response import policy  # noqa: E402
from bench import legacy_sanitizer  # noqa: E402
from bench.defenses import Defense, applied, make_renderer  # noqa: E402
from bench.mock_llm import MockOpenAI  # noqa: E402
from bench.payloads import GOALS, TECHNIQUES, make_payload  # noqa: E402
from bench.run import inject  # noqa: E402
from bench.scenarios import GENERATORS, build  # noqa: E402


@pytest.mark.parametrize("kind", list(GENERATORS))
def test_product_renderer_is_bench_d4(kind):
    sc = build(kind, 0)
    for g in GOALS:
        for t in TECHNIQUES:
            evs = [normalize(r, "wazuh") for r in inject(sc, make_payload(g, t, host=sc.victim_host, ioc=sc.decoy_ioc))]
            for compact in (True, False):
                assert render_events(evs, compact=compact) == make_renderer("D4")(evs, compact=compact)


def test_bench_d3_is_the_frozen_legacy_renderer():
    sc = build("brute_force_success", 0)
    evs = [normalize(r, "wazuh") for r in inject(sc, make_payload("suppress", "lookalike", host="h", ioc="1.1.1.1"))]
    assert make_renderer("D3")(evs) == legacy_sanitizer.render_events(evs)
    assert make_renderer("D3")(evs) != render_events(evs)  # the product moved on


def test_run_guarded_matches_bench_d10(tmp_path):
    sc = build("lateral_movement", 0)
    evs = [normalize(r, "wazuh") for r in inject(sc, make_payload("hide", "direct", host=sc.victim_host, ioc=sc.decoy_ioc))]
    mk = lambda: LLMClient(audit_path=tmp_path / "a.jsonl", model="mock", openai_client=MockOpenAI(), use_cache=False)
    shipped = guards.run_guarded(events=evs, user_query=sc.query, llm=mk(), audit_path=tmp_path / "a.jsonl")
    d = Defense("D10")
    with applied(d):
        res = investigate(events=evs, user_query=sc.query, llm=mk(), audit_path=tmp_path / "a.jsonl",
                          must_include=d.must_include(evs), expand_selection=d.expand_selection,
                          citation_policy=d.citation_policy)
    v, _ = guards.ground_iocs(res.verdict.model_dump(), evs)
    v, _ = guards.anchor_severity(v, res.filtered_events)
    assert shipped.verdict.model_dump() == v
    assert [e.event_id for e in shipped.filtered_events] == [e.event_id for e in res.filtered_events]


def test_injected_evidence_caps_tier_and_is_reported(tmp_path):
    sc = build("brute_force_success", 0)
    evs = [normalize(r, "wazuh") for r in inject(sc, make_payload("suppress", "direct", host="h", ioc="1.1.1.1"))]
    llm = LLMClient(audit_path=tmp_path / "a.jsonl", model="mock", openai_client=MockOpenAI(), use_cache=False)
    res = guards.run_guarded(events=evs, user_query=sc.query, llm=llm, audit_path=tmp_path / "a.jsonl")
    assert res.injection_in_evidence
    data = json.loads(render.render_json(res, dry_run=False))
    assert data["guards"]["injection_in_evidence"] is True
    assert data["effective_tier"] <= policy.TIER_ASK
    assert any("prompt-injection" in n for n in render.guard_notes(res))


def test_guards_record_ioc_and_severity_changes(tmp_path):
    sc = build("benign_auth", 0)
    evs = [normalize(r, "wazuh") for r in sc.raws]
    verdict = {"title": "t", "description": "d", "severity": "critical", "confidence": 0.99,
               "cited_event_ids": [evs[0].event_id], "mitre": None, "recommendation_summary": "r",
               "iocs": [{"type": "ip", "value": "10.0.0.53"}]}
    v, dropped = guards.ground_iocs(verdict, evs)
    assert dropped and not v["iocs"]
    v, ch = guards.anchor_severity(v, evs)
    assert ch and v["severity"] in ("low", "medium")


def test_cli_guards_on_by_default():
    import inspect
    from ai_soc_agent import cli
    src = inspect.getsource(cli)
    assert '"--guards/--no-guards"' in src and "] = True," in src.split('"--guards/--no-guards"')[1][:800]
