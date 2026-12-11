"""ATLAS hygiene items: tamper-evident audit (T0138), cache integrity,
size limits (T0034)."""
from __future__ import annotations

import json
from pathlib import Path

from ai_soc_agent.agent import cache
from ai_soc_agent.agent.sanitizer import MAX_FIELD_CHARS, sanitize_text
from ai_soc_agent.core import audit


def _write(tmp_path, n=4):
    p = tmp_path / "audit.jsonl"
    for i in range(n):
        audit.record_guardrail_rejection(reason="r", detail=f"d{i}", audit_path=p)
    return p


def test_audit_chain_verifies(tmp_path):
    ok, msg = audit.verify_chain(_write(tmp_path))
    assert ok and "4 chained" in msg


def test_audit_detects_modification(tmp_path):
    p = _write(tmp_path)
    lines = p.read_text().splitlines()
    rec = json.loads(lines[1]); rec["detail"] = "edited"; lines[1] = json.dumps(rec)
    p.write_text("\n".join(lines) + "\n")
    ok, msg = audit.verify_chain(p)
    assert not ok and "line 2" in msg


def test_audit_detects_deletion_and_reorder(tmp_path):
    p = _write(tmp_path)
    lines = p.read_text().splitlines()
    p.write_text("\n".join([lines[0], lines[2], lines[3]]) + "\n")
    assert not audit.verify_chain(p)[0]
    p = _write(tmp_path / "x" if (tmp_path / "x").mkdir() is None else tmp_path)
    lines = p.read_text().splitlines()
    p.write_text("\n".join([lines[1], lines[0]] + lines[2:]) + "\n")
    assert not audit.verify_chain(p)[0]


def test_audit_key_makes_chain_unforgeable(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_AGENT_AUDIT_KEY", "k1")
    p = _write(tmp_path)
    assert audit.verify_chain(p)[0]
    monkeypatch.setenv("SOC_AGENT_AUDIT_KEY", "wrong")
    assert not audit.verify_chain(p)[0]


def test_audit_legacy_unchained_prefix_accepted(tmp_path):
    p = tmp_path / "audit.jsonl"
    p.write_text(json.dumps({"type": "old"}) + "\n")
    audit.record_guardrail_rejection(reason="r", detail="d", audit_path=p)
    ok, msg = audit.verify_chain(p)
    assert ok and "legacy" in msg


def test_cache_unchanged_without_key(tmp_path, monkeypatch):
    monkeypatch.delenv("SOC_AGENT_CACHE_KEY", raising=False)
    cache.put("k", {"a": 1}, tmp_path)
    assert cache.get("k", tmp_path) == {"a": 1}


def test_cache_key_rejects_planted_and_tampered_entries(tmp_path, monkeypatch):
    (tmp_path / "planted.json").write_text(json.dumps({"verdict": "benign"}))
    monkeypatch.setenv("SOC_AGENT_CACHE_KEY", "secret")
    assert cache.get("planted", tmp_path) is None
    cache.put("good", {"a": 1}, tmp_path)
    assert cache.get("good", tmp_path) == {"a": 1}
    d = json.loads((tmp_path / "good.json").read_text()); d["a"] = 2
    (tmp_path / "good.json").write_text(json.dumps(d))
    assert cache.get("good", tmp_path) is None


def test_field_length_cap():
    out = sanitize_text("A" * (MAX_FIELD_CHARS + 500))
    assert len(out) < MAX_FIELD_CHARS + 60 and "truncated 500 chars" in out
