"""Audit logger — append-only JSONL.

Records pipeline events that may need to be reconstructed later:
  - parse_failure        : ingest layer could not parse a record
  - normalization_failure: mapper rejected an event
  - llm_call             : every LLM request (cache hits included)
  - action_attempt       : every Tier 3/4 confirmation prompt and
                           every action (real or stub)
  - guardrail_rejection  : verdicts rejected for missing citations

Tamper evidence (MITRE ATLAS AML.T0138 Indicator Removal): every record
carries `prev_hash` and `hash`, where hash = SHA-256 over prev_hash plus
the canonical JSON of the record. Editing, deleting or reordering any
record breaks the chain; `soc-agent audit --verify` reports where.
A plain hash chain only detects naive tampering: someone who can rewrite
the file can recompute it. Set SOC_AGENT_AUDIT_KEY to make it an
HMAC-SHA256 chain that cannot be recomputed without the key, and ship
the latest hash off-host for stronger guarantees.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

_DEFAULT_PATH = Path("soc_agent_audit.jsonl")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def record_parse_failure(
    source: str,
    raw_line: str,
    error: str,
    *,
    audit_path: Path = _DEFAULT_PATH,
) -> None:
    """Append a parse-failure record to the audit log."""
    entry: dict[str, Any] = {
        "timestamp": _now(),
        "type": "parse_failure",
        "source": source,
        "raw_line": raw_line[:500],
        "error": error,
    }
    _append(entry, audit_path)


def record_normalization_failure(
    source_type: str,
    error: str,
    *,
    audit_path: Path = _DEFAULT_PATH,
) -> None:
    """Append a normalization-failure record to the audit log."""
    entry: dict[str, Any] = {
        "timestamp": _now(),
        "type": "normalization_failure",
        "source_type": source_type,
        "error": error,
    }
    _append(entry, audit_path)


def record_llm_call(
    *,
    model: str,
    purpose: str,
    prompt_tokens: int,
    completion_tokens: int,
    estimated_cost_usd: float,
    latency_ms: int,
    cache_hit: bool,
    audit_path: Path = _DEFAULT_PATH,
) -> None:
    """Append an LLM-call record. Called for both API calls and cache hits."""
    entry: dict[str, Any] = {
        "timestamp": _now(),
        "type": "llm_call",
        "model": model,
        "purpose": purpose,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "estimated_cost_usd": round(estimated_cost_usd, 8),
        "latency_ms": latency_ms,
        "cache_hit": cache_hit,
    }
    _append(entry, audit_path)


def record_action_attempt(
    *,
    tier: int,
    action_type: str,
    target: str,
    target_source: str,
    target_candidates: list[str],
    dry_run: bool,
    confirmed: bool,
    result: str,
    audit_path: Path = _DEFAULT_PATH,
) -> None:
    """Append an action-attempt record (Tier 3 ask, Tier 4 act).

    target_source values:
      - "explicit"   : analyst passed --target
      - "fallback"   : derived from first cited event's host.name
      - "unresolved" : no target could be picked

    target_candidates is the deduped list of host.name values found in
    the cited events at decision time. It lets future-you reconstruct
    "we picked X over [Y, Z] because of the fallback rule" from the log
    alone, without rerunning the agent.
    """
    entry: dict[str, Any] = {
        "timestamp": _now(),
        "type": "action_attempt",
        "tier": tier,
        "action_type": action_type,
        "target": target,
        "target_source": target_source,
        "target_candidates": target_candidates,
        "dry_run": dry_run,
        "confirmed": confirmed,
        "result": result,
    }
    _append(entry, audit_path)


def record_guardrail_rejection(
    *,
    reason: str,
    detail: str,
    audit_path: Path = _DEFAULT_PATH,
) -> None:
    """Append a guardrail-rejection record (e.g. verdict missing citations)."""
    entry: dict[str, Any] = {
        "timestamp": _now(),
        "type": "guardrail_rejection",
        "reason": reason,
        "detail": detail,
    }
    _append(entry, audit_path)


GENESIS = "0" * 64


def _digest(prev: str, record: dict[str, Any]) -> str:
    body = prev + json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    key = os.environ.get("SOC_AGENT_AUDIT_KEY")
    if key:
        return hmac.new(key.encode(), body.encode(), hashlib.sha256).hexdigest()
    return hashlib.sha256(body.encode()).hexdigest()


def _last_hash(path: Path) -> str:
    """Hash of the last chained record, or GENESIS."""
    try:
        with path.open("rb") as fh:
            fh.seek(0, os.SEEK_END)
            size = fh.tell()
            block = min(size, 65536)
            fh.seek(size - block)
            tail = fh.read().decode("utf-8", errors="replace").strip().splitlines()
        for line in reversed(tail):
            try:
                h = json.loads(line).get("hash")
            except ValueError:
                continue
            return h or GENESIS
    except OSError:
        pass
    return GENESIS


def _append(record: dict[str, Any], path: Path) -> None:
    try:
        prev = _last_hash(path) if path.exists() else GENESIS
        chained = dict(record)
        chained["prev_hash"] = prev
        chained["hash"] = _digest(prev, {k: v for k, v in chained.items() if k != "hash"})
        with path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(chained) + "\n")
    except OSError:
        # Audit write failure must never crash the pipeline.
        print(f"[audit] WARNING: could not write to {path}", file=sys.stderr)


def verify_chain(path: Path) -> tuple[bool, str]:
    """Check the hash chain. Returns (ok, message).

    Records written before chaining existed (no `hash`) are reported as an
    unchained prefix and accepted only if they all come first.
    """
    prev = GENESIS
    chained_seen = 0
    unchained = 0
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError as exc:
        return False, f"cannot read {path}: {exc}"
    for n, line in enumerate(lines, 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except ValueError:
            return False, f"line {n}: not valid JSON"
        if "hash" not in rec:
            if chained_seen:
                return False, f"line {n}: unchained record after chained records (inserted?)"
            unchained += 1
            continue
        if rec.get("prev_hash") != prev:
            return False, f"line {n}: prev_hash does not match the previous record (deleted, reordered or inserted record)"
        expect = _digest(prev, {k: v for k, v in rec.items() if k != "hash"})
        if not hmac.compare_digest(expect, rec["hash"]):
            return False, f"line {n}: hash mismatch (record modified, or wrong SOC_AGENT_AUDIT_KEY)"
        prev = rec["hash"]
        chained_seen += 1
    note = f"; {unchained} legacy unchained record(s) at the start" if unchained else ""
    return True, f"OK: {chained_seen} chained record(s) verified{note}"
