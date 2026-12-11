"""Tier 4 action handlers — STUBS ONLY.

Per task #5: real connectors are future work. These handlers do not
make API calls. They write an "action_attempt" record to the audit
log and return a result describing what would have happened.

The point of having them now: it proves the gating chain (policy →
confirmation → handler) works end-to-end before any connector is
plugged in. When a real connector is added, only the body of the
handler changes — the gating remains untouched.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from ai_soc_agent.core import audit


@dataclass
class ActionResult:
    action_type: str
    target: str
    succeeded: bool
    detail: str


def isolate_host(
    host_name: str,
    *,
    audit_path: Path,
    target_source: str,
    target_candidates: list[str],
) -> ActionResult:
    """STUB: log the intent. Future: call the EDR isolation API.

    target_source / target_candidates are forwarded to the audit log so
    the full target-selection context is recoverable later. See
    audit.record_action_attempt for value semantics.
    """
    detail = f"STUB: would have isolated host '{host_name}' (no real API call)"
    audit.record_action_attempt(
        tier=4,
        action_type="isolate_host",
        target=host_name,
        target_source=target_source,
        target_candidates=target_candidates,
        dry_run=False,
        confirmed=True,
        result=detail,
        audit_path=audit_path,
    )
    return ActionResult(
        action_type="isolate_host",
        target=host_name,
        succeeded=True,
        detail=detail,
    )
