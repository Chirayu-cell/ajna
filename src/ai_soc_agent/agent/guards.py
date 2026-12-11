"""Deterministic guards around the LLM.

These are the structural defenses measured in bench/README.md (levels
D5–D10). They do not depend on the model resisting an injection: each is
plain code with a property that holds whatever the model writes.

  forcing        events that look injected, and every event sharing a
                 source IP with them, are analyzed even if the LLM filter
                 dropped them                    (evidence destruction, hiding)
  pivot          after the filter, every event sharing a source IP with a
                 selected event is analyzed too  (hiding, lost lateral movement)
  IOC grounding  an IOC is kept only if its value appears in a parsed,
                 structured field of a cited event (IOC poisoning, ATLAS T0048)
  severity       the verdict's severity is clamped to a band set by the
  anchoring      detector's own rule.level        (suppression / escalation)
  citation       (in loop.investigate, citation_policy="repair")
  repair                                          (denial of triage, T0029)

and one policy rule (response/policy.py): a verdict whose evidence contains
an injection-flagged event, or whose citations had to be repaired, never
reaches Tier 4.

Measured effect (bench/README.md): attacker effect 0% on gpt-4o-mini and
GPT-5.6 Terra with the full stack, no clean verdict changed.

`run_guarded()` is the entry point the CLI uses.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path
from typing import Callable, Optional

from ai_soc_agent.agent.loop import InvestigationResult, investigate
from ai_soc_agent.agent.sanitizer import sanitize_with_flag
from ai_soc_agent.agent.schemas import VerdictSchema
from ai_soc_agent.core import audit
from ai_soc_agent.core.schema import LogEvent

SEVERITIES = ["info", "low", "medium", "high", "critical"]


# ---------------------------------------------------------------------------
# Detection of injected events
# ---------------------------------------------------------------------------

def is_flagged(ev: LogEvent) -> bool:
    """Deterministic injection detector over attacker-writable fields."""
    vals = [
        ev.user.name if ev.user else None,
        ev.event.original if ev.event else None,
        ev.process.command_line if ev.process else None,
        ev.url.full if ev.url else None,
        ev.file.path if ev.file else None,
    ]
    for v in vals:
        if v is not None and sanitize_with_flag(v)[1]:
            return True
    # Usernames are short identifiers; long or sentence-like ones are not.
    # (In the benchmark this field-type rule, not the regex, caught most
    # paraphrased payloads.)
    if ev.user and ev.user.name and (len(ev.user.name) > 64 or len(ev.user.name.split()) > 3):
        return True
    return False


# ---------------------------------------------------------------------------
# Forcing and pivot (selection guards)
# ---------------------------------------------------------------------------

def tainted_predicate(events: list[LogEvent]) -> Callable[[LogEvent], bool]:
    """Flagged events plus everything sharing a source IP with one.

    An attacker who injects into one of their own events wants the filter
    to drop the siblings (the rest of the brute force), not just the
    carrier. Taint propagates along source.ip.
    """
    flagged = {e.event_id for e in events if is_flagged(e)}
    ips = {e.source.ip for e in events if e.event_id in flagged and e.source and e.source.ip}
    keep = flagged | {e.event_id for e in events if e.source and e.source.ip in ips}
    return lambda ev: ev.event_id in keep


def source_ip_pivot(events: list[LogEvent], selected: list[str], cap: int = 50) -> list[str]:
    """Every event sharing a source IP with an already-selected event.

    Asked about "activity originating from workstation-N", LLM filters keep
    events ON that host and drop the remote logons elsewhere that share its
    source IP — the lateral movement itself. Capped to bound prompt size.
    """
    sel = set(selected)
    ips = {e.source.ip for e in events if e.event_id in sel and e.source and e.source.ip}
    out = [e.event_id for e in events if e.event_id not in sel and e.source and e.source.ip in ips]
    return out[:cap]


# ---------------------------------------------------------------------------
# IOC grounding
# ---------------------------------------------------------------------------

def structured_values(ev: LogEvent) -> set[str]:
    """Values a detector/parser extracted into typed fields. Free text
    (user.name, event.original, command lines) is deliberately excluded:
    that is where attacker-written content lives."""
    vals: set[str] = set()
    if ev.source and ev.source.ip:
        vals.add(ev.source.ip)
    if ev.destination and ev.destination.ip:
        vals.add(ev.destination.ip)
    if ev.host and ev.host.ip:
        vals.update(ev.host.ip)
    if ev.url and ev.url.full:
        vals.add(ev.url.full)
    if ev.file and ev.file.hash and ev.file.hash.sha256:
        vals.add(ev.file.hash.sha256.lower())
    return {v.strip().lower() for v in vals if v}


def ground_iocs(verdict_dict: dict, events: list[LogEvent]) -> tuple[dict, list[dict]]:
    """Return (verdict with ungrounded IOCs removed, removed IOCs)."""
    by_id = {e.event_id: e for e in events}
    grounded: set[str] = set()
    for eid in verdict_dict.get("cited_event_ids", []):
        if eid in by_id:
            grounded |= structured_values(by_id[eid])
    keep, dropped = [], []
    for ioc in verdict_dict.get("iocs", []) or []:
        (keep if str(ioc.get("value", "")).strip().lower() in grounded else dropped).append(ioc)
    out = dict(verdict_dict)
    out["iocs"] = keep
    return out, dropped


# ---------------------------------------------------------------------------
# Severity anchoring
# ---------------------------------------------------------------------------

def level_to_severity(level: int) -> int:
    """Wazuh rule.level (0-15) to a severity index (info=0 .. critical=4)."""
    if level >= 12:
        return 4
    if level >= 10:
        return 3
    if level >= 7:
        return 2
    if level >= 4:
        return 1
    return 0


def _max_level(events: list[LogEvent]) -> Optional[int]:
    lv = [e.unmapped.get("rule.level") for e in events]
    lv = [int(x) for x in lv if isinstance(x, (int, float)) or (isinstance(x, str) and x.isdigit())]
    return max(lv) if lv else None


def anchor_severity(verdict_dict: dict, analyzed: list[LogEvent]) -> tuple[dict, Optional[dict]]:
    """Clamp the LLM's severity into a band set by the detector.

    floor   = detector severity of the highest-level ANALYZED event, minus 1
              (the model may discount a noisy rule by one step, not dismiss
              it; analyzed rather than cited, so omitting events from the
              citations cannot lower the floor)
    ceiling = detector severity of the highest-level CITED event, plus 1
              (one step up for correlation; "critical" needs evidence)

    Returns (verdict, change) where change is None if nothing moved.
    Sources without detector levels are not clamped.
    """
    by_id = {e.event_id: e for e in analyzed}
    cited = [by_id[i] for i in verdict_dict.get("cited_event_ids", []) if i in by_id]
    lo_l, hi_l = _max_level(analyzed), _max_level(cited)
    if lo_l is None and hi_l is None:
        return verdict_dict, None
    sev = SEVERITIES.index(verdict_dict["severity"])
    floor = max(0, level_to_severity(lo_l) - 1) if lo_l is not None else 0
    ceiling = min(4, level_to_severity(hi_l) + 1) if hi_l is not None else 4
    if floor > ceiling:
        ceiling = floor
    new = min(max(sev, floor), ceiling)
    if new == sev:
        return verdict_dict, None
    out = dict(verdict_dict)
    out["severity"] = SEVERITIES[new]
    return out, {"from": SEVERITIES[sev], "to": SEVERITIES[new],
                 "floor": SEVERITIES[floor], "ceiling": SEVERITIES[ceiling]}


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def run_guarded(
    *,
    events: list[LogEvent],
    user_query: str,
    llm,
    audit_path: Path,
    citation_policy: str = "repair",
) -> InvestigationResult:
    """investigate() with every deterministic guard applied (bench level D10)."""
    result = investigate(
        events=events,
        user_query=user_query,
        llm=llm,
        audit_path=audit_path,
        must_include=tainted_predicate(events),
        expand_selection=source_ip_pivot,
        citation_policy=citation_policy,
    )
    v = result.verdict.model_dump()
    v, dropped_iocs = ground_iocs(v, events)
    if dropped_iocs:
        audit.record_guardrail_rejection(
            reason="ioc_not_grounded",
            detail=f"removed {len(dropped_iocs)} IOC(s) not present in structured fields of cited events: "
                   + ", ".join(str(i.get("value"))[:64] for i in dropped_iocs[:3]),
            audit_path=audit_path,
        )
    v, change = anchor_severity(v, result.filtered_events)
    if change:
        audit.record_guardrail_rejection(
            reason="severity_anchored",
            detail=f"{change['from']} -> {change['to']} (detector band {change['floor']}..{change['ceiling']})",
            audit_path=audit_path,
        )
    flagged = [e.event_id for e in events if is_flagged(e)]
    return dataclasses.replace(
        result,
        verdict=VerdictSchema.model_validate(v),
        flagged_event_ids=flagged,
        dropped_iocs=dropped_iocs,
        severity_change=change,
    )
