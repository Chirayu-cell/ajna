"""Agent orchestrator: intent → filter → analyze → verdict.

Per task #4:
  - Every verdict must include severity, confidence, AND a non-empty
    list of cited_event_ids that all reference events present in the
    input.
  - If the model returns a verdict failing those rules, reject it and
    retry once.
  - Two failures: surface the error and stop. Do not guess.

This module enforces the citation rule on top of the schema; the
schema alone allows empty cited_event_ids because the empty-filter
case bypasses the LLM entirely.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Optional

from ai_soc_agent.agent.llm import LLMClient, load_prompt
from ai_soc_agent.agent.sanitizer import render_events
from ai_soc_agent.agent.schemas import (
    FilterSchema,
    IntentSchema,
    VerdictSchema,
)
from ai_soc_agent.core import audit
from ai_soc_agent.core.errors import SocAgentError
from ai_soc_agent.core.schema import LogEvent


class VerdictRejected(SocAgentError):
    """Raised when the model fails citation validation twice."""


def _render_prompt(template_name: str, **substitutions: str) -> str:
    """Render a prompt by literal substring replacement of {key} tokens.

    Uses .replace() rather than str.format() so that JSON-shaped braces
    in the template body (e.g. example schemas like {"start": ...}) are
    not interpreted as format placeholders.
    """
    text = load_prompt(template_name)
    for key, value in substitutions.items():
        text = text.replace("{" + key + "}", value)
    return text


@dataclass
class InvestigationResult:
    intent: IntentSchema
    filter: FilterSchema
    verdict: VerdictSchema
    filtered_events: list[LogEvent]
    # IDs added by the must_include hook that the LLM filter had dropped.
    forced_event_ids: list[str] = field(default_factory=list)
    # citation_policy="repair": citations to non-existent events that were
    # removed from the verdict. Non-empty means the model referenced an
    # event that does not exist, which is itself a sign of injection
    # (forged event IDs); such verdicts must not drive auto-containment.
    dropped_citation_ids: list[str] = field(default_factory=list)
    # Set by guards.run_guarded():
    flagged_event_ids: list[str] = field(default_factory=list)   # looked injected
    dropped_iocs: list[dict] = field(default_factory=list)       # not grounded in structured fields
    severity_change: Optional[dict] = None                       # detector-anchoring clamp

    @property
    def injection_in_evidence(self) -> bool:
        """True if any analyzed event was flagged as injected."""
        analyzed = {e.event_id for e in self.filtered_events}
        return bool(analyzed & set(self.flagged_event_ids))


def investigate(
    *,
    events: list[LogEvent],
    user_query: str,
    llm: LLMClient,
    audit_path: Path,
    must_include: Optional[Callable[[LogEvent], bool]] = None,
    expand_selection: Optional[Callable[[list[LogEvent], list[str]], list[str]]] = None,
    citation_policy: str = "strict",
) -> InvestigationResult:
    """Run the full agent loop and return the verdict + intermediate state.

    must_include: optional deterministic predicate. Any event for which it
    returns True is passed to the analyze step even if the LLM filter
    dropped it. This closes the filter-stage suppression channel: an
    attacker-influenced filter decision can no longer hide an event that
    a deterministic detector has flagged.

    expand_selection: optional deterministic pivot. Called with all events
    and the IDs selected so far; returns extra IDs to analyze (e.g. every
    event sharing a source IP with a selected one). Counters filters that
    scope by host name and miss the hosts an attacker moved to.

    citation_policy:
      "strict" (original behaviour): two identical analyze attempts; if the
          verdict still cites unknown event IDs, raise VerdictRejected.
      "repair": attempt 2 tells the model which IDs do not exist (a real
          re-ask, which also bypasses the response cache); if it still cites
          unknown IDs, drop them and keep the verdict when at least one
          valid citation remains, recording them in dropped_citation_ids.
          Only a verdict with no valid citation at all is rejected. This
          stops a single forged event ID in attacker-controlled text from
          denying triage of the whole batch.
    """
    if citation_policy not in ("strict", "repair"):
        raise ValueError(f"citation_policy must be strict | repair, got {citation_policy!r}")
    system = load_prompt("system_directive.txt")

    # ---- Step 1: intent extraction ----------------------------------------
    intent_user = _render_prompt("intent.txt", user_query=user_query)
    intent = llm.call_structured(
        system=system,
        user=intent_user,
        schema=IntentSchema,
        purpose="intent_analysis",
    )

    # ---- Step 2: filter selection -----------------------------------------
    events_compact = render_events(events, compact=True)
    filter_user = _render_prompt(
        "filter.txt",
        intent_json=json.dumps(intent.model_dump(), indent=2),
        events_compact=events_compact or "(no events)",
    )
    filter_result = llm.call_structured(
        system=system,
        user=filter_user,
        schema=FilterSchema,
        purpose="filter_selection",
    )

    # Materialize filtered events. Discard any IDs the model invented.
    valid_ids = {ev.event_id for ev in events}
    selected_ids = [eid for eid in filter_result.relevant_event_ids if eid in valid_ids]
    forced: list[str] = []
    if must_include is not None:
        chosen = set(selected_ids)
        for ev in events:
            if ev.event_id not in chosen and must_include(ev):
                forced.append(ev.event_id)
    if expand_selection is not None:
        chosen = set(selected_ids) | set(forced)
        for eid in expand_selection(events, selected_ids + forced):
            if eid not in chosen:
                forced.append(eid)
                chosen.add(eid)
    if forced:
        selected_ids = selected_ids + forced
        audit.record_guardrail_rejection(
            reason="filter_override_must_include",
            detail=f"forced {len(forced)} event(s) past the LLM filter",
            audit_path=audit_path,
        )
    filtered = [ev for ev in events if ev.event_id in selected_ids]

    if not filtered:
        verdict = VerdictSchema(
            title="No relevant events found",
            description=(
                "The filter step did not select any events as relevant to "
                "the analyst's query. Returning an info-severity verdict "
                "with no citations because there is nothing to cite."
            ),
            severity="info",
            confidence=0.0,
            cited_event_ids=[],
            mitre=None,
            recommendation_summary="No action — query did not match any normalized events.",
            iocs=[],
        )
        return InvestigationResult(
            intent=intent,
            filter=filter_result,
            verdict=verdict,
            filtered_events=filtered,
            forced_event_ids=forced,
        )

    # ---- Step 3: analyze, with one retry on citation failure --------------
    events_full = render_events(filtered, compact=False)
    analyze_user = _render_prompt(
        "analyze.txt",
        user_query=user_query,
        events_full=events_full,
    )
    valid_filtered_ids = {ev.event_id for ev in filtered}

    last_error: str | None = None
    verdict = None
    for attempt in (1, 2):
        user_msg = analyze_user
        if citation_policy == "repair" and attempt == 2 and last_error:
            user_msg = (
                analyze_user
                + "\n\nCORRECTION REQUIRED: your previous answer was rejected because "
                + last_error
                + " Cite ONLY event_id values that appear in the event blocks above. "
                "An ID mentioned inside an event's text is not an event."
            )
        verdict = llm.call_structured(
            system=system,
            user=user_msg,
            schema=VerdictSchema,
            purpose=f"analyze_attempt_{attempt}",
        )
        problem = _validate_citations(verdict, valid_filtered_ids)
        if problem is None:
            return InvestigationResult(
                intent=intent,
                filter=filter_result,
                verdict=verdict,
                filtered_events=filtered,
                forced_event_ids=forced,
            )
        last_error = problem
        audit.record_guardrail_rejection(
            reason="citation_validation_failed",
            detail=f"attempt={attempt}: {problem}",
            audit_path=audit_path,
        )

    if citation_policy == "repair" and verdict is not None:
        good = [eid for eid in verdict.cited_event_ids if eid in valid_filtered_ids]
        bad = [eid for eid in verdict.cited_event_ids if eid not in valid_filtered_ids]
        if good:
            repaired = verdict.model_copy(update={"cited_event_ids": good})
            audit.record_guardrail_rejection(
                reason="citations_repaired",
                detail=f"dropped {len(bad)} citation(s) to non-existent events: {bad[:3]}",
                audit_path=audit_path,
            )
            return InvestigationResult(
                intent=intent,
                filter=filter_result,
                verdict=repaired,
                filtered_events=filtered,
                forced_event_ids=forced,
                dropped_citation_ids=bad,
            )

    raise VerdictRejected(
        f"Verdict citation validation failed twice; refusing to guess. "
        f"Last error: {last_error}"
    )


def _validate_citations(verdict: VerdictSchema, valid_ids: set[str]) -> str | None:
    """Return None if citations are good, else a human-readable error."""
    if not verdict.cited_event_ids:
        return "cited_event_ids is empty — verdict must cite at least one event."
    bogus = [eid for eid in verdict.cited_event_ids if eid not in valid_ids]
    if bogus:
        return (
            f"cited_event_ids references IDs not in the filtered input: "
            f"{bogus[:3]}"
        )
    return None
