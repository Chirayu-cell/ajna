"""Renderers for investigation results: terminal (Rich), JSON, Markdown."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Literal

from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.tree import Tree

from ai_soc_agent.agent.schemas import VerdictSchema
from ai_soc_agent.output.safe import md, md_cell, md_code, term

OutputFormat = Literal["terminal", "json", "markdown"]

_SEV_COLOR = {
    "info": "blue",
    "low": "cyan",
    "medium": "yellow",
    "high": "red",
    "critical": "red",  # border_style does not support "bold red" directly
}

_SEV_BADGE = {
    "info":     "[blue]INFO[/blue]",
    "low":      "[cyan]LOW[/cyan]",
    "medium":   "[yellow]MEDIUM[/yellow]",
    "high":     "[red]HIGH[/red]",
    "critical": "[bold red]CRITICAL[/bold red]",
}


def render_terminal(result: object, *, dry_run: bool, console: Console) -> None:
    """Print the full investigation tree + verdict panel + cited-events table."""
    _render_investigation_tree(result, console)
    _render_verdict_panel(result.verdict, dry_run=dry_run, console=console)
    _render_cited_events_table(result, console)


def _render_investigation_tree(result: object, console: Console) -> None:
    console.print()
    tree = Tree("[bold cyan]Investigation[/bold cyan]")

    intent = result.intent
    intent_node = tree.add(
        f"[dim]Step 1 — Intent[/dim]  "
        f"focus=[bold]{term(intent.focus)}[/bold]  "
        f"question={term(repr(intent.focus_question))}"
    )
    if intent.entities:
        intent_node.add("entities: " + ", ".join(term(e) for e in intent.entities))
    if intent.event_categories:
        intent_node.add("categories: " + ", ".join(term(c) for c in intent.event_categories))

    flt = result.filter
    flt_node = tree.add(
        f"[dim]Step 2 — Filter[/dim]  "
        f"selected {len(flt.relevant_event_ids)} event(s)"
    )
    flt_node.add(f"rationale: {term(flt.rationale)}")

    v = result.verdict
    badge = _SEV_BADGE.get(v.severity, term(v.severity))
    tree.add(
        f"[dim]Step 3 — Verdict[/dim]  {badge}  "
        f"confidence={v.confidence:.0%}  cites={len(v.cited_event_ids)} event(s)"
    )

    console.print(tree)
    console.print()


def _render_verdict_panel(
    verdict: VerdictSchema,
    *,
    dry_run: bool,
    console: Console,
) -> None:
    sev = verdict.severity
    border = _SEV_COLOR.get(sev, "white")
    badge = _SEV_BADGE.get(sev, term(sev))

    lines: list[str] = [
        f"[bold]Title:[/bold] {term(verdict.title)}",
        f"[bold]Severity:[/bold] {badge}    [bold]Confidence:[/bold] {verdict.confidence:.0%}",
        "",
        term(verdict.description),
    ]

    if verdict.mitre:
        lines += [
            "",
            f"[bold]MITRE:[/bold] {term(verdict.mitre.tactic)} / {term(verdict.mitre.technique_id)}",
        ]

    if verdict.iocs:
        ioc_str = "  ".join(f"{term(i.type)}={term(i.value)}" for i in verdict.iocs[:6])
        lines += ["", f"[bold]IOCs:[/bold] {ioc_str}"]

    cited_preview = ", ".join(term(e) for e in verdict.cited_event_ids[:6])
    if len(verdict.cited_event_ids) > 6:
        cited_preview += "…"
    lines += [
        "",
        f"[bold]Cited events ({len(verdict.cited_event_ids)}):[/bold] [dim]{cited_preview}[/dim]",
        "",
        f"[bold]Recommendation:[/bold] {term(verdict.recommendation_summary)}",
    ]

    title = "VERDICT" + ("  [yellow](dry-run)[/yellow]" if dry_run else "")
    console.print(Panel("\n".join(lines), title=title, border_style=border))


def _render_cited_events_table(result: object, console: Console) -> None:
    cited_ids = set(result.verdict.cited_event_ids)
    events = [ev for ev in result.filtered_events if ev.event_id in cited_ids]
    if not events:
        return

    table = Table(
        "event_id", "timestamp", "host", "user", "source_ip", "action", "outcome",
        title="[bold]Cited events[/bold]",
        header_style="bold dim",
    )
    for ev in events:
        outcome = (ev.event.outcome if ev.event else "") or ""
        if outcome == "failure":
            outcome_cell = f"[red]{outcome}[/red]"
        elif outcome == "success":
            outcome_cell = f"[green]{outcome}[/green]"
        else:
            outcome_cell = term(outcome)

        table.add_row(
            term(ev.event_id[:8]) + "…",
            ev.timestamp.isoformat(),
            term((ev.host.name if ev.host else "") or ""),
            term((ev.user.name if ev.user else "") or ""),
            term((ev.source.ip if ev.source else "") or ""),
            term((ev.event.action if ev.event else "") or ""),
            outcome_cell,
        )
    console.print(table)
    console.print()


def render_json(result: object, *, dry_run: bool) -> str:
    """Serialize the investigation result to JSON."""
    from ai_soc_agent.response import policy

    dropped = list(getattr(result, "dropped_citation_ids", []) or [])
    injected = bool(getattr(result, "injection_in_evidence", False))
    tier = policy.select_tier_for_result(result.verdict, dry_run=dry_run, dropped_citation_ids=dropped,
                                         injection_in_evidence=injected)
    data = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dry_run": dry_run,
        "effective_tier": tier,
        "dropped_citation_ids": dropped,
        "guards": {
            "flagged_event_ids": list(getattr(result, "flagged_event_ids", []) or []),
            "injection_in_evidence": injected,
            "forced_event_ids": list(getattr(result, "forced_event_ids", []) or []),
            "dropped_iocs": list(getattr(result, "dropped_iocs", []) or []),
            "severity_change": getattr(result, "severity_change", None),
        },
        "intent": result.intent.model_dump(),
        "filter": result.filter.model_dump(),
        "verdict": result.verdict.model_dump(),
        "filtered_event_ids": [ev.event_id for ev in result.filtered_events],
    }
    return json.dumps(data, indent=2, default=str)


def guard_notes(result: object) -> list[str]:
    """Plain-language notes on what the deterministic guards changed."""
    notes = []
    forced = list(getattr(result, "forced_event_ids", []) or [])
    if forced:
        notes.append(f"{len(forced)} event(s) the AI filter dropped were analyzed anyway "
                     "(flagged as possible injection, or same source IP as selected events).")
    if getattr(result, "injection_in_evidence", False):
        notes.append("Evidence includes an event that looks like a prompt-injection attempt; "
                     "automatic containment is disabled for this verdict.")
    dropped = list(getattr(result, "dropped_iocs", []) or [])
    if dropped:
        notes.append("Removed IOC(s) not found in any structured field of the cited events: "
                     + ", ".join(str(i.get("value")) for i in dropped[:5]))
    ch = getattr(result, "severity_change", None)
    if ch:
        notes.append(f"Severity adjusted {ch['from']} -> {ch['to']} to stay within the detector's "
                     f"rating band ({ch['floor']}..{ch['ceiling']}).")
    dc = list(getattr(result, "dropped_citation_ids", []) or [])
    if dc:
        notes.append("The model cited event IDs that do not exist (" + ", ".join(dc[:3])
                     + "); they were removed and automatic containment is disabled.")
    return notes


def render_markdown(result: object, *, dry_run: bool) -> str:
    """Render the investigation result as a Markdown report."""
    from ai_soc_agent.response import policy

    v = result.verdict
    dropped = list(getattr(result, "dropped_citation_ids", []) or [])
    tier = policy.select_tier_for_result(v, dry_run=dry_run, dropped_citation_ids=dropped,
                                         injection_in_evidence=bool(getattr(result, "injection_in_evidence", False)))
    tier_names = {1: "Report", 2: "Recommend", 3: "Ask", 4: "Act"}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    mode_note = " — dry-run mode" if dry_run else ""

    lines: list[str] = [
        "# SOC Triage Report",
        "",
        f"_Generated {now}{mode_note}_",
        "",
        "## Verdict",
        "",
        "| Field | Value |",
        "|-------|-------|",
        f"| Title | {md_cell(v.title)} |",
        f"| Severity | **{md_cell(v.severity.upper())}** |",
        f"| Confidence | {v.confidence:.0%} |",
        f"| Effective tier | Tier {tier} — {tier_names.get(tier, '?')} |",
        "",
        "### Description",
        "",
        md(v.description),
        "",
    ]

    if v.mitre:
        lines += [
            "### MITRE ATT&CK",
            "",
            f"- Tactic: {md(v.mitre.tactic)}",
            f"- Technique: {md(v.mitre.technique_id)}",
            "",
        ]

    if v.iocs:
        lines += ["### Indicators of Compromise", ""]
        for ioc in v.iocs:
            lines.append(f"- `{md_code(ioc.type)}`: `{md_code(ioc.value)}`")
        lines.append("")

    lines += [
        "### Recommendation",
        "",
        md(v.recommendation_summary),
        "",
    ]
    notes = guard_notes(result)
    if notes:
        lines += ["### Guards applied", ""] + [f"- {md(n)}" for n in notes] + [""]
    lines += [
        "## Investigation Steps",
        "",
        f"**Step 1 — Intent** (focus: `{md_code(result.intent.focus)}`)",
        "",
        f"> {md_cell(result.intent.focus_question)}",
        "",
    ]

    if result.intent.entities:
        lines.append("Entities: " + ", ".join(f"`{md_code(e)}`" for e in result.intent.entities))
        lines.append("")

    flt = result.filter
    lines += [
        f"**Step 2 — Filter**: selected {len(flt.relevant_event_ids)} event(s)",
        "",
        f"> {md_cell(flt.rationale)}",
        "",
    ]

    cited_preview = " ".join(
        f"`{md_code(eid[:8])}…`" for eid in v.cited_event_ids[:8]
    )
    if len(v.cited_event_ids) > 8:
        cited_preview += " …"
    lines += [
        f"**Step 3 — Cited events** ({len(v.cited_event_ids)}): {cited_preview}",
        "",
    ]

    return "\n".join(lines)
