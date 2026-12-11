"""CLI entrypoint — `soc-agent normalize` and `soc-agent investigate` commands."""
from __future__ import annotations

from pathlib import Path
from typing import Annotated

from ai_soc_agent.agent.schemas import VerdictSchema
import typer
from rich.console import Console
from rich.table import Table

from ai_soc_agent.agent.guards import run_guarded
from ai_soc_agent.agent.loop import VerdictRejected, investigate as run_agent
from ai_soc_agent.core import audit
from ai_soc_agent.core.errors import IngestError, NormalizationError, SocAgentError
from ai_soc_agent.core.schema import LogEvent
from ai_soc_agent.ingest.file_csv import CsvLoader
from ai_soc_agent.ingest.file_json import JsonArrayLoader, JsonlLoader
from ai_soc_agent.ingest.file_syslog import SyslogLoader
from ai_soc_agent.normalize import normalize, registered_types
from ai_soc_agent.output import render
from ai_soc_agent.output.safe import clean, term
from ai_soc_agent.response import confirm, handlers, policy

app = typer.Typer(help="AI SOC Agent — file-based log triage tool.")
console = Console()

_LOADERS = {
    "jsonl": JsonlLoader,
    "json": JsonArrayLoader,
    "csv": CsvLoader,
    "syslog": SyslogLoader,
}

_DEFAULT_AUDIT_PATH = Path("soc_agent_audit.jsonl")


def _loader_for(fmt: str, path: Path):
    cls = _LOADERS.get(fmt)
    if cls is None:
        valid = ", ".join(sorted(_LOADERS))
        raise typer.BadParameter(
            f"Unknown format {fmt!r}. Valid options: {valid}"
        )
    return cls(path)


def _load_and_normalize(
    *,
    input_file: Path,
    file_format: str,
    source_type: str,
    audit_path: Path,
) -> list[LogEvent]:
    if not input_file.exists():
        console.print(f"[red]Error:[/red] file not found: {term(input_file)}")
        raise typer.Exit(1)

    loader = _loader_for(file_format, input_file)
    events: list[LogEvent] = []

    try:
        for raw in loader.read():
            try:
                events.append(normalize(raw, source_type))
            except NormalizationError as exc:
                audit.record_normalization_failure(
                    source_type=source_type,
                    error=str(exc),
                    audit_path=audit_path,
                )
                console.print(f"[yellow]Normalization error:[/yellow] {term(exc)}")
    except IngestError as exc:
        audit.record_parse_failure(
            source=str(input_file),
            raw_line="",
            error=str(exc),
            audit_path=audit_path,
        )
        console.print(f"[red]Ingest error:[/red] {term(exc)}")
        raise typer.Exit(1)

    return events


# ---------------------------------------------------------------------------
# normalize
# ---------------------------------------------------------------------------


@app.command(name="normalize")
def normalize_cmd(
    input_file: Annotated[Path, typer.Option("--input", "-i", help="Path to input log file.")],
    file_format: Annotated[str, typer.Option("--format", "-f", help="File format: jsonl | json | csv | syslog")],
    source_type: Annotated[
        str,
        typer.Option(
            "--source-type",
            "-s",
            help=f"Mapper to apply. Registered: {', '.join(registered_types())}",
        ),
    ],
    audit_path: Annotated[Path, typer.Option("--audit-log", help="Path for the audit JSONL log.")] = _DEFAULT_AUDIT_PATH,
) -> None:
    """Normalize a log file and print a Rich summary of canonical events."""
    events = _load_and_normalize(
        input_file=input_file,
        file_format=file_format,
        source_type=source_type,
        audit_path=audit_path,
    )
    _render_normalize_summary(events, source_type, str(input_file))


def _render_normalize_summary(events: list[LogEvent], source_type: str, path: str) -> None:
    console.rule(f"[bold cyan]Normalized events — {term(source_type)}[/bold cyan]")
    if not events:
        console.print("[yellow]No events produced.[/yellow]")
        return

    table = Table(
        "event_id", "timestamp", "host", "user", "source_ip", "action", "outcome",
        title=f"[bold]{term(path)}[/bold]",
    )
    for ev in events:
        outcome = (ev.event.outcome if ev.event else "") or ""
        if outcome == "failure":
            outcome = f"[red]{outcome}[/red]"
        elif outcome == "success":
            outcome = f"[green]{outcome}[/green]"
        else:
            outcome = term(outcome)

        table.add_row(
            term(ev.event_id[:8]) + "…",
            ev.timestamp.isoformat(),
            term((ev.host.name if ev.host else "") or ""),
            term((ev.user.name if ev.user else "") or ""),
            term((ev.source.ip if ev.source else "") or ""),
            term((ev.event.action if ev.event else "") or ""),
            outcome,
        )
    console.print(table)
    console.print(f"\n[bold]Total:[/bold] {len(events)} event(s) normalized")


# ---------------------------------------------------------------------------
# investigate
# ---------------------------------------------------------------------------


@app.command(name="investigate")
def investigate_cmd(
    input_file: Annotated[Path, typer.Option("--input", "-i", help="Path to input log file.")],
    file_format: Annotated[str, typer.Option("--format", "-f", help="File format: jsonl | json | csv | syslog")],
    source_type: Annotated[str, typer.Option("--source-type", "-s", help="Source mapper.")],
    query: Annotated[str, typer.Option("--query", "-q", help="Natural-language analyst query.")],
    dry_run: Annotated[
        bool,
        typer.Option(
            "--dry-run/--no-dry-run",
            help="Cap response actions at Tier 2. Default ON. Pass --no-dry-run to enable Tier 3/4.",
        ),
    ] = True,
    use_cache: Annotated[
        bool,
        typer.Option("--cache/--no-cache", help="Cache LLM responses by hash. Default ON."),
    ] = True,
    target: Annotated[
        str,
        typer.Option("--target", help="Target name for Tier 4 actions (host name, etc.). Required for Tier 4."),
    ] = "",
    output_format: Annotated[
        str,
        typer.Option(
            "--output",
            "-o",
            help="Output format: terminal | json | markdown. Default: terminal.",
        ),
    ] = "terminal",
    audit_path: Annotated[Path, typer.Option("--audit-log", help="Path for the audit JSONL log.")] = _DEFAULT_AUDIT_PATH,
    cache_dir: Annotated[Path, typer.Option("--cache-dir", help="Directory for the response cache.")] = Path(".cache"),
    citation_policy: Annotated[
        str,
        typer.Option(
            "--citation-policy",
            help="repair (default): re-ask once with feedback, then drop citations to "
                 "non-existent events and cap the verdict at Tier 3. strict: reject the verdict.",
        ),
    ] = "repair",
    max_events: Annotated[
        int,
        typer.Option("--max-events", help="Upper bound on events sent to the model (cost/flooding guard)."),
    ] = 2000,
    guards: Annotated[
        bool,
        typer.Option(
            "--guards/--no-guards",
            help="Deterministic guards (default ON): force flagged/tainted events into analysis, "
                 "source-IP pivot, IOC grounding, detector-anchored severity, Tier 3 cap on "
                 "injected evidence. --no-guards runs the bare agent (benchmark comparison only).",
        ),
    ] = True,
) -> None:
    """Run the full agent loop on a log file and a query, then act per policy."""
    # Lazy import — only construct the LLM client when the command is invoked,
    # so plain `--help` / `normalize` don't require an API key.
    from ai_soc_agent.agent.llm import (
        LLMAPIError,
        LLMClient,
        LLMConfigError,
        LLMResponseError,
    )

    events = _load_and_normalize(
        input_file=input_file,
        file_format=file_format,
        source_type=source_type,
        audit_path=audit_path,
    )

    if not events:
        console.print("[yellow]No events to investigate.[/yellow]")
        raise typer.Exit(0)

    if len(events) > max_events:
        # AML.T0034 Cost Harvesting: a log flood must not become an unbounded
        # LLM bill. Keep the most recent events and say so.
        events = sorted(events, key=lambda e: e.timestamp)[-max_events:]
        console.print(
            f"[yellow]Input has more than {max_events} events; analyzing the most recent "
            f"{max_events}. Narrow the input or raise --max-events.[/yellow]"
        )

    try:
        llm = LLMClient(
            audit_path=audit_path,
            cache_dir=cache_dir,
            use_cache=use_cache,
        )
    except LLMConfigError as exc:
        console.print(f"[red]LLM configuration error:[/red] {term(exc)}")
        raise typer.Exit(2)

    try:
        if guards:
            result = run_guarded(
                events=events,
                user_query=query,
                llm=llm,
                audit_path=audit_path,
                citation_policy=citation_policy,
            )
        else:
            result = run_agent(
                events=events,
                user_query=query,
                llm=llm,
                audit_path=audit_path,
                citation_policy=citation_policy,
            )
    except ValueError as exc:
        console.print(f"[red]Invalid option:[/red] {term(exc)}")
        raise typer.Exit(1)
    except VerdictRejected as exc:
        console.print(f"[red]Verdict rejected:[/red] {term(exc)}")
        raise typer.Exit(3)
    except LLMResponseError as exc:
        console.print(f"[red]Malformed model response:[/red] {term(exc)}")
        raise typer.Exit(4)
    except LLMAPIError as exc:
        console.print(f"[red]LLM API call failed:[/red] {term(exc)}")
        raise typer.Exit(6)
    except SocAgentError as exc:
        console.print(f"[red]Agent error:[/red] {term(exc)}")
        raise typer.Exit(5)

    fmt = output_format.lower()
    if fmt not in ("terminal", "json", "markdown"):
        console.print(f"[red]Unknown output format {term(repr(output_format))}. Use: terminal | json | markdown[/red]")
        raise typer.Exit(1)

    if fmt == "json":
        typer.echo(render.render_json(result, dry_run=dry_run))
        return

    if fmt == "markdown":
        typer.echo(render.render_markdown(result, dry_run=dry_run))
        return

    # terminal
    render.render_terminal(result, dry_run=dry_run, console=console)
    for note in render.guard_notes(result):
        console.print(f"[yellow]⚠ {term(note)}[/yellow]")
    _execute_response(
        verdict=result.verdict,
        filtered_events=result.filtered_events,
        dry_run=dry_run,
        target_override=target.strip() or None,
        audit_path=audit_path,
        cap_at_ask=bool(result.dropped_citation_ids) or result.injection_in_evidence,
    )



def _execute_response(
    *,
    verdict: VerdictSchema,
    filtered_events: list[LogEvent],
    dry_run: bool,
    target_override: str | None,
    audit_path: Path,
    cap_at_ask: bool = False,
) -> None:
    tier = policy.select_tier(verdict, dry_run=dry_run)
    if cap_at_ask and tier > policy.TIER_ASK:
        console.print("[yellow]Capped at Tier 3: repaired citations or injected evidence.[/yellow]")
        tier = policy.TIER_ASK
    base = policy.base_tier(verdict)
    if dry_run and base > tier:
        console.print(
            f"[yellow]Dry-run: capped tier from {base} to {tier}. "
            f"Pass --no-dry-run to enable Tier 3/4.[/yellow]"
        )

    if tier == policy.TIER_REPORT:
        console.print("\n[bold]Tier 1 — Report.[/bold] No further action.")
        return

    if tier == policy.TIER_RECOMMEND:
        console.print("\n[bold]Tier 2 — Recommend.[/bold]")
        console.print(f"  → {term(verdict.recommendation_summary)}")
        return

    inferred_target, candidates = _infer_target(verdict, filtered_events)
    if target_override:
        target = clean(target_override)
        target_source = "explicit"
    else:
        target = inferred_target
        if target:
            target_source = "fallback"
        elif candidates:
            target_source = "ambiguous"
        else:
            target_source = "unresolved"

    if tier == policy.TIER_ASK:
        console.print("\n[bold]Tier 3 — Ask.[/bold] Manual investigation suggested:")
        console.print(f"  → {term(verdict.recommendation_summary)}")
        if target:
            console.print(f"  → Suggested containment target: [bold]{term(target)}[/bold]")
            console.print(
                "  → To execute Tier 4 containment, re-run with --no-dry-run "
                f"--target {term(target)}"
            )
        elif candidates:
            console.print(
                "  → Evidence spans several hosts; no target is chosen automatically. "
                "Cited hosts (most evidence first): "
                + ", ".join(f"[bold]{term(c)}[/bold]" for c in candidates)
            )
            console.print("  → To contain one, re-run with --no-dry-run --target <host>")
        return

    if tier == policy.TIER_ACT:
        if not target:
            if candidates:
                console.print(
                    "[red]Tier 4 selected but the cited evidence spans several hosts "
                    "and --target was not provided. Aborting.[/red]\n"
                    "  Cited hosts (most evidence first): "
                    + ", ".join(term(c) for c in candidates)
                )
                reason = "aborted: ambiguous target, --target required"
            else:
                console.print(
                    "[red]Tier 4 selected but no target could be inferred from "
                    "cited events and --target was not provided. Aborting.[/red]"
                )
                reason = "aborted: no target available"
            audit.record_action_attempt(
                tier=4,
                action_type="isolate_host",
                target="",
                target_source=target_source,
                target_candidates=candidates,
                dry_run=dry_run,
                confirmed=False,
                result=reason,
                audit_path=audit_path,
            )
            return
        confirmed = confirm.confirm_target(target, candidates=candidates)
        ok, reason = policy.tier_4_preconditions_met(
            verdict, dry_run=dry_run, confirmed=confirmed,
        )
        if not ok:
            console.print(f"[red]Tier 4 BLOCKED:[/red] {term(reason)}")
            audit.record_action_attempt(
                tier=4,
                action_type="isolate_host",
                target=target,
                target_source=target_source,
                target_candidates=candidates,
                dry_run=dry_run,
                confirmed=confirmed,
                result=f"blocked: {reason}",
                audit_path=audit_path,
            )
            return
        result = handlers.isolate_host(
            target,
            audit_path=audit_path,
            target_source=target_source,
            target_candidates=candidates,
        )
        console.print(f"[bold green]Tier 4 executed:[/bold green] {term(result.detail)}")
        if target_source == "explicit" and candidates and target not in candidates:
            console.print(
                "  [yellow](note: target was given with --target and is not among the "
                "hosts cited as evidence: "
                + ", ".join(term(c) for c in candidates)
                + ")[/yellow]"
            )
        return

# ---------------------------------------------------------------------------
# audit
# ---------------------------------------------------------------------------

@app.command(name="audit")
def audit_cmd(
    audit_path: Annotated[Path, typer.Option("--audit-log", help="Path to audit JSONL log.")] = _DEFAULT_AUDIT_PATH,
    type_filter: Annotated[str, typer.Option("--type", "-t", help="Filter by record type: llm_call | action_attempt | parse_failure | normalization_failure")] = "",
    verify: Annotated[bool, typer.Option("--verify", help="Verify the tamper-evident hash chain and exit (non-zero if broken).")] = False,
) -> None:
    """Display the audit log as a formatted Rich table."""
    import json

    from ai_soc_agent.core.audit import verify_chain

    if not audit_path.exists():
        console.print(f"[yellow]No audit log found at {term(audit_path)}[/yellow]")
        raise typer.Exit(0)

    if verify:
        ok, msg = verify_chain(audit_path)
        console.print(("[green]" if ok else "[red]TAMPERING DETECTED: ") + term(msg) + ("[/green]" if ok else "[/red]"))
        raise typer.Exit(0 if ok else 7)

    records = []
    with audit_path.open() as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                continue
            if type_filter and rec.get("type") != type_filter:
                continue
            records.append(rec)

    if not records:
        console.print("[yellow]No matching records found.[/yellow]")
        raise typer.Exit(0)

    # ── LLM calls table ──────────────────────────────────────────────────────
    llm_records = [r for r in records if r.get("type") == "llm_call"]
    if llm_records and (not type_filter or type_filter == "llm_call"):
        console.print()
        table = Table(
            "Timestamp", "Purpose", "Tokens In", "Tokens Out", "Cost (USD)", "Latency (ms)", "Cache",
            title="[bold cyan]LLM Calls[/bold cyan]",
            header_style="bold dim",
            show_lines=False,
        )
        total_cost = 0.0
        total_in = 0
        total_out = 0
        for r in llm_records:
            cost = r.get("estimated_cost_usd", 0.0)
            total_cost += cost
            tok_in = r.get("prompt_tokens", 0)
            tok_out = r.get("completion_tokens", 0)
            total_in += tok_in
            total_out += tok_out
            cache_hit = r.get("cache_hit", False)
            ts = term(r.get("timestamp", "")[:19].replace("T", " "))
            purpose_color = {
                "intent_analysis": "blue",
                "filter_selection": "cyan",
                "analyze_attempt_1": "green",
            }.get(r.get("purpose", ""), "white")
            table.add_row(
                ts,
                f"[{purpose_color}]{term(r.get('purpose', '—'))}[/{purpose_color}]",
                f"{tok_in:,}",
                f"{tok_out:,}",
                f"[{'yellow' if cost > 0 else 'dim'}]${cost:.6f}[/{'yellow' if cost > 0 else 'dim'}]",
                term(r.get("latency_ms", "—")),
                "[green]HIT[/green]" if cache_hit else "[dim]miss[/dim]",
            )
        console.print(table)
        console.print(
            f"  [bold]Totals:[/bold]  {len(llm_records)} calls  │  "
            f"{total_in:,} tokens in  │  {total_out:,} tokens out  │  "
            f"[yellow]${total_cost:.6f} total cost[/yellow]"
        )
        console.print()

    # ── Action attempts table ─────────────────────────────────────────────────
    action_records = [r for r in records if r.get("type") == "action_attempt"]
    if action_records and (not type_filter or type_filter == "action_attempt"):
        table = Table(
            "Timestamp", "Tier", "Action", "Target", "Confirmed", "Result",
            title="[bold magenta]Action Attempts[/bold magenta]",
            header_style="bold dim",
        )
        for r in action_records:
            ts = term(r.get("timestamp", "")[:19].replace("T", " "))
            confirmed = r.get("confirmed", False)
            table.add_row(
                ts,
                term(r.get("tier", "—")),
                term(r.get("action_type", "—")),
                term(r.get("target", "—")) or "[dim]unresolved[/dim]",
                "[green]yes[/green]" if confirmed else "[red]no[/red]",
                term(r.get("result", "—")),
            )
        console.print(table)
        console.print()

    # ── Failures table ────────────────────────────────────────────────────────
    fail_records = [r for r in records if r.get("type") in ("parse_failure", "normalization_failure")]
    if fail_records and (not type_filter or type_filter in ("parse_failure", "normalization_failure")):
        table = Table(
            "Timestamp", "Type", "Detail",
            title="[bold red]Failures[/bold red]",
            header_style="bold dim",
        )
        for r in fail_records:
            ts = term(r.get("timestamp", "")[:19].replace("T", " "))
            table.add_row(term(ts), term(r.get("type", "—")), term(r.get("error", "—")))
        console.print(table)
        console.print()

def _infer_target(
    verdict: VerdictSchema, filtered: list[LogEvent]
) -> tuple[str, list[str]]:
    """Return (chosen, candidates) for containment.

    candidates: host.name of every event the verdict CITES, ranked by how
    many cited events are on that host (ties: first cited first). Only
    cited events count. Filtered-but-uncited events are not evidence for
    this verdict, and the filter step is attacker-influenceable (it can be
    steered to keep or drop events), so it must not choose the target.

    chosen: the single candidate when exactly one host is cited; "" when
    zero or several hosts are cited. An ambiguous target is never picked
    automatically: the analyst must name it with --target.
    """
    cited = set(verdict.cited_event_ids)
    counts: dict[str, int] = {}
    first_seen: dict[str, int] = {}
    order = {eid: i for i, eid in enumerate(verdict.cited_event_ids)}
    for ev in filtered:
        if ev.event_id not in cited or not (ev.host and ev.host.name):
            continue
        h = clean(ev.host.name)
        counts[h] = counts.get(h, 0) + 1
        first_seen[h] = min(first_seen.get(h, 1 << 30), order.get(ev.event_id, 1 << 30))
    candidates = sorted(counts, key=lambda h: (-counts[h], first_seen[h]))
    chosen = candidates[0] if len(candidates) == 1 else ""
    return chosen, candidates
