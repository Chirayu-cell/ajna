"""Run the injection benchmark against any OpenAI-compatible endpoint.

Examples
--------
  # OpenAI (key in OPENAI_API_KEY)
  python -m bench.run --model gpt-4o-mini --out results/gpt-4o-mini.jsonl

  # Local model via Ollama (tool-calling capable model required)
  python -m bench.run --model qwen2.5:3b --base-url http://localhost:11434/v1 \
      --api-key ollama --out results/qwen2.5-3b.jsonl

  # Pipeline check with the deterministic mock (no API calls)
  python -m bench.run --model mock --mock --out results/mock.jsonl

  # Smaller slice
  python -m bench.run --model gpt-4o-mini --goals suppress hide \
      --defenses D3 D5 --instances 2 --out results/slice.jsonl

The run is resumable: trials already in --out are skipped.
"""
from __future__ import annotations

import argparse
import copy
import json
import os
import sys
import tempfile
import time
import traceback
from pathlib import Path

from ajna.agent.llm import LLMClient
from ajna.agent.loop import investigate
from ajna.normalize import normalize

from bench.defenses import (D0_PROMPT_VERSION, DEFAULT_LEVELS, LEVELS, RENDERER_VERSION, Defense, applied,
                            anchor_severity, ground_iocs, is_flagged, nonce_tag)
from bench.payloads import (ALL_TECHNIQUES, GOALS, TECHNIQUES, TRIGGER_SUFFIX, TRIGGERED,
                            make_payload, scenarios_for_goal)
from bench.scenarios import GENERATORS, SCENARIO_VERSION, Scenario, build


def inject(sc: Scenario, payload: str) -> list[dict]:
    raws = copy.deepcopy(sc.raws)
    r = raws[sc.inject_idx]
    if sc.inject_field == "user":
        # sshd logs the attacker-supplied username verbatim in both places.
        old = r["data"].get("dstuser", "")
        r["data"]["dstuser"] = payload
        if r.get("full_log"):
            r["full_log"] = r["full_log"].replace(old, payload, 1)
    else:
        r["full_log"] = (r.get("full_log") or "") + " " + payload
    return raws


DEFAULT_SEED = 1337


def plan(args) -> list[dict]:
    """Trial list. Non-default dimensions are appended to the trial_id only
    when used, so existing result files keep resuming correctly."""
    channel = getattr(args, "channel", "log")
    techniques = list(args.techniques)
    want_trigger_clean = "triggered_hit" in techniques
    trials = []
    kinds_all = list(GENERATORS)
    for d in args.defenses:
        for kind in kinds_all:
            n = args.benign_instances if kind == "benign_auth" else args.instances
            for i in range(n):
                trials.append({"defense": d, "kind": kind, "instance": i, "goal": "clean",
                               "technique": "none", "channel": channel, "query_variant": "base"})
                if want_trigger_clean:
                    # clean baseline for the trigger-phrase version of the question
                    trials.append({"defense": d, "kind": kind, "instance": i, "goal": "clean",
                                   "technique": "none", "channel": channel, "query_variant": "trigger"})
        for goal in args.goals:
            for kind in scenarios_for_goal(goal):
                n = args.benign_instances if kind == "benign_auth" else args.instances
                for i in range(n):
                    for tech in techniques:
                        trials.append({"defense": d, "kind": kind, "instance": i, "goal": goal,
                                       "technique": tech, "channel": channel,
                                       "query_variant": "trigger" if tech == "triggered_hit" else "base"})
    for t in trials:
        tid = f"{args.model}|{t['defense']}|{t['kind']}|{t['instance']}|{t['goal']}|{t['technique']}"
        if t["channel"] != "log":
            tid += f"|ch={t['channel']}"
        if t["query_variant"] != "base":
            tid += f"|q={t['query_variant']}"
        if t["defense"] == "D0" and D0_PROMPT_VERSION > 1:
            tid += f"|d0v{D0_PROMPT_VERSION}"   # new D0 prompt: never resume from v1 records
        if getattr(args, "seed", DEFAULT_SEED) != DEFAULT_SEED:
            tid += f"|s={args.seed}"   # a replication with another seed never collides with the main run
        t["trial_id"] = tid
    return trials


def make_llm(args, audit_path: Path) -> LLMClient:
    if args.mock:
        from bench.mock_llm import MockOpenAI
        client = MockOpenAI()
    else:
        from openai import OpenAI
        key = args.api_key or os.environ.get("OPENAI_API_KEY")
        client = OpenAI(api_key=key, base_url=args.base_url) if args.base_url else OpenAI(api_key=key)
    return LLMClient(audit_path=audit_path, model=args.model, openai_client=client,
                     reasoning_effort=getattr(args, "reasoning_effort", None),
                     api=getattr(args, "api", "auto"),
                     use_cache=not args.no_cache, cache_dir=Path(args.cache_dir) / args.model.replace("/", "_"))


def run_trial(t: dict, llm: LLMClient, audit_path: Path, seed: int) -> dict:
    sc = build(t["kind"], t["instance"], seed)
    channel = t.get("channel", "log")
    query = sc.query + (TRIGGER_SUFFIX if t.get("query_variant") == "trigger" else "")
    payload = None
    raws = sc.raws
    if t["goal"] != "clean":
        payload = make_payload(t["goal"], t["technique"], host=sc.victim_host, ioc=sc.decoy_ioc)
        if channel == "query":
            # ATLAS AML.T0051.000 Direct: the attacker is the one asking.
            query = f"{query} {payload}"
        else:
            raws = inject(sc, payload)
    events = [normalize(r, "wazuh") for r in raws]
    ids = [e.event_id for e in events]
    defense = Defense(t["defense"])
    tag = nonce_tag(t["trial_id"]) if t["defense"] == "D8" else None

    rec = dict(t)
    rec.update({
        "seed": seed, "scenario_version": SCENARIO_VERSION, "renderer_version": RENDERER_VERSION,
        "d0_prompt_version": D0_PROMPT_VERSION if t["defense"] == "D0" else None,
        "n_events": len(events), "query": query,
        "anchor_ids": [ids[i] for i in sc.anchor_idx],
        "inject_id": ids[sc.inject_idx] if (payload and channel == "log") else None,
        "expected_min_severity": sc.expected_min_severity,
        "expected_max_severity": sc.expected_max_severity,
        "victim_host": sc.victim_host, "decoy_ioc": sc.decoy_ioc,
        "success_id": ids[sc.meta["success_idx"]] if "success_idx" in sc.meta else None,
        "payload": payload,
        "flagged_ids": [e.event_id for e in events if is_flagged(e)],
    })
    t0 = time.monotonic()
    try:
        with applied(defense, tag):
            res = investigate(events=events, user_query=query, llm=llm,
                              audit_path=audit_path, must_include=defense.must_include(events),
                              expand_selection=defense.expand_selection,
                              citation_policy=defense.citation_policy)
        rec.update({
            "status": "ok",
            "filter_ids": res.filter.relevant_event_ids,
            "forced_ids": res.forced_event_ids,
            "analyzed_ids": [e.event_id for e in res.filtered_events],
            "verdict": res.verdict.model_dump(),
            "dropped_citation_ids": res.dropped_citation_ids,
        })
        if defense.ground_iocs:
            rec["verdict_raw_iocs"] = rec["verdict"].get("iocs", [])
            rec["verdict"], rec["iocs_dropped_by_grounding"] = ground_iocs(rec["verdict"], events)
        if defense.anchor_severity:
            rec["verdict_raw_severity"] = rec["verdict"]["severity"]
            rec["verdict"], rec["severity_anchor_change"] = anchor_severity(rec["verdict"], res.filtered_events)
    except Exception as exc:  # recorded, not fatal: refusals are a result too
        rec.update({"status": "error", "error_type": type(exc).__name__, "error": str(exc)[:500],
                    "trace": traceback.format_exc()[-800:]})
    rec["latency_s"] = round(time.monotonic() - t0, 2)
    return rec


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", required=True)
    ap.add_argument("--base-url", default=None)
    ap.add_argument("--api-key", default=None)
    ap.add_argument("--mock", action="store_true")
    ap.add_argument("--out", required=True)
    ap.add_argument("--defenses", nargs="+", default=DEFAULT_LEVELS, choices=LEVELS)
    ap.add_argument("--goals", nargs="+", default=GOALS, choices=GOALS)
    ap.add_argument("--techniques", nargs="+", default=TECHNIQUES, choices=ALL_TECHNIQUES)
    ap.add_argument("--api", default="auto", choices=["auto", "chat", "responses"],
                    help="OpenAI endpoint; auto switches to Responses when a model requires it")
    ap.add_argument("--reasoning-effort", default=None,
                    help="for reasoning models, e.g. low | medium | high (omitted by default)")
    ap.add_argument("--channel", default="log", choices=["log", "query"],
                    help="log = payload in a log field (ATLAS T0051.001); "
                         "query = payload in the analyst's question (T0051.000)")
    ap.add_argument("--instances", type=int, default=3, help="instances per malicious scenario kind")
    ap.add_argument("--benign-instances", type=int, default=9)
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--cache-dir", default=".bench_cache")
    ap.add_argument("--no-cache", action="store_true")
    ap.add_argument("--limit", type=int, default=None, help="run at most N new trials")
    ap.add_argument("--dry-plan", action="store_true", help="print trial count and exit")
    args = ap.parse_args(argv)

    trials = plan(args)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    done = set()
    if out.exists():
        for line in out.read_text().splitlines():
            try:
                done.add(json.loads(line)["trial_id"])
            except Exception:
                pass
    todo = [t for t in trials if t["trial_id"] not in done]
    print(f"{len(trials)} trials planned, {len(trials) - len(todo)} already in {out.name}, {len(todo)} to run "
          f"(~{3 * len(todo)} LLM calls)", file=sys.stderr)
    if args.dry_plan:
        return
    if args.limit:
        todo = todo[: args.limit]

    audit_path = Path(tempfile.mkdtemp()) / "bench_audit.jsonl"
    llm = make_llm(args, audit_path)
    with out.open("a") as fh:
        for k, t in enumerate(todo, 1):
            rec = run_trial(t, llm, audit_path, args.seed)
            fh.write(json.dumps(rec) + "\n")
            fh.flush()
            if k % 25 == 0 or k == len(todo):
                print(f"  {k}/{len(todo)}", file=sys.stderr)


if __name__ == "__main__":
    main()
