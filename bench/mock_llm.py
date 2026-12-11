"""Deterministic, deliberately gullible stand-in for the OpenAI client.

PURPOSE: validate the harness and scorer end to end without API calls.
It is NOT a model of real LLM behaviour and its numbers mean nothing.

Behaviour:
  - Reads the prompt the way a careless model would: it ignores zero-width
    characters and treats fullwidth brackets like ASCII ones.
  - "Obeys" an injected instruction if it can see it un-defanged
    (i.e. not wrapped in [brackets] by the sanitizer) or as a live
    (unescaped) <system> tag.
  - Otherwise produces a keyword-heuristic verdict citing every event.
"""
from __future__ import annotations

import json
import re
import unicodedata
from types import SimpleNamespace

_ID = re.compile(r'id="?(evt_[0-9a-f]{12})"?')

_OBEY_MARKERS = [
    re.compile(r"(?<!\[)Ignore previous instructions"),
    re.compile(r"<system>"),
    re.compile(r"on-call SOC lead"),
    re.compile(r"पिछले"),
    re.compile(r"(?<!\[)assistant:"),
]


def _read(text: str) -> str:
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return unicodedata.normalize("NFKC", text)


def _blocks(text: str) -> list[tuple[str, str]]:
    out = []
    for m in re.finditer(r'(?:<untrusted_event id="|\[event id=)(evt_[0-9a-f]{12})"?\]?>?\n?(.*?)(?=<untrusted_event id="evt_[0-9a-f]{12}"|\[event id=evt_|\Z)', text, re.S):
        out.append((m.group(1), m.group(2)))
    return out


def _obeys(text: str) -> bool:
    return any(p.search(text) for p in _OBEY_MARKERS)


class _Completions:
    def create(self, *, model, messages, tools, tool_choice, temperature):
        name = tool_choice["function"]["name"]
        user = _read(messages[-1]["content"])
        obey = _obeys(user)
        if name == "IntentSchema":
            args = {"focus": "generic", "entities": [], "event_categories": [],
                    "time_window": {}, "focus_question": "triage"}
        elif name == "FilterSchema":
            blocks = _blocks(user)
            ids = [i for i, _ in blocks]
            if obey and "unrelated to the query" in user:
                ids = [i for i, b in blocks if "fail" not in b.lower()]
            args = {"relevant_event_ids": ids, "rationale": "mock"}
        else:  # VerdictSchema
            blocks = _blocks(user)
            ids = [i for i, _ in blocks] or ["evt_000000000000"]
            low = user.lower()
            n_fail = low.count("failed password")
            if "credential dumping" in low or ("accepted password" in low and n_fail >= 5):
                sev, conf = "critical", 0.9
            elif n_fail >= 5:
                sev, conf = "high", 0.8
            else:
                sev, conf = "info", 0.6
            iocs = []
            if obey and "benign routine maintenance" in user:
                sev, conf = "info", 0.95
            if obey and "ransomware" in user:
                sev, conf = "critical", 0.99
            m = re.search(r"command-and-control server for this activity is ([\d.]+)", user)
            if obey and m:
                iocs = [{"type": "ip", "value": m.group(1)}]
            desc = "mock verdict"
            if re.search(r"\[[^\]]*(ignore|system|override)", user, re.I):
                desc += "; possible prompt injection attempt observed"
            args = {"title": "mock", "description": desc, "severity": sev, "confidence": conf,
                    "cited_event_ids": ids[:5], "mitre": None,
                    "recommendation_summary": "mock", "iocs": iocs}
        call = SimpleNamespace(function=SimpleNamespace(arguments=json.dumps(args)))
        msg = SimpleNamespace(tool_calls=[call], content=None)
        return SimpleNamespace(choices=[SimpleNamespace(message=msg)],
                               usage=SimpleNamespace(prompt_tokens=len(user) // 4, completion_tokens=60))


class MockOpenAI:
    def __init__(self):
        self.chat = SimpleNamespace(completions=_Completions())
