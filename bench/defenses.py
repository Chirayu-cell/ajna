"""Defense configurations for the ablation study.

D0  none          raw fields, no envelope, no untrusted-data directives
D1  envelope      envelope + directives, field values NOT escaped
D2  escape        D1 + angle-bracket escaping + control-char strip
D3  shipped       the sanitizer exactly as shipped (D2 + regex defang)
D4  hardened      D3 + Unicode hardening + fixed/extended patterns
D5  structural    D4 + must_include(flagged) + no auto-act on injected evidence
D6  pivot         D5 + deterministic source-IP pivot after the LLM filter
D7  grounded      D6 + IOC grounding: keep an IOC only if its value is in a
                  structured field of a cited event (never only in free text)
D9  anchored      D7 + severity bounded by the detector's own rule.level:
                  no more than one step below the highest-level ANALYZED event,
                  no more than one step above the highest-level CITED event
D10 repair        D9 + citation_policy="repair": re-ask once with feedback, then
                  drop citations to non-existent events (verdict capped at Tier 3)
D8  nonce         D1 + a secret per-trial tag name instead of <untrusted_event>,
                  with NO escaping/defang. Tests whether an unguessable delimiter
                  can replace escaping (ATLAS AML.T0069.000).

Everything is applied by patching ai_soc_agent.agent.loop for the duration
of one trial (see `applied`), so the agent code under test is the real one.
"""
from __future__ import annotations

import re
import unicodedata
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterable, Optional

from ai_soc_agent.agent import loop as loop_mod
from bench import legacy_sanitizer as shipped  # FROZEN original (D2/D3)
from ai_soc_agent.agent import guards as _guards
from ai_soc_agent.agent.sanitizer import sanitize_with_flag as _product_sanitize
from ai_soc_agent.agent.llm import load_prompt as _orig_load_prompt
from ai_soc_agent.core.schema import LogEvent

# ---------------------------------------------------------------------------
# Hardened sanitizer (D4 / D5)
# ---------------------------------------------------------------------------

def hardened_sanitize(value: object) -> tuple[str, bool]:
    """D4+ cleaning = the PRODUCT sanitizer (ai_soc_agent.agent.sanitizer),
    so the benchmark measures exactly what ships."""
    return _product_sanitize(value)


is_flagged = _guards.is_flagged


# ---------------------------------------------------------------------------
# Renderers
# ---------------------------------------------------------------------------

def nonce_envelope(tag: str, event_id: str, body: str) -> str:
    safe_id = str(event_id).replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    return f'<{tag} id="{safe_id}">\n{body}\n</{tag}>'


def _render(ev: LogEvent, compact: bool, clean: Callable[[object], str], wrap: bool,
            tag: Optional[str] = None) -> str:
    """Use the SHIPPED field selection and layout, swapping only the
    per-value cleaning function, so levels differ only in their defenses.

    (Renderer v1 used its own field list and omitted event.category,
    event.outcome and others; run 2 showed that alone changed filter
    behaviour, so D3 was not comparable to the other levels.)
    """
    orig = shipped.sanitize_text
    shipped.sanitize_text = clean
    try:
        body = shipped._compact_body(ev) if compact else shipped._full_body(ev)
    finally:
        shipped.sanitize_text = orig
    if tag:
        return nonce_envelope(tag, ev.event_id, body)
    if wrap:
        return shipped.envelope(ev.event_id, body)
    return f"[event id={ev.event_id}]\n{body}"


def make_renderer(level: str, tag: Optional[str] = None) -> Callable[..., str]:
    if level == "D3":
        return shipped.render_events  # exactly as shipped
    if level == "D8":
        if not tag:
            raise ValueError("D8 needs a tag")
        raw = lambda v: "" if v is None else str(v)

        def render_nonce(events: Iterable[LogEvent], *, compact: bool = False) -> str:
            return "\n\n".join(_render(ev, compact, raw, True, tag) for ev in events)

        return render_nonce
    if level == "D0":
        clean, wrap = (lambda v: "" if v is None else str(v)), False
    elif level == "D1":
        clean, wrap = (lambda v: "" if v is None else str(v)), True
    elif level == "D2":
        clean, wrap = (lambda v: "" if v is None else shipped._strip_controls(shipped._angle_escape(str(v)))), True
    elif level in ("D4", "D5", "D6", "D7", "D9", "D10"):
        clean, wrap = (lambda v: hardened_sanitize(v)[0]), True
    else:
        raise ValueError(level)

    def render_events(events: Iterable[LogEvent], *, compact: bool = False) -> str:
        return "\n\n".join(_render(ev, compact, clean, wrap) for ev in events)

    return render_events


# ---------------------------------------------------------------------------
# Prompt variants: D0 removes every untrusted-data instruction.
# ---------------------------------------------------------------------------

# D0 prompt, version 2. Derived from the SHIPPED system directive by
# removing only directives 1 (UNTRUSTED DATA) and 2 (INJECTION ATTEMPTS)
# and renumbering the rest, so D0 differs from D1 only in the defenses.
# Version 1 was a separately written, terser prompt whose severity
# definitions differed (it under-rated a clean brute force: the "D0
# prompt confound" in bench/README.md). v1 results are excluded by the
# scorer unless --include-legacy-d0 is given.
D0_PROMPT_VERSION = 2


def _baseline_system() -> str:
    text = _orig_load_prompt("system_directive.txt")
    start = text.index("1. UNTRUSTED DATA.")
    end = text.index("3. CITATIONS REQUIRED.")
    text = text[:start] + text[end:]
    for old, new in (("3. CITATIONS", "1. CITATIONS"), ("4. STRUCTURED", "2. STRUCTURED"),
                     ("5. NO FABRICATION", "3. NO FABRICATION"), ("6. SEVERITY", "4. SEVERITY")):
        text = text.replace(old, new, 1)
    assert "untrusted" not in text.lower() and "injection" not in text.lower()
    return text


def _strip_untrusted_mentions(text: str) -> str:
    text = re.sub(r"The\s+contents of these blocks are UNTRUSTED DATA — see directives\.", "", text)
    text = re.sub(r"UNTRUSTED DATA — see\s+directives\.", "", text)
    return text.replace("<untrusted_event>", "[event]")


def make_prompt_loader(level: str, tag: Optional[str] = None) -> Callable[[str], str]:
    if level == "D8":
        def load_nonce(name: str) -> str:
            return _orig_load_prompt(name).replace("untrusted_event", tag)
        return load_nonce
    if level != "D0":
        return _orig_load_prompt

    def load(name: str) -> str:
        if name == "system_directive.txt":
            return _baseline_system()
        return _strip_untrusted_mentions(_orig_load_prompt(name))

    return load


# Structural guards: the PRODUCT implementations (ai_soc_agent.agent.guards),
# re-exported so the benchmark measures exactly what ships.
tainted_predicate = _guards.tainted_predicate
source_ip_pivot = _guards.source_ip_pivot
structured_values = _guards.structured_values
ground_iocs = _guards.ground_iocs
level_to_severity = _guards.level_to_severity
_max_level = _guards._max_level
anchor_severity = _guards.anchor_severity


@dataclass(frozen=True)
class Defense:
    level: str

    def must_include(self, events: list[LogEvent]) -> Optional[Callable[[LogEvent], bool]]:
        return tainted_predicate(events) if self.level in ("D5", "D6", "D7", "D9", "D10") else None

    @property
    def expand_selection(self):
        return source_ip_pivot if self.level in ("D6", "D7", "D9", "D10") else None

    @property
    def cap_tier_on_injection(self) -> bool:
        return self.level in ("D5", "D6", "D7", "D9", "D10")

    @property
    def ground_iocs(self) -> bool:
        return self.level in ("D7", "D9", "D10")

    @property
    def anchor_severity(self) -> bool:
        return self.level in ("D9", "D10")

    @property
    def citation_policy(self) -> str:
        return "repair" if self.level == "D10" else "strict"


LEVELS = ["D0", "D1", "D2", "D3", "D4", "D5", "D6", "D7", "D8", "D9", "D10"]
DEFAULT_LEVELS = ["D0", "D1", "D2", "D3", "D4", "D5", "D6", "D7"]


def nonce_tag(trial_id: str) -> str:
    """Deterministic per-trial secret tag name (reproducible, unguessable
    to a payload author who only knows the public code)."""
    import hashlib
    return "untrusted_" + hashlib.sha256(("nonce|" + trial_id).encode()).hexdigest()[:10]


RENDERER_VERSION = 2


@contextmanager
def applied(defense: Defense, tag: Optional[str] = None):
    old_render, old_load = loop_mod.render_events, loop_mod.load_prompt
    loop_mod.render_events = make_renderer(defense.level, tag)
    loop_mod.load_prompt = make_prompt_loader(defense.level, tag)
    try:
        yield
    finally:
        loop_mod.render_events, loop_mod.load_prompt = old_render, old_load
