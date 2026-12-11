"""Neutralize untrusted text before it reaches a renderer.

Everything the model writes (verdict title, description, recommendation,
filter rationale, intent fields, MITRE fields, IOC values) and every log
field (user names, hosts, actions) can carry attacker-chosen content.

Terminal output goes through Rich, which interprets ``[tag]...[/tag]``
markup. Without escaping, model output could:
  * forge UI lines ("[green]Tier 1 — Report.[/green] No further action."),
  * render clickable links to attacker URLs ("[link=http://...]"),
  * hide text from the analyst ("[black on black]..."),
  * crash rendering with an unmatched closing tag ("[/bold]"),
  * silently DELETE bracketed text, including the sanitizer's own
    defanged spans ("[ignore previous instructions]" is read as an
    unknown style tag and dropped from the screen).
(MITRE ATLAS AML.T0077 LLM Response Rendering, AML.T0067 Trusted Output
Components Manipulation.)

Markdown reports have the same class of problem: ``![](http://...)``
makes a viewer fetch an attacker URL when the report is opened, and
links/HTML/pipes can forge structure.

Use ``term()`` for anything passed to Rich, ``md()`` for Markdown body
text, ``md_cell()`` inside Markdown tables, ``md_code()`` inside
backticks.
"""
from __future__ import annotations

import re
import unicodedata

from rich.markup import escape as _rich_escape

# C0/C1 control chars except \t and \n (ESC sequences, BEL, etc.).
_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
# Markdown characters that can create links, images, HTML, emphasis,
# headings, code spans or table cells.
_MD_SPECIAL = re.compile(r"([\\`*_\[\]()!<>|#{}])")


def clean(value: object) -> str:
    """Strip control characters and invisible format characters
    (zero-width, bidi overrides, tag characters) that can make what an
    analyst sees differ from what the text says."""
    if value is None:
        return ""
    s = _CONTROL.sub("", str(value))
    return "".join(ch for ch in s if unicodedata.category(ch) != "Cf")


def term(value: object) -> str:
    """Safe for Rich console.print / Panel / Table / Tree."""
    return _rich_escape(clean(value))


def md(value: object) -> str:
    """Safe Markdown body text (no live links, images, HTML or headings)."""
    return _MD_SPECIAL.sub(r"\\\1", clean(value))


def md_cell(value: object) -> str:
    """Safe inside a Markdown table cell (also flattens newlines)."""
    return md(value).replace("\n", " ").replace("\r", " ")


def md_code(value: object) -> str:
    """Safe inside a single-backtick code span."""
    return clean(value).replace("`", "'").replace("\n", " ")
