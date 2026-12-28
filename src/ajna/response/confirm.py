"""Typed-target-name confirmation primitive.

docs/original-design-notes.md §2: the analyst must type the *target name* exactly to
confirm a destructive Tier 4 action. Not "y", not "yes", not anything
that startswith("y"). The typo-isolates-prod failure mode the original
tutorial shipped with dies here.

Whitespace is stripped (trailing newline / accidental space is fine).
Case is significant — host names are case-sensitive in many contexts
and we don't want "WIN-PROD-01" to be confirmed by typing
"win-prod-01".
"""
from __future__ import annotations

from typing import Callable, Optional


def confirm_target(
    target: str,
    *,
    prompt_fn: Optional[Callable[[str], str]] = None,
    candidates: Optional[list[str]] = None,
) -> bool:
    """Return True iff the user types `target` exactly (after .strip()).

    `prompt_fn` is injectable for testing; defaults to builtin input().
    `candidates`: every host cited as evidence. When more than the target
    is listed, the prompt shows them all so the analyst sees what else the
    evidence touched before confirming. Control and invisible characters
    are stripped from displayed names so the prompt cannot be spoofed.
    """
    from ajna.output.safe import clean

    if prompt_fn is None:
        prompt_fn = input

    shown = clean(target)
    others = [clean(c) for c in (candidates or []) if clean(c) != shown]
    extra = ""
    if others:
        extra = "  Other hosts in the cited evidence: " + ", ".join(others) + "\n"
    typed = prompt_fn(
        f"\nTIER 4 CONTAINMENT REQUESTED.\n"
        f"To confirm, type the target name EXACTLY (case-sensitive):\n"
        f"  Target: {shown}\n"
        f"{extra}"
        f"> "
    )
    return typed.strip() == target
