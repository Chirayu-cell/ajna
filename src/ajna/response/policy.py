"""Severity / confidence → tier mapping.

TIERS (per task #5):
  1 = Report only          (no side effects)
  2 = Recommend            (prints investigation steps)
  3 = Ask                  (interactive confirmation prompt; no execution)
  4 = Act                  (executes containment — stub for now)

DRY-RUN (per task #6): caps the effective tier at 2 regardless of
verdict. Default is dry-run ON; --no-dry-run is required to enable
Tier 3 / 4. Hardcoded.

TIER 4 GATE (per task #7): hardcoded triple AND. Cannot be relaxed by
configuration. The original tutorial's startswith("y") failure mode
dies here.
"""
from __future__ import annotations

from ajna.agent.schemas import VerdictSchema

TIER_REPORT = 1
TIER_RECOMMEND = 2
TIER_ASK = 3
TIER_ACT = 4

# Hardcoded — docs/original-design-notes.md §2 / task #7. Do NOT make configurable.
TIER_4_CONFIDENCE_THRESHOLD = 0.85


def base_tier(verdict: VerdictSchema) -> int:
    """Map severity + confidence to the tier the verdict deserves, ignoring dry-run."""
    sev = verdict.severity
    if sev in ("info", "low"):
        return TIER_REPORT
    if sev == "medium":
        return TIER_RECOMMEND
    if sev == "high":
        return TIER_ASK
    if sev == "critical":
        if verdict.confidence >= TIER_4_CONFIDENCE_THRESHOLD:
            return TIER_ACT
        return TIER_ASK
    return TIER_REPORT  # fallback for unknown severities


def select_tier(verdict: VerdictSchema, *, dry_run: bool) -> int:
    """Select the effective tier, applying the dry-run cap.

    Dry-run caps at Tier 2. This is the user-facing safety lever per
    task #6 — ALWAYS enforce here, never bypass.
    """
    tier = base_tier(verdict)
    if dry_run:
        return min(tier, TIER_RECOMMEND)
    return tier


def tier_4_preconditions_met(
    verdict: VerdictSchema,
    *,
    dry_run: bool,
    confirmed: bool,
) -> tuple[bool, str]:
    """Hardcoded Tier 4 gate — all three must be true.

    Returns (ok, reason). ok=True only if all preconditions hold.
    """
    if dry_run:
        return False, "dry-run is enabled; --no-dry-run is required for Tier 4"
    if verdict.confidence < TIER_4_CONFIDENCE_THRESHOLD:
        return False, (
            f"verdict confidence {verdict.confidence:.2f} is below the "
            f"hardcoded Tier 4 threshold of {TIER_4_CONFIDENCE_THRESHOLD}"
        )
    if not confirmed:
        return False, "typed-target-name confirmation was not received"
    return True, "all Tier 4 preconditions satisfied"


def select_tier_for_result(verdict: VerdictSchema, *, dry_run: bool,
                           dropped_citation_ids: list[str] | None = None,
                           injection_in_evidence: bool = False) -> int:
    """select_tier, plus two caps at Tier 3 (a human decides; never
    automatic containment):
      * the verdict's citations had to be repaired (it referenced events
        that do not exist, typically forged IDs from attacker-written text);
      * the analyzed evidence contains an event flagged as injected.
    """
    tier = select_tier(verdict, dry_run=dry_run)
    if (dropped_citation_ids or injection_in_evidence) and tier > TIER_ASK:
        tier = TIER_ASK
    return tier
