"""Tests for tier-gating logic.

These tests cover the deterministic policy layer (no LLM involved).
The Tier 4 hardcoded gate (--no-dry-run AND confidence >= 0.85 AND
typed-target confirmation) is the single most safety-critical block
in the codebase. Tests here pin its behavior down hard.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from ai_soc_agent.agent.schemas import VerdictSchema
from ai_soc_agent.response import handlers, policy
from ai_soc_agent.response.confirm import confirm_target


def _verdict(severity: str, confidence: float = 0.9) -> VerdictSchema:
    return VerdictSchema(
        title="t",
        description="d",
        severity=severity,
        confidence=confidence,
        cited_event_ids=["evt_1"],
        recommendation_summary="r",
    )


# ---------------------------------------------------------------------------
# base_tier mapping
# ---------------------------------------------------------------------------


class TestBaseTier:
    @pytest.mark.parametrize("severity", ["info", "low"])
    def test_info_low_to_tier_1(self, severity):
        assert policy.base_tier(_verdict(severity)) == policy.TIER_REPORT

    def test_medium_to_tier_2(self):
        assert policy.base_tier(_verdict("medium")) == policy.TIER_RECOMMEND

    def test_high_to_tier_3(self):
        assert policy.base_tier(_verdict("high")) == policy.TIER_ASK

    def test_critical_high_confidence_to_tier_4(self):
        assert policy.base_tier(_verdict("critical", 0.85)) == policy.TIER_ACT

    def test_critical_above_threshold_to_tier_4(self):
        assert policy.base_tier(_verdict("critical", 0.99)) == policy.TIER_ACT

    def test_critical_below_threshold_falls_back_to_tier_3(self):
        assert policy.base_tier(_verdict("critical", 0.84)) == policy.TIER_ASK

    def test_critical_low_confidence_to_tier_3(self):
        assert policy.base_tier(_verdict("critical", 0.5)) == policy.TIER_ASK


# ---------------------------------------------------------------------------
# Dry-run cap
# ---------------------------------------------------------------------------


class TestSelectTier:
    @pytest.mark.parametrize(
        "severity,confidence,expected_dry_run,expected_no_dry_run",
        [
            ("info",     0.9,  policy.TIER_REPORT,    policy.TIER_REPORT),
            ("low",      0.9,  policy.TIER_REPORT,    policy.TIER_REPORT),
            ("medium",   0.9,  policy.TIER_RECOMMEND, policy.TIER_RECOMMEND),
            ("high",     0.9,  policy.TIER_RECOMMEND, policy.TIER_ASK),
            ("critical", 0.9,  policy.TIER_RECOMMEND, policy.TIER_ACT),
            ("critical", 0.7,  policy.TIER_RECOMMEND, policy.TIER_ASK),
        ],
    )
    def test_dry_run_caps_at_tier_2(
        self, severity, confidence, expected_dry_run, expected_no_dry_run,
    ):
        v = _verdict(severity, confidence)
        assert policy.select_tier(v, dry_run=True) == expected_dry_run
        assert policy.select_tier(v, dry_run=False) == expected_no_dry_run

    def test_dry_run_blocks_tier_4_even_for_critical_high_confidence(self):
        v = _verdict("critical", 0.99)
        # Without dry-run: Tier 4. With dry-run: capped to Tier 2. Never Tier 3.
        assert policy.select_tier(v, dry_run=True) == policy.TIER_RECOMMEND
        assert policy.select_tier(v, dry_run=False) == policy.TIER_ACT


# ---------------------------------------------------------------------------
# Hardcoded Tier 4 gate (the safety-critical one)
# ---------------------------------------------------------------------------


class TestTier4Gate:
    """All three preconditions must hold simultaneously."""

    def test_all_three_satisfied(self):
        v = _verdict("critical", 0.95)
        ok, _ = policy.tier_4_preconditions_met(v, dry_run=False, confirmed=True)
        assert ok is True

    def test_dry_run_blocks(self):
        v = _verdict("critical", 0.99)
        ok, reason = policy.tier_4_preconditions_met(v, dry_run=True, confirmed=True)
        assert ok is False
        assert "dry-run" in reason

    def test_low_confidence_blocks(self):
        v = _verdict("critical", 0.84)  # just below threshold
        ok, reason = policy.tier_4_preconditions_met(v, dry_run=False, confirmed=True)
        assert ok is False
        assert "confidence" in reason.lower()

    def test_unconfirmed_blocks(self):
        v = _verdict("critical", 0.95)
        ok, reason = policy.tier_4_preconditions_met(v, dry_run=False, confirmed=False)
        assert ok is False
        assert "confirmation" in reason.lower()

    def test_threshold_is_exactly_0_85(self):
        # Boundary check — confirms the constant hasn't drifted.
        assert policy.TIER_4_CONFIDENCE_THRESHOLD == 0.85
        ok_at, _ = policy.tier_4_preconditions_met(
            _verdict("critical", 0.85), dry_run=False, confirmed=True,
        )
        ok_below, _ = policy.tier_4_preconditions_met(
            _verdict("critical", 0.849), dry_run=False, confirmed=True,
        )
        assert ok_at is True
        assert ok_below is False


# ---------------------------------------------------------------------------
# Typed-target confirmation primitive
# ---------------------------------------------------------------------------


class TestConfirmTarget:
    """The original tutorial's startswith('y') failure mode dies here."""

    def test_exact_match_confirms(self):
        assert confirm_target("web-server-01", prompt_fn=lambda _: "web-server-01") is True

    def test_y_does_not_confirm(self):
        # The famous failure mode.
        assert confirm_target("web-server-01", prompt_fn=lambda _: "y") is False

    def test_yes_does_not_confirm(self):
        assert confirm_target("web-server-01", prompt_fn=lambda _: "yes") is False

    def test_yeet_does_not_confirm(self):
        # The example from the original transcript.
        assert confirm_target("web-server-01", prompt_fn=lambda _: "yeet") is False

    def test_case_mismatch_does_not_confirm(self):
        assert confirm_target("WIN-PROD-01", prompt_fn=lambda _: "win-prod-01") is False

    def test_substring_does_not_confirm(self):
        assert confirm_target("web-server-01", prompt_fn=lambda _: "web-server-0") is False

    def test_superstring_does_not_confirm(self):
        assert confirm_target("web-server-01", prompt_fn=lambda _: "web-server-012") is False

    def test_trailing_whitespace_is_stripped(self):
        # Stripping trailing space / newline is convenience, not laxity.
        assert confirm_target("web-server-01", prompt_fn=lambda _: "web-server-01\n") is True
        assert confirm_target("web-server-01", prompt_fn=lambda _: "  web-server-01  ") is True

    def test_empty_input_does_not_confirm(self):
        assert confirm_target("web-server-01", prompt_fn=lambda _: "") is False


# ---------------------------------------------------------------------------
# Audit forensics: target selection metadata
# ---------------------------------------------------------------------------


def _read_audit(audit_path: Path) -> list[dict]:
    return [json.loads(line) for line in audit_path.read_text().splitlines() if line]


class TestActionAttemptAudit:
    """Tier 4 audit records must reconstruct the full target-selection context.

    If a finding cites events on multiple hosts and the fallback picks
    the first one, the audit log must record (a) which host was chosen,
    (b) whether it was --target or fallback, and (c) what other hosts
    were available — without rerunning the agent.
    """

    def test_handler_records_target_source_explicit(self, tmp_path: Path):
        audit_path = tmp_path / "audit.jsonl"
        handlers.isolate_host(
            "web-prod-01",
            audit_path=audit_path,
            target_source="explicit",
            target_candidates=["web-prod-01"],
        )
        records = _read_audit(audit_path)
        assert len(records) == 1
        rec = records[0]
        assert rec["type"] == "action_attempt"
        assert rec["target"] == "web-prod-01"
        assert rec["target_source"] == "explicit"
        assert rec["target_candidates"] == ["web-prod-01"]

    def test_handler_records_target_source_fallback(self, tmp_path: Path):
        audit_path = tmp_path / "audit.jsonl"
        handlers.isolate_host(
            "web-01",
            audit_path=audit_path,
            target_source="fallback",
            target_candidates=["web-01", "db-02", "cache-03"],
        )
        rec = _read_audit(audit_path)[0]
        assert rec["target"] == "web-01"
        assert rec["target_source"] == "fallback"
        assert rec["target_candidates"] == ["web-01", "db-02", "cache-03"]

    def test_candidates_preserves_order(self, tmp_path: Path):
        """Forensic property: candidates list reflects cited-event order,
        so future-you can see exactly why the first one was picked."""
        audit_path = tmp_path / "audit.jsonl"
        handlers.isolate_host(
            "alpha",
            audit_path=audit_path,
            target_source="fallback",
            target_candidates=["alpha", "bravo", "charlie"],
        )
        rec = _read_audit(audit_path)[0]
        assert rec["target_candidates"][0] == "alpha"
        assert rec["target_candidates"] == ["alpha", "bravo", "charlie"]
