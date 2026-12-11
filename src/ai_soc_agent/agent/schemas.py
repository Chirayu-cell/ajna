"""Pydantic schemas for structured LLM outputs.

Each LLM-facing step (intent, filter, analyze) submits its result via
function-calling against one of these schemas. We never free-form-parse
model output — the model's tool-call arguments are validated by these
models or rejected.
"""
from __future__ import annotations

from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


# ---------------------------------------------------------------------------
# Step 1: intent extraction
# ---------------------------------------------------------------------------


class TimeWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    start: Optional[str] = None
    end: Optional[str] = None


class IntentSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    focus: Literal["host", "user", "ip", "time_window", "rule", "generic"]
    entities: list[str] = Field(default_factory=list)
    event_categories: list[str] = Field(default_factory=list)
    time_window: TimeWindow = Field(default_factory=TimeWindow)
    focus_question: str


# ---------------------------------------------------------------------------
# Step 2: relevance filter
# ---------------------------------------------------------------------------


class FilterSchema(BaseModel):
    model_config = ConfigDict(extra="forbid")

    relevant_event_ids: list[str] = Field(default_factory=list)
    rationale: str


# ---------------------------------------------------------------------------
# Step 3: triage verdict
# ---------------------------------------------------------------------------


class IOC(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: Literal["ip", "domain", "hash", "url"]
    value: str


class MitreMapping(BaseModel):
    model_config = ConfigDict(extra="forbid")
    tactic: str
    technique_id: str


Severity = Literal["info", "low", "medium", "high", "critical"]


class VerdictSchema(BaseModel):
    """The model's analytic verdict.

    cited_event_ids must be non-empty AND every id must appear in the
    input. The Pydantic schema does not enforce non-empty; the agent
    loop validates that against the actual filtered events and rejects
    + retries once if violated. See task #4.
    """

    model_config = ConfigDict(extra="forbid")

    title: str = Field(max_length=200)
    description: str
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    cited_event_ids: list[str] = Field(default_factory=list)
    mitre: Optional[MitreMapping] = None
    recommendation_summary: str
    iocs: list[IOC] = Field(default_factory=list)
