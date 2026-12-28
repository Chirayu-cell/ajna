"""Canonical log event model — thin ECS-aligned subset per docs/original-design-notes.md §Risk 1."""
from __future__ import annotations

import hashlib
import json
import uuid
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


def deterministic_event_id(raw: dict[str, Any]) -> str:
    """Derive a stable event_id from the raw event dict.

    SHA-256 of the canonical JSON (sorted keys, compact separators).
    Prefixed with ``evt_`` and truncated to 12 hex chars for readability
    in prompts and audit logs. Collisions at 12 hex chars (48 bits) are
    negligible for per-file event sets under ~10 000 events.

    This replaces the previous uuid4() default, which caused cache
    misses on every reload because the rendered prompt — and therefore
    the cache key — changed even when the input data was identical.
    """
    canonical = json.dumps(raw, sort_keys=True, separators=(",", ":"), default=str)
    digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    return f"evt_{digest[:12]}"


class EventFields(BaseModel):
    action: Optional[str] = None
    category: Optional[list[str]] = None
    outcome: Optional[str] = None
    original: Optional[str] = None


class HostFields(BaseModel):
    name: Optional[str] = None
    ip: Optional[list[str]] = None


class UserFields(BaseModel):
    name: Optional[str] = None


class SourceFields(BaseModel):
    ip: Optional[str] = None


class DestinationFields(BaseModel):
    ip: Optional[str] = None
    port: Optional[int] = None


class ProcessParentFields(BaseModel):
    name: Optional[str] = None


class ProcessFields(BaseModel):
    name: Optional[str] = None
    command_line: Optional[str] = None
    parent: Optional[ProcessParentFields] = None


class FileHashFields(BaseModel):
    sha256: Optional[str] = None


class FileFields(BaseModel):
    path: Optional[str] = None
    hash: Optional[FileHashFields] = None


class NetworkFields(BaseModel):
    protocol: Optional[str] = None


class UrlFields(BaseModel):
    full: Optional[str] = None


class LogEvent(BaseModel):
    """
    Canonical event. All pipeline stages operate on this type.
    Field names follow ECS conventions; Python uses `timestamp` for @timestamp.

    event_id should be set explicitly by mappers using
    deterministic_event_id(raw). The uuid4 fallback exists only as a
    safety net for tests or ad-hoc construction — production mappers
    must not rely on it.
    """

    model_config = ConfigDict(populate_by_name=True)

    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    timestamp: datetime = Field(alias="@timestamp")

    event: Optional[EventFields] = None
    host: Optional[HostFields] = None
    user: Optional[UserFields] = None
    source: Optional[SourceFields] = None
    destination: Optional[DestinationFields] = None
    process: Optional[ProcessFields] = None
    file: Optional[FileFields] = None
    network: Optional[NetworkFields] = None
    url: Optional[UrlFields] = None

    # Escape hatches: raw holds the original dict; unmapped holds fields the
    # mapper recognised but couldn't place in the canonical schema.
    raw: dict[str, Any] = Field(default_factory=dict)
    unmapped: dict[str, Any] = Field(default_factory=dict)