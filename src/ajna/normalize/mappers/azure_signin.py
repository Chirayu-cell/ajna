"""Mapper: Azure AD / Entra ID sign-in log format → canonical LogEvent.

Azure sign-in logs exported from Log Analytics (SigninLogs table) use
camelCase fields. This mapper covers the schema described in docs/original-design-notes.md
and the original tutorial's Azure Log Analytics context.

Typical source fields:
  time / createdDateTime   → @timestamp
  userPrincipalName        → user.name
  ipAddress                → source.ip
  appDisplayName           → event.action
  status.errorCode         → event.outcome  (0 = success)
  operationName            → event.category
  deviceDetail.displayName → host.name
"""
from __future__ import annotations

from datetime import timezone

from dateutil import parser as dateutil_parser

from ajna.core.schema import (
    EventFields,
    HostFields,
    LogEvent,
    SourceFields,
    UserFields,
    deterministic_event_id,
)
from ajna.normalize.normalizer import register


def _parse_ts(raw: dict) -> object:
    ts_str: str = (
        raw.get("time")
        or raw.get("createdDateTime")
        or raw.get("@timestamp")
        or ""
    )
    if not ts_str:
        raise ValueError("missing time / createdDateTime field")
    dt = dateutil_parser.parse(ts_str)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _outcome(raw: dict) -> str | None:
    status: dict = raw.get("status") or {}
    code = status.get("errorCode")
    if code is None:
        return None
    return "success" if code == 0 else "failure"


@register("azure-signin")
def map_azure_signin(raw: dict) -> LogEvent:
    device: dict = raw.get("deviceDetail") or {}

    host_name = device.get("displayName")
    host = HostFields(name=host_name) if host_name else None

    user = UserFields(name=raw.get("userPrincipalName"))
    source = SourceFields(ip=raw.get("ipAddress"))
    event = EventFields(
        action=raw.get("appDisplayName") or raw.get("operationName"),
        category=["authentication"],
        outcome=_outcome(raw),
        original=None,
    )

    unmapped: dict = {}
    for field in (
        "clientAppUsed",
        "conditionalAccessStatus",
        "authenticationRequirement",
        "riskLevelAggregated",
        "location",
    ):
        if raw.get(field) is not None:
            unmapped[field] = raw[field]

    return LogEvent(
        event_id=deterministic_event_id(raw),
        **{"@timestamp": _parse_ts(raw)},
        event=event,
        host=host,
        user=user,
        source=source,
        raw=raw,
        unmapped=unmapped,
    )
