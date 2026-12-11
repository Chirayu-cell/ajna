"""Mapper: generic syslog event (from SyslogLoader) → canonical LogEvent.

SyslogLoader produces dicts with keys: hostname, tag, message,
raw_timestamp, and optionally facility, severity, pid. RFC 3164
timestamps have no year, so we assume the current year (UTC).
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from dateutil import parser as dateutil_parser

from ai_soc_agent.core.schema import (
    EventFields,
    HostFields,
    LogEvent,
    ProcessFields,
    SourceFields,
    UserFields,
    deterministic_event_id,
)
from ai_soc_agent.normalize.normalizer import register

# Heuristic: "Failed password for <user> from <ip> port …"
_SSH_FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+)"
    r" from (?P<ip>[\d.a-fA-F:]+)"
)
# "Accepted password/publickey for <user> from <ip>"
_SSH_ACCEPTED = re.compile(
    r"Accepted \S+ for (?P<user>\S+) from (?P<ip>[\d.a-fA-F:]+)"
)


def _parse_ts(raw_timestamp: str) -> datetime:
    try:
        dt = dateutil_parser.parse(raw_timestamp, default=datetime(datetime.now().year, 1, 1))
    except ValueError:
        dt = datetime.now(timezone.utc)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


def _syslog_severity_to_outcome(severity: int | None) -> str | None:
    if severity is None:
        return None
    # RFC 5424 severities: 0=emerg … 7=debug; ≤3 → failure heuristic
    return "failure" if severity <= 3 else None


@register("syslog")
def map_generic_syslog(raw: dict) -> LogEvent:
    message: str = raw.get("message") or ""
    tag: str = raw.get("tag") or ""
    hostname: str = raw.get("hostname") or ""

    ts = _parse_ts(str(raw.get("raw_timestamp") or ""))

    host = HostFields(name=hostname) if hostname else None
    process = ProcessFields(
        name=tag,
        command_line=None,
        parent=None,
    )

    # Best-effort extraction from common syslog message patterns
    user: UserFields | None = None
    source: SourceFields | None = None

    m = _SSH_FAILED.search(message) or _SSH_ACCEPTED.search(message)
    if m:
        user = UserFields(name=m.group("user"))
        source = SourceFields(ip=m.group("ip"))
        action = "ssh_auth_failed" if "Failed" in message else "ssh_auth_success"
        outcome = "failure" if "Failed" in message else "success"
    else:
        action = tag
        outcome = _syslog_severity_to_outcome(raw.get("severity"))  # type: ignore[arg-type]

    event = EventFields(
        action=action,
        category=["authentication"] if tag in ("sshd", "su", "sudo", "pam") else ["host"],
        outcome=outcome,
        original=message,
    )

    unmapped: dict = {}
    for field in ("facility", "severity", "pid"):
        if raw.get(field) is not None:
            unmapped[field] = raw[field]

    return LogEvent(
        event_id=deterministic_event_id(raw),
        **{"@timestamp": ts},
        event=event,
        host=host,
        user=user,
        source=source,
        process=process,
        raw=raw,
        unmapped=unmapped,
    )
