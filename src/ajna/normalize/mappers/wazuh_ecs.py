"""Mapper: Wazuh native alert format → canonical LogEvent.

Wazuh alerts carry agent/rule/data sub-objects. This mapper extracts
the fields listed in docs/original-design-notes.md §Risk 1 and drops the rest into unmapped.
"""
from __future__ import annotations

from datetime import timezone

from dateutil import parser as dateutil_parser

from ajna.core.schema import (
    DestinationFields,
    EventFields,
    HostFields,
    LogEvent,
    NetworkFields,
    ProcessFields,
    SourceFields,
    UserFields,
    deterministic_event_id,
)
from ajna.normalize.normalizer import register


def _parse_ts(raw: dict) -> object:
    ts_str: str = raw.get("@timestamp") or raw.get("timestamp") or ""
    if not ts_str:
        raise ValueError("missing @timestamp / timestamp field")
    dt = dateutil_parser.parse(ts_str)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt


@register("wazuh")
def map_wazuh(raw: dict) -> LogEvent:
    agent: dict = raw.get("agent") or {}
    data: dict = raw.get("data") or {}
    rule: dict = raw.get("rule") or {}
    predecoder: dict = raw.get("predecoder") or {}
    syscheck: dict = raw.get("syscheck") or {}

    host_ip = agent.get("ip")
    host = HostFields(
        name=agent.get("name") or predecoder.get("hostname"),
        ip=[host_ip] if host_ip else None,
    )
    event = EventFields(
        action=rule.get("description"),
        category=["intrusion_detection"],
        outcome=None,
        original=raw.get("full_log"),
    )
    source = SourceFields(ip=data.get("srcip") or data.get("src_ip"))
    dest_port_raw = data.get("dstport") or data.get("dst_port")
    destination = DestinationFields(
        ip=data.get("dstip") or data.get("dst_ip"),
        port=int(dest_port_raw) if dest_port_raw is not None else None,
    )
    process = ProcessFields(name=predecoder.get("program_name"))
    network = NetworkFields(protocol=data.get("protocol"))

    # Collect user info from several possible locations in Wazuh output
    user_name = (
        data.get("dstuser")
        or data.get("srcuser")
        or (raw.get("win") or {}).get("system", {}).get("userName")
    )
    user = UserFields(name=user_name) if user_name else None

    unmapped: dict = {}
    if rule.get("level") is not None:
        unmapped["rule.level"] = rule["level"]
    if rule.get("id") is not None:
        unmapped["rule.id"] = rule["id"]
    if syscheck:
        unmapped["syscheck"] = syscheck

    return LogEvent(
        event_id=deterministic_event_id(raw),
        **{"@timestamp": _parse_ts(raw)},
        event=event,
        host=host,
        user=user,
        source=source,
        destination=destination,
        process=process,
        network=network,
        raw=raw,
        unmapped=unmapped,
    )
