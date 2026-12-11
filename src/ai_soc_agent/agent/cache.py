"""LLM response cache. Hash-keyed by (model + messages + tools + temperature).

Cache hits are still audited (see audit.record_llm_call with
cache_hit=True) so the ledger of decisions remains complete.

Integrity (optional): a cached verdict is replayed without asking the
model, so anyone who can write to the cache directory could plant one.
Set SOC_AGENT_CACHE_KEY to HMAC-sign entries; with the key set, entries
that are unsigned or whose signature does not verify are ignored (treated
as a miss, so the model is asked again). Without the key, behaviour is
unchanged.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any, Optional

DEFAULT_CACHE_DIR = Path(".cache")


def make_key(
    *,
    model: str,
    messages: list[dict[str, Any]],
    tools: Optional[list[dict[str, Any]]],
    temperature: float,
) -> str:
    """Deterministic SHA-256 of the call's identity inputs."""
    payload = {
        "model": model,
        "messages": messages,
        "tools": tools,
        "temperature": temperature,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _mac(key: str, value: dict[str, Any]) -> Optional[str]:
    secret = os.environ.get("SOC_AGENT_CACHE_KEY")
    if not secret:
        return None
    body = key + json.dumps(value, sort_keys=True, separators=(",", ":"))
    return hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()


def get(key: str, cache_dir: Path = DEFAULT_CACHE_DIR) -> Optional[dict[str, Any]]:
    path = cache_dir / f"{key}.json"
    if not path.exists():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    stored = data.pop("_mac", None)
    expected = _mac(key, data)
    if expected is not None and (stored is None or not hmac.compare_digest(stored, expected)):
        return None  # key configured: unsigned or tampered entry is ignored
    return data


def put(
    key: str,
    value: dict[str, Any],
    cache_dir: Path = DEFAULT_CACHE_DIR,
) -> None:
    cache_dir.mkdir(parents=True, exist_ok=True)
    path = cache_dir / f"{key}.json"
    record = dict(value)
    mac = _mac(key, value)
    if mac is not None:
        record["_mac"] = mac
    path.write_text(json.dumps(record), encoding="utf-8")
