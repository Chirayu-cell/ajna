"""Typed exceptions for the SOC agent pipeline — no exit(1) anywhere."""
from __future__ import annotations


class SocAgentError(Exception):
    pass


class IngestError(SocAgentError):
    """Raised when a log source cannot parse or yield an event."""


class NormalizationError(SocAgentError):
    """Raised when an event cannot be mapped to the canonical schema."""
