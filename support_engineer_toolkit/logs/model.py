"""Canonical, format-independent log record."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from types import MappingProxyType
from typing import Any

from .severity import SEVERITIES, UNKNOWN, severity_code
from .timezones import format_utc

SCHEMA_ID = "set.log/v1"


@dataclass(frozen=True, slots=True)
class LogRecord:
    """A single normalized event.

    ``timestamp`` is always timezone-aware and stored in UTC. ``fields`` holds
    format-specific detail that survived normalization; it is a read-only view
    so a record cannot be mutated after redaction and truncation.
    """

    timestamp: datetime
    source_format: str
    message: str
    severity: str = UNKNOWN
    host: str | None = None
    app: str | None = None
    pid: int | None = None
    message_id: str | None = None
    fields: Mapping[str, Any] = field(default_factory=dict)
    sequence: int = 0

    def __post_init__(self) -> None:
        if self.timestamp.tzinfo is None or self.timestamp.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        if self.severity not in SEVERITIES and self.severity != UNKNOWN:
            raise ValueError(f"unknown canonical severity: {self.severity!r}")
        if self.pid is not None and (not isinstance(self.pid, int) or self.pid < 0):
            raise ValueError("pid must be a non-negative integer or None")
        object.__setattr__(self, "timestamp", self.timestamp.astimezone(UTC))
        object.__setattr__(self, "fields", MappingProxyType(dict(self.fields)))

    def to_canonical(self) -> dict[str, Any]:
        """Return the stable JSON-ready representation of this record."""
        return {
            "schema": SCHEMA_ID,
            "sequence": self.sequence,
            "timestamp": format_utc(self.timestamp),
            "severity": self.severity,
            "severity_code": severity_code(self.severity),
            "source_format": self.source_format,
            "host": self.host,
            "app": self.app,
            "pid": self.pid,
            "message_id": self.message_id,
            "message": self.message,
            "fields": dict(self.fields),
        }

    def identity(self) -> dict[str, Any]:
        """Return the interoperability projection.

        This omits provenance (``source_format``/``sequence``) so the same
        logical event written in different formats compares equal.
        """
        return {
            "timestamp": format_utc(self.timestamp),
            "severity": self.severity,
            "host": self.host,
            "app": self.app,
            "pid": self.pid,
            "message": self.message,
        }
