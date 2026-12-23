"""Severity vocabulary shared by every supported log format."""

from __future__ import annotations

SEVERITIES: tuple[str, ...] = (
    "emergency",
    "alert",
    "critical",
    "error",
    "warning",
    "notice",
    "info",
    "debug",
)
SEVERITY_CODE: dict[str, int] = {name: index for index, name in enumerate(SEVERITIES)}
UNKNOWN = "unknown"

_ALIASES: dict[str, str] = {
    "emerg": "emergency",
    "emergency": "emergency",
    "panic": "emergency",
    "alert": "alert",
    "crit": "critical",
    "critical": "critical",
    "fatal": "critical",
    "severe": "critical",
    "err": "error",
    "eror": "error",
    "error": "error",
    "warn": "warning",
    "warning": "warning",
    "notice": "notice",
    "info": "info",
    "informational": "info",
    "information": "info",
    "debug": "debug",
    "trace": "debug",
    "verbose": "debug",
}


def normalize_severity(value: object) -> str:
    """Map a format-specific level onto the canonical vocabulary.

    Syslog numeric levels (0-7) and their common textual aliases are accepted.
    Anything unrecognized becomes ``unknown`` rather than failing the record,
    because an unfamiliar level is not a malformed log line.
    """
    if value is None or isinstance(value, bool):
        return UNKNOWN
    if isinstance(value, int):
        if 0 <= value <= 7:
            return SEVERITIES[value]
        return UNKNOWN
    if isinstance(value, str):
        token = value.strip().lower()
        if token.isdigit() and 0 <= int(token) <= 7:
            return SEVERITIES[int(token)]
        return _ALIASES.get(token, UNKNOWN)
    return UNKNOWN


def severity_from_priority(priority: int) -> str:
    """Return the severity encoded in a syslog PRI value (0-191)."""
    if not 0 <= priority <= 191:
        raise ValueError("syslog priority must be between 0 and 191")
    return SEVERITIES[priority % 8]


def severity_from_http_status(status: int) -> str:
    """Derive a canonical severity from an HTTP response status."""
    if 500 <= status <= 599:
        return "error"
    if 400 <= status <= 499:
        return "warning"
    if 300 <= status <= 399:
        return "notice"
    if 200 <= status <= 299:
        return "info"
    if 100 <= status <= 199:
        return "debug"
    return UNKNOWN


def severity_code(severity: str) -> int | None:
    """Return the syslog-style numeric code for a canonical severity."""
    return SEVERITY_CODE.get(severity)
