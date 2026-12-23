"""Format-specific parsers and auto-detection."""

from __future__ import annotations

from .access import ACCESS_COMBINED, ACCESS_COMMON, ACCESS_RE, AccessLogParser
from .base import ParseContext, ParseError, Parser
from .jsonl import JsonLinesParser
from .syslog import (
    RFC3164,
    RFC3164_RE,
    RFC5424,
    RFC5424_RE,
    Rfc3164Parser,
    Rfc5424Parser,
)

PARSERS: dict[str, Parser] = {
    "rfc5424": Rfc5424Parser(),
    "rfc3164": Rfc3164Parser(),
    "jsonl": JsonLinesParser(),
    "access": AccessLogParser(),
}


def detect_format(line: str) -> str | None:
    """Identify a line's format without consuming parser state.

    Order matters: an RFC 5424 line also starts like RFC 3164, so the versioned
    form is tested first.
    """
    if RFC5424_RE.match(line):
        return "rfc5424"
    if RFC3164_RE.match(line):
        return "rfc3164"
    if line.lstrip().startswith("{"):
        return "jsonl"
    if ACCESS_RE.match(line):
        return "access"
    return None


__all__ = [
    "ACCESS_COMBINED",
    "ACCESS_COMMON",
    "PARSERS",
    "RFC3164",
    "RFC5424",
    "ParseContext",
    "ParseError",
    "Parser",
    "detect_format",
]
