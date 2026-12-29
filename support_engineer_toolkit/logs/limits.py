"""Bounded-resource knobs shared by every ingest path."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

TRUNCATION_MARKER = "…[truncated]"


@dataclass(frozen=True, slots=True)
class Limits:
    """Hard ceilings applied while streaming.

    Defaults are deliberately generous but finite: a single malformed producer
    must not be able to exhaust memory. ``max_records`` bounds both the output
    stream and the optional in-memory sort buffer.
    """

    max_line_bytes: int = 1_048_576
    max_records: int = 1_000_000
    max_diagnostics: int = 1_000
    max_message_chars: int = 65_536
    max_field_chars: int = 16_384
    max_fields: int = 128

    def __post_init__(self) -> None:
        for name in (
            "max_line_bytes",
            "max_diagnostics",
            "max_message_chars",
            "max_field_chars",
            "max_fields",
        ):
            if getattr(self, name) <= 0:
                raise ValueError(f"{name} must be positive")
        if self.max_records < 0:
            raise ValueError("max_records must be zero or positive")


def truncate_text(text: str, limit: int) -> str:
    """Truncate to at most ``limit`` characters with a stable marker."""
    if limit <= 0:
        return ""
    if len(text) <= limit:
        return text
    if limit <= len(TRUNCATION_MARKER):
        return TRUNCATION_MARKER[:limit]
    return text[: limit - len(TRUNCATION_MARKER)] + TRUNCATION_MARKER


def limit_fields(
    fields: Mapping[str, Any], max_fields: int
) -> tuple[dict[str, Any], int]:
    """Keep the first ``max_fields`` entries; return the number dropped."""
    items = list(fields.items())
    if len(items) <= max_fields:
        return dict(items), 0
    return dict(items[:max_fields]), len(items) - max_fields
