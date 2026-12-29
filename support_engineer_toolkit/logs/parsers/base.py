"""Shared parser contracts and small helpers."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, tzinfo

from ..timezones import TimestampError, parse_timestamp


@dataclass(frozen=True, slots=True)
class ParseContext:
    """Deterministic inputs that every parser may need."""

    default_tz: str | tzinfo = "UTC"
    assume_year: int | None = None
    ambiguous: str = "reject"


class ParseError(Exception):
    """A line could not be normalized; ``code`` is a stable diagnostic code."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class Parser:
    """Minimal parser protocol (kept concrete enough for isinstance checks)."""

    name = "base"

    def parse(self, line: str, context: ParseContext):  # pragma: no cover - interface
        raise NotImplementedError


def nil(value: str) -> str | None:
    """Treat RFC 5424 NILVALUE and empty fields as absent."""
    token = value.strip()
    if token in {"", "-"}:
        return None
    return token


def parse_pid(value: str | int | None) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    if isinstance(value, str):
        token = value.strip()
        if token.isdigit():
            return int(token)
    return None


def clean_message(value: str) -> str:
    """Remove a single RFC 5424 framing space, then a UTF-8 BOM."""
    text = value
    text = text.removeprefix(" ")
    text = text.removeprefix("\ufeff")
    return text


def timestamp_or_error(value: object, context: ParseContext) -> datetime:
    try:
        return parse_timestamp(
            value,
            default_tz=context.default_tz,
            ambiguous=context.ambiguous,
        )
    except TimestampError as exc:
        raise ParseError(exc.code, exc.detail) from None
