"""Structured, bounded, non-leaking diagnostics for malformed input."""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass

from .limits import truncate_text
from .redaction import redact_text

_MAX_DETAIL_CHARS = 300


@dataclass(frozen=True, slots=True)
class Diagnostic:
    """One rejected or adjusted record.

    ``detail`` never contains the raw log line. It is redacted and truncated so
    a diagnostic cannot become a side channel for the secrets the ingest path
    is meant to remove.
    """

    code: str
    detail: str
    line: int | None = None
    source: str | None = None

    def to_canonical(self) -> dict[str, object]:
        return {
            "code": self.code,
            "detail": self.detail,
            "line": self.line,
            "source": self.source,
        }


class DiagnosticSink:
    """Collect diagnostics up to a ceiling while counting all of them."""

    def __init__(self, max_items: int) -> None:
        if max_items <= 0:
            raise ValueError("max_items must be positive")
        self._max_items = max_items
        self._items: list[Diagnostic] = []
        self._counts: Counter[str] = Counter()
        self.total = 0

    def emit(
        self,
        code: str,
        detail: str,
        *,
        line: int | None = None,
        source: str | None = None,
    ) -> None:
        self.total += 1
        self._counts[code] += 1
        if len(self._items) < self._max_items:
            clean = truncate_text(redact_text(detail), _MAX_DETAIL_CHARS)
            self._items.append(Diagnostic(code=code, detail=clean, line=line, source=source))

    @property
    def truncated(self) -> bool:
        return self.total > len(self._items)

    @property
    def items(self) -> tuple[Diagnostic, ...]:
        return tuple(self._items)

    def counts(self) -> dict[str, int]:
        return {code: self._counts[code] for code in sorted(self._counts)}

    def suppressed(self) -> int:
        return self.total - len(self._items)
