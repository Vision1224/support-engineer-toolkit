"""Bounded, streaming ingest pipeline.

The pipeline owns every cross-cutting guarantee: line-length and record
ceilings, UTF-8 decoding, format selection, redaction, truncation, stable
sequencing, diagnostics, and deterministic JSON Lines serialization.
"""

from __future__ import annotations

import gzip
import io
import json
import sys
import zlib
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from .diagnostics import DiagnosticSink
from .limits import Limits, limit_fields, truncate_text
from .model import LogRecord
from .parsers import PARSERS, ParseContext, ParseError, detect_format
from .redaction import PLACEHOLDER_PREFIX, RedactionState, Redactor

REPORT_SCHEMA = "set.ingest.report/v1"
_DRAIN_CHUNK = 65_536
_MAX_NESTING = 32


class IngestError(RuntimeError):
    """An operational failure such as an unreadable input path."""


@dataclass(frozen=True, slots=True)
class IngestOptions:
    """Everything that can change ingest output.

    ``format`` is ``auto`` or one of ``rfc5424``, ``rfc3164``, ``syslog``,
    ``jsonl``, ``access``. ``assume_year`` is required for RFC 3164 input
    because those timestamps do not carry a year. ``ambiguous_time`` controls
    naive local times that occur twice during a DST fall-back overlap; the
    default rejects them.
    """

    format: str = "auto"
    default_tz: str = "UTC"
    assume_year: int | None = None
    ambiguous_time: str = "reject"
    limits: Limits = field(default_factory=Limits)
    sort: bool = False
    redactor: Redactor = field(default_factory=Redactor)

    def __post_init__(self) -> None:
        allowed = {"auto", "rfc5424", "rfc3164", "syslog", "jsonl", "access"}
        if self.format not in allowed:
            raise ValueError(f"unsupported format: {self.format!r}")
        if self.assume_year is not None and not 1 <= self.assume_year <= 9999:
            raise ValueError("assume_year must be between 1 and 9999")
        if self.ambiguous_time not in {"reject", "earliest", "latest"}:
            raise ValueError("ambiguous_time must be 'reject', 'earliest', or 'latest'")


@dataclass(slots=True)
class IngestStats:
    lines_read: int = 0
    empty_lines: int = 0
    records: int = 0
    malformed: int = 0
    bytes_read: int = 0
    redaction_placeholders: int = 0
    truncated: bool = False

    def to_canonical(self, *, sources: Sequence[str], sink: DiagnosticSink) -> dict[str, Any]:
        return {
            "schema": REPORT_SCHEMA,
            "sources": list(sources),
            "lines_read": self.lines_read,
            "empty_lines": self.empty_lines,
            "records": self.records,
            "malformed": self.malformed,
            "bytes_read": self.bytes_read,
            "truncated": self.truncated,
            "redaction_placeholders": self.redaction_placeholders,
            "diagnostics": sink.counts(),
            "diagnostics_total": sink.total,
            "diagnostics_suppressed": sink.suppressed(),
        }


@dataclass(slots=True)
class IngestResult:
    records: list[LogRecord]
    stats: IngestStats
    diagnostics: DiagnosticSink
    sources: list[str]


def _read_line(stream: BinaryIO, limit: int, name: str) -> bytes:
    """``readline`` that reports an unreadable source as an :class:`IngestError`."""
    try:
        return stream.readline(limit)
    except (EOFError, zlib.error, gzip.BadGzipFile):
        raise IngestError(f"cannot read {name}: damaged or truncated gzip data") from None
    except OSError as exc:
        raise IngestError(f"cannot read {name}: {exc.strerror}") from None


def _iter_bounded_lines(
    stream: BinaryIO, max_line_bytes: int, name: str
) -> Iterator[tuple[int, bytes, int, bool]]:
    """Yield ``(line_number, content, bytes_consumed, too_long)``.

    Overlong lines are drained in fixed-size chunks so memory stays bounded
    even when the producer never emits a newline.
    """
    line_number = 0
    read_limit = max_line_bytes + 2
    while True:
        raw = _read_line(stream, read_limit, name)
        if not raw:
            return
        line_number += 1
        consumed = len(raw)
        if raw.endswith(b"\n"):
            content = raw[:-1]
            if content.endswith(b"\r"):
                content = content[:-1]
            yield line_number, content, consumed, len(content) > max_line_bytes
            continue
        if len(raw) > max_line_bytes + 1:
            while True:
                chunk = _read_line(stream, _DRAIN_CHUNK, name)
                if not chunk:
                    break
                consumed += len(chunk)
                if chunk.endswith(b"\n"):
                    break
            yield line_number, b"", consumed, True
            continue
        yield line_number, raw, consumed, len(raw) > max_line_bytes


def _select_parser(line: str, requested: str):
    if requested == "auto":
        detected = detect_format(line)
        return PARSERS[detected] if detected else None
    if requested == "syslog":
        detected = detect_format(line)
        return PARSERS[detected] if detected in {"rfc5424", "rfc3164"} else None
    return PARSERS[requested]


def _truncate_value(
    value: Any,
    limit: int,
    depth: int = _MAX_NESTING,
    *,
    sink: DiagnosticSink | None = None,
) -> Any:
    if depth <= 0:
        return "[TRUNCATED:depth]"
    if isinstance(value, str):
        return truncate_text(value, limit)
    if isinstance(value, dict):
        bounded: dict[str, Any] = {}
        # Keys are only ever added, so each search can resume where the last
        # one for the same stem stopped instead of retrying taken suffixes.
        next_free: dict[tuple[str, int], int] = {}
        next_ordinal: int | None = None
        for key, item in value.items():
            original = truncate_text(str(key), limit)
            emitted = original
            if emitted in bounded:
                for digits in range(1, limit):
                    stem = original[: limit - digits - 1]
                    number = next_free.get((stem, digits), 10 ** (digits - 1))
                    while number < 10**digits and f"{stem}~{number}" in bounded:
                        number += 1
                    next_free[(stem, digits)] = number
                    if number < 10**digits:
                        emitted = f"{stem}~{number}"
                        break
                else:
                    # The key budget is too small to encode another distinct
                    # name, so use an ordinal key and report it. Values are
                    # retained and no earlier value is overwritten.
                    # Building the counter is slow for a large limit, so it
                    # waits until a dictionary actually needs it.
                    if next_ordinal is None:
                        next_ordinal = 10 ** max(limit - 1, 0)
                    while f"~{next_ordinal}" in bounded:
                        next_ordinal += 1
                    emitted = f"~{next_ordinal}"
                    if sink is not None:
                        sink.emit(
                            "field_key_disambiguation_fallback",
                            "unique field key exceeded max_field_chars; used ordinal fallback",
                        )
            bounded[emitted] = _truncate_value(item, limit, depth - 1, sink=sink)
        return bounded
    if isinstance(value, list):
        return [_truncate_value(item, limit, depth - 1, sink=sink) for item in value]
    return value


def _count_placeholders(value: Any, depth: int = _MAX_NESTING) -> int:
    if depth <= 0:
        return 0
    if isinstance(value, str):
        return value.count(PLACEHOLDER_PREFIX)
    if isinstance(value, dict):
        return sum(_count_placeholders(item, depth - 1) for item in value.values())
    if isinstance(value, list):
        return sum(_count_placeholders(item, depth - 1) for item in value)
    return 0


def _finalize(
    record: LogRecord,
    *,
    sequence: int,
    options: IngestOptions,
    redaction_state: RedactionState | None = None,
    sink: DiagnosticSink | None = None,
) -> tuple[LogRecord, int]:
    """Redact, bound, and sequence one parsed record."""
    limits = options.limits
    redactor = options.redactor
    message = truncate_text(
        redactor.text(record.message, state=redaction_state),
        limits.max_message_chars,
    )
    redacted_fields = redactor.mapping(record.fields)
    kept_fields, dropped = limit_fields(redacted_fields, limits.max_fields)
    bounded_fields = _truncate_value(kept_fields, limits.max_field_chars, sink=sink)
    final = LogRecord(
        timestamp=record.timestamp,
        source_format=record.source_format,
        message=message,
        severity=record.severity,
        host=truncate_text(redactor.text(record.host), limits.max_field_chars) if record.host else None,
        app=truncate_text(redactor.text(record.app), limits.max_field_chars) if record.app else None,
        pid=record.pid,
        message_id=truncate_text(redactor.text(record.message_id), limits.max_field_chars)
        if record.message_id
        else None,
        fields=bounded_fields,
        sequence=sequence,
    )
    return final, dropped


def iter_records(
    sources: Iterable[tuple[str, BinaryIO]],
    *,
    options: IngestOptions,
    sink: DiagnosticSink,
    stats: IngestStats,
) -> Iterator[LogRecord]:
    """Yield finalized records from already-open binary streams."""
    context = ParseContext(
        default_tz=options.default_tz,
        assume_year=options.assume_year,
        ambiguous=options.ambiguous_time,
    )
    limits = options.limits
    sequence = 0

    for name, stream in sources:
        redaction_state = RedactionState()
        redaction_identity: tuple[
            str, str | None, str | None, int | None
        ] | None = None
        previous_format: str | None = None
        records_before, reported_before = stats.records, sink.total
        for line_number, content, consumed, too_long in _iter_bounded_lines(
            stream, limits.max_line_bytes, name
        ):
            stats.lines_read += 1
            stats.bytes_read += consumed
            if too_long:
                stats.malformed += 1
                redaction_state = RedactionState()
                sink.emit(
                    "line_too_long",
                    f"line exceeds max_line_bytes={limits.max_line_bytes}",
                    line=line_number,
                    source=name,
                )
                continue
            if not content.strip():
                stats.empty_lines += 1
                redaction_state = RedactionState()
                continue
            if stats.records >= limits.max_records:
                stats.truncated = True
                sink.emit(
                    "record_limit_reached",
                    f"stopped after max_records={limits.max_records}",
                    line=line_number,
                    source=name,
                )
                return
            try:
                text = content.decode("utf-8")
            except UnicodeDecodeError as exc:
                stats.malformed += 1
                redaction_state = RedactionState()
                sink.emit(
                    "invalid_utf8",
                    f"invalid UTF-8 at byte offset {exc.start}",
                    line=line_number,
                    source=name,
                )
                continue
            text = text.removeprefix("\ufeff")
            parser = _select_parser(text, options.format)
            if parser is None:
                stats.malformed += 1
                redaction_state = RedactionState()
                sink.emit(
                    "unknown_format",
                    "line matches no supported format",
                    line=line_number,
                    source=name,
                )
                continue
            try:
                parsed = parser.parse(text, context)
            except ParseError as exc:
                stats.malformed += 1
                redaction_state = RedactionState()
                sink.emit(exc.code, exc.detail, line=line_number, source=name)
                continue
            except Exception:  # noqa: BLE001 - a parser bug must not kill the stream
                stats.malformed += 1
                redaction_state = RedactionState()
                sink.emit(
                    "internal_error",
                    "parser raised an unexpected error",
                    line=line_number,
                    source=name,
                )
                continue

            identity = (name, parsed.host, parsed.app, parsed.pid)
            if (
                redaction_identity is not None
                and redaction_identity != identity
            ) or (
                previous_format is not None
                and parsed.source_format != previous_format
            ):
                redaction_state = RedactionState()
            redaction_identity = identity
            previous_format = parsed.source_format
            final, dropped = _finalize(
                parsed,
                sequence=sequence,
                options=options,
                redaction_state=redaction_state,
                sink=sink,
            )
            if dropped:
                sink.emit(
                    "fields_truncated",
                    f"kept max_fields={limits.max_fields}; dropped {dropped}",
                    line=line_number,
                    source=name,
                )
            stats.records += 1
            stats.redaction_placeholders += _count_placeholders(final.message) + _count_placeholders(
                dict(final.fields)
            )
            sequence += 1
            yield final
        # Only an input that would otherwise pass in silence: bad lines report themselves.
        if stats.records == records_before and sink.total == reported_before:
            sink.emit("no_records", "no records read from this input", source=name)



class _Rejoined(io.RawIOBase):
    """Bytes already taken from a pipe, followed by the rest of it."""

    def __init__(self, head: bytes, rest: BinaryIO) -> None:
        self._head = head
        self._rest = rest

    def readable(self) -> bool:
        return True

    def readinto(self, buffer) -> int:
        data = self._head[: len(buffer)]
        if not data:
            # read1 hands over what has arrived, so a live pipe is not held back.
            read = getattr(self._rest, "read1", self._rest.read)
            data = read(len(buffer)) or b""
        self._head = self._head[len(data) :]
        buffer[: len(data)] = data
        return len(data)


def _decompressing(handle: BinaryIO) -> BinaryIO:
    """Return the stream to read for ``handle``, unpacking gzip.

    The source is opened once only: a pipe cannot be read a second time.
    """
    isatty = getattr(handle, "isatty", None)
    # Nobody types gzip, and reading ahead at a terminal can eat its end-of-file.
    if not hasattr(handle, "read") or (isatty is not None and isatty()):
        return handle
    seekable = getattr(handle, "seekable", None)
    position = handle.tell() if seekable is not None and seekable() else None
    head = handle.read(2)
    if head is None:  # non-blocking and nothing there: nothing was taken
        return handle
    while 0 < len(head) < 2:  # a raw pipe may hand over one byte at a time
        more = handle.read(2 - len(head))
        if not more:
            break
        head += more
    if position is not None:
        handle.seek(position)
        stream = handle
    else:
        stream = io.BufferedReader(_Rejoined(head, handle))
    return gzip.GzipFile(fileobj=stream, mode="rb") if head == b"\x1f\x8b" else stream


class _Source:
    """A source that is first looked at when its turn to be read comes.

    Looking earlier would let an idle pipe hold back the sources before it, and
    let ``- -`` take bytes from standard input out of order.
    """

    def __init__(self, handle: BinaryIO) -> None:
        self._handle = handle
        self._stream: BinaryIO | None = None

    def readline(self, limit: int = -1) -> bytes:
        if self._stream is None:
            self._stream = _decompressing(self._handle)
        return self._stream.readline(limit)


def _open_source(path: str) -> tuple[str, BinaryIO, BinaryIO | None]:
    """Return ``(name, stream, handle_to_close)``."""
    if path == "-":
        if sys.stdin is None:
            raise IngestError("cannot read standard input: it is closed")
        return "<stdin>", _Source(sys.stdin.buffer), None
    try:
        handle = open(path, "rb")  # noqa: SIM115 - ownership transfers to caller
    except OSError as exc:
        raise IngestError(f"cannot open {path}: {exc.strerror}") from None
    return path, _Source(handle), handle


@contextmanager
def open_ingest(
    paths: Sequence[str],
    *,
    options: IngestOptions,
    sink: DiagnosticSink,
    stats: IngestStats,
) -> Iterator[tuple[list[str], Iterator[LogRecord]]]:
    """Open sources and yield ``(names, record_iterator)``.

    The CLI uses this to write records as they are produced. The context
    manager closes only the handles it opened, so stdin stays open.
    """
    names: list[str] = []
    handles: list[BinaryIO] = []
    try:
        sources: list[tuple[str, BinaryIO]] = []
        for path in paths or ["-"]:
            name, stream, owned = _open_source(path)
            names.append(name)
            sources.append((name, stream))
            if owned is not None:
                handles.append(owned)
        yield names, iter_records(sources, options=options, sink=sink, stats=stats)
    finally:
        for handle in handles:
            handle.close()


def ingest_paths(
    paths: Sequence[str],
    *,
    options: IngestOptions | None = None,
    sink: DiagnosticSink | None = None,
) -> IngestResult:
    """Ingest files (or ``-`` for stdin) into a bounded result object.

    Records are capped by ``limits.max_records``. For unbounded streaming,
    use :func:`open_ingest` instead.
    """
    opts = options or IngestOptions()
    diagnostics = sink or DiagnosticSink(opts.limits.max_diagnostics)
    stats = IngestStats()
    with open_ingest(paths, options=opts, sink=diagnostics, stats=stats) as (names, iterator):
        records = list(iterator)
    if opts.sort:
        records.sort(key=lambda record: (record.timestamp, record.sequence))
        for index, record in enumerate(records):
            object.__setattr__(record, "sequence", index)
    return IngestResult(records=records, stats=stats, diagnostics=diagnostics, sources=names)


def record_json(record: LogRecord) -> str:
    """Serialize one record with sorted keys and no whitespace variation."""
    return json.dumps(
        record.to_canonical(),
        sort_keys=True,
        ensure_ascii=False,
        separators=(",", ":"),
        allow_nan=False,
    )


def write_jsonl(records: Iterable[LogRecord], stream: io.TextIOBase) -> None:
    for record in records:
        stream.write(record_json(record))
        stream.write("\n")
