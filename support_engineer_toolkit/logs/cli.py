"""Command-line entry points: ``ingest`` and ``demo``."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from .. import __version__
from .diagnostics import DiagnosticSink
from .limits import Limits
from .pipeline import (
    IngestError,
    IngestOptions,
    IngestStats,
    ingest_paths,
    open_ingest,
    record_json,
)
from .timezones import TimestampError, resolve_timezone

_FORMAT_CHOICES = ("auto", "rfc5424", "rfc3164", "syslog", "jsonl", "access")
_SECRET_PROBES = (
    b"AKIA",
    b"ghp_",
    b"xoxb-",
    b"hunter2",
    b"alice@",
    b"4111111111111111",
    b"4111 1111 1111 1111",
    b"eyJhbGciOiJIUzI1NiJ9",
)
_REQUIRED_FORMATS = {"syslog-rfc5424", "syslog-rfc3164", "jsonl", "access-combined"}
_DEFAULT_LIMITS = Limits()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="set-logs",
        description="Normalize heterogeneous support logs into deterministic, redacted JSON Lines.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    subparsers = parser.add_subparsers(dest="command", required=True)

    ingest = subparsers.add_parser("ingest", help="ingest one or more log files")
    ingest.add_argument("paths", nargs="*", help="files to ingest; omit or use '-' for stdin")
    ingest.add_argument("--format", choices=_FORMAT_CHOICES, default="auto")
    ingest.add_argument("--default-tz", default="UTC", help="IANA zone for naive timestamps")
    ingest.add_argument("--assume-year", type=int, default=None, help="year for RFC 3164 timestamps")
    ingest.add_argument(
        "--ambiguous-time",
        choices=("reject", "earliest", "latest"),
        default="reject",
        help="policy for local times that occur twice in a DST overlap (default: reject)",
    )
    ingest.add_argument("--sort", action="store_true", help="sort records by UTC timestamp")
    ingest.add_argument("--strict", action="store_true", help="exit 2 when any record is malformed")
    ingest.add_argument("--output", default="-", help="output file; '-' means stdout")
    ingest.add_argument("--report", default=None, help="write a deterministic JSON ingest report")
    ingest.add_argument("--no-diagnostics", action="store_true", help="suppress stderr diagnostics")
    ingest.add_argument("--max-line-bytes", type=int, default=_DEFAULT_LIMITS.max_line_bytes)
    ingest.add_argument("--max-records", type=int, default=_DEFAULT_LIMITS.max_records)
    ingest.add_argument("--max-diagnostics", type=int, default=_DEFAULT_LIMITS.max_diagnostics)
    ingest.add_argument("--max-message-chars", type=int, default=_DEFAULT_LIMITS.max_message_chars)
    ingest.add_argument("--max-field-chars", type=int, default=_DEFAULT_LIMITS.max_field_chars)
    ingest.add_argument("--max-fields", type=int, default=_DEFAULT_LIMITS.max_fields)

    demo = subparsers.add_parser("demo", help="run the synthetic interoperability demonstration")
    demo.add_argument("--fixtures", default=None, help="path to mixed.log (defaults to ./fixtures, else the packaged sample)")
    demo.add_argument("--format", choices=_FORMAT_CHOICES, default="auto")
    demo.add_argument("--default-tz", default="UTC")
    demo.add_argument("--assume-year", type=int, default=2024)
    demo.add_argument(
        "--ambiguous-time",
        choices=("reject", "earliest", "latest"),
        default="reject",
    )
    demo.add_argument("--output", default=None, help="optional path for the canonical JSONL output")
    return parser


def _limits_from(args: argparse.Namespace) -> Limits:
    return Limits(
        max_line_bytes=args.max_line_bytes,
        max_records=args.max_records,
        max_diagnostics=args.max_diagnostics,
        max_message_chars=args.max_message_chars,
        max_field_chars=args.max_field_chars,
        max_fields=args.max_fields,
    )


def _write_bytes(handle, payload: bytes) -> None:
    handle.write(payload)
    handle.flush()


def _utf8_bytes(text: str) -> bytes:
    return text.encode("utf-8", errors="backslashreplace")


def _serialize_records(records) -> bytes:
    return b"".join(_utf8_bytes(record_json(record)) + b"\n" for record in records)


def _stream_records(records, handle) -> None:
    for record in records:
        _write_bytes(handle, _utf8_bytes(record_json(record)) + b"\n")


def _diagnostic_line(diagnostic) -> bytes:
    payload = {"schema": "set.diagnostic/v1", **diagnostic.to_canonical()}
    return _utf8_bytes(json.dumps(payload, sort_keys=True, ensure_ascii=False)) + b"\n"


def _emit_diagnostics(sink: DiagnosticSink, handle) -> None:
    for diagnostic in sink.items:
        _write_bytes(handle, _diagnostic_line(diagnostic))
    if sink.suppressed():
        summary = {
            "schema": "set.diagnostic/v1",
            "code": "diagnostics_truncated",
            "detail": f"suppressed {sink.suppressed()} diagnostics",
            "line": None,
            "source": None,
        }
        _write_bytes(handle, _utf8_bytes(json.dumps(summary, sort_keys=True, ensure_ascii=False)) + b"\n")


def _write_report(
    path: str,
    *,
    names: list[str],
    stats: IngestStats,
    sink: DiagnosticSink,
    options: IngestOptions,
) -> None:
    report = stats.to_canonical(sources=names, sink=sink)
    report["options"] = {
        "format": options.format,
        "default_tz": options.default_tz,
        "assume_year": options.assume_year,
        "ambiguous_time": options.ambiguous_time,
        "sort": options.sort,
        "limits": {
            "max_line_bytes": options.limits.max_line_bytes,
            "max_records": options.limits.max_records,
            "max_diagnostics": options.limits.max_diagnostics,
            "max_message_chars": options.limits.max_message_chars,
            "max_field_chars": options.limits.max_field_chars,
            "max_fields": options.limits.max_fields,
        },
    }
    payload = json.dumps(report, sort_keys=True, indent=2, ensure_ascii=False) + "\n"
    Path(path).write_bytes(_utf8_bytes(payload))


def _is_redirected_stdin(destination: Path) -> bool:
    """Whether ``destination`` is the regular file that stdin is reading."""
    try:
        source = os.fstat(sys.stdin.fileno())
        return stat.S_ISREG(source.st_mode) and os.path.samestat(source, destination.stat())
    except (AttributeError, OSError, ValueError):
        return False


def _output_aliases_input(output: str, inputs: Sequence[str]) -> bool:
    destination = Path(output)
    resolved_output = destination.resolve()
    for source in inputs or ["-"]:
        if source == "-":
            if _is_redirected_stdin(destination):
                return True
            continue
        input_path = Path(source)
        if resolved_output == input_path.resolve():
            return True
        try:
            if destination.exists() and input_path.exists() and destination.samefile(input_path):
                return True
        except OSError:
            # Let open_ingest report inaccessible input paths.
            continue
    return False


def _paths_alias(first: str, second: str) -> bool:
    first_path = Path(first)
    second_path = Path(second)
    if first_path.resolve() == second_path.resolve():
        return True
    try:
        return first_path.exists() and second_path.exists() and first_path.samefile(second_path)
    except OSError:
        return False


def run_ingest(args: argparse.Namespace) -> int:
    try:
        resolve_timezone(args.default_tz)
        limits = _limits_from(args)
        options = IngestOptions(
            format=args.format,
            default_tz=args.default_tz,
            assume_year=args.assume_year,
            ambiguous_time=args.ambiguous_time,
            limits=limits,
            sort=args.sort,
        )
    except (TimestampError, ValueError) as exc:
        print(f"set-logs: {exc}", file=sys.stderr)
        return 1

    if args.report and args.output != "-" and _paths_alias(args.report, args.output):
        print("set-logs: --report and --output must be different files", file=sys.stderr)
        return 1

    if args.report and _output_aliases_input(args.report, args.paths):
        print("set-logs: --report must be different from every input file", file=sys.stderr)
        return 1

    if args.output != "-" and _output_aliases_input(args.output, args.paths):
        print("set-logs: --output must be different from every input file", file=sys.stderr)
        return 1

    sink = DiagnosticSink(limits.max_diagnostics)
    stats = IngestStats()
    try:
        with open_ingest(args.paths, options=options, sink=sink, stats=stats) as (names, records):
            if options.sort:
                ordered = sorted(records, key=lambda record: (record.timestamp, record.sequence))
                for index, record in enumerate(ordered):
                    object.__setattr__(record, "sequence", index)
                records = ordered
            if args.output == "-":
                _stream_records(records, sys.stdout.buffer)
            else:
                with open(args.output, "wb") as handle:
                    _stream_records(records, handle)
    except BrokenPipeError:
        return 0
    except IngestError as exc:
        print(f"set-logs: {exc}", file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"set-logs: cannot write output: {exc.strerror}", file=sys.stderr)
        return 1

    if not args.no_diagnostics:
        _emit_diagnostics(sink, sys.stderr.buffer)
    if args.report:
        try:
            _write_report(args.report, names=names, stats=stats, sink=sink, options=options)
        except OSError as exc:
            print(f"set-logs: cannot write report: {exc.strerror}", file=sys.stderr)
            return 1

    if args.strict and stats.malformed:
        return 2
    return 0


def _default_fixture() -> Path:
    candidates = (
        Path.cwd() / "fixtures" / "mixed.log",
        Path(__file__).resolve().parents[2] / "fixtures" / "mixed.log",
        Path(__file__).resolve().parent / "sample" / "mixed.log",
    )
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return candidates[-1]


def run_demo(args: argparse.Namespace) -> int:
    fixture = Path(args.fixtures) if args.fixtures else _default_fixture()
    if not fixture.is_file():
        print(f"set-logs: fixture not found: {fixture}", file=sys.stderr)
        return 1
    if args.output and _output_aliases_input(args.output, [str(fixture)]):
        print("set-logs: --output must be different from the fixture file", file=sys.stderr)
        return 1
    options = IngestOptions(
        format=args.format,
        default_tz=args.default_tz,
        assume_year=args.assume_year,
        ambiguous_time=args.ambiguous_time,
        sort=True,
    )
    first = ingest_paths([str(fixture)], options=options)
    second = ingest_paths([str(fixture)], options=options)
    first_bytes = _serialize_records(first.records)
    second_bytes = _serialize_records(second.records)
    deterministic = first_bytes == second_bytes
    formats = Counter(record.source_format for record in first.records)
    redaction_verified = all(probe not in first_bytes for probe in _SECRET_PROBES)
    formats_verified = _REQUIRED_FORMATS.issubset(formats)

    if args.output:
        Path(args.output).write_bytes(first_bytes)

    manifest = {
        "schema": "set.demo/v1",
        "fixture": str(fixture),
        "options": {
            "format": options.format,
            "default_tz": options.default_tz,
            "assume_year": options.assume_year,
            "ambiguous_time": options.ambiguous_time,
            "sort": options.sort,
        },
        "records": len(first.records),
        "malformed": first.stats.malformed,
        "formats": {name: formats[name] for name in sorted(formats)},
        "diagnostics": first.diagnostics.counts(),
        "sha256": hashlib.sha256(first_bytes).hexdigest(),
        "deterministic": deterministic,
        "redaction_verified": redaction_verified,
        "formats_verified": formats_verified,
        "reproduce": (
            "python -m support_engineer_toolkit.logs ingest "
            f"{fixture} --format {options.format} --default-tz {options.default_tz} "
            f"--assume-year {options.assume_year} --sort"
        ),
    }
    print(json.dumps(manifest, sort_keys=True, indent=2, ensure_ascii=False))
    if not deterministic or not redaction_verified or not formats_verified:
        return 1
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "ingest":
        return run_ingest(args)
    return run_demo(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
