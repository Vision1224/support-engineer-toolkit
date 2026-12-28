"""Regression tests for daylight-saving ambiguity and gaps.

America/Denver in 2026: DST starts on 2026-03-08 (02:00 -> 03:00, a gap) and
ends on 2026-11-01 (02:00 -> 01:00, an overlap). The local time 01:30 on
2026-11-01 happens twice; 02:30 on 2026-03-08 never happens.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from support_engineer_toolkit.logs import IngestOptions, ingest_paths
from support_engineer_toolkit.logs.timezones import (
    TimestampError,
    format_utc,
    parse_rfc3164_timestamp,
    parse_timestamp,
)

ROOT = Path(__file__).resolve().parents[1]


def _ingest_lines(tmp_path, lines, **options):
    path = tmp_path / "dst.log"
    path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return ingest_paths([str(path)], options=IngestOptions(**options))


def test_rfc3164_nonexistent_local_time_raises():
    with pytest.raises(TimestampError) as excinfo:
        parse_rfc3164_timestamp(
            "Mar  8 02:30:00", assume_year=2026, default_tz="America/Denver"
        )
    assert excinfo.value.code == "nonexistent_local_time"


def test_rfc3164_ambiguous_local_time_rejected_by_default():
    with pytest.raises(TimestampError) as excinfo:
        parse_rfc3164_timestamp(
            "Nov  1 01:30:00", assume_year=2026, default_tz="America/Denver"
        )
    assert excinfo.value.code == "ambiguous_local_time"


def test_rfc3164_ambiguous_local_time_explicit_choices():
    earliest = parse_rfc3164_timestamp(
        "Nov  1 01:30:00",
        assume_year=2026,
        default_tz="America/Denver",
        ambiguous="earliest",
    )
    latest = parse_rfc3164_timestamp(
        "Nov  1 01:30:00",
        assume_year=2026,
        default_tz="America/Denver",
        ambiguous="latest",
    )
    assert format_utc(earliest) == "2026-11-01T07:30:00.000000Z"
    assert format_utc(latest) == "2026-11-01T08:30:00.000000Z"


def test_naive_iso_nonexistent_local_time_raises():
    with pytest.raises(TimestampError) as excinfo:
        parse_timestamp("2026-03-08T02:30:00", default_tz="America/Denver")
    assert excinfo.value.code == "nonexistent_local_time"


def test_naive_iso_ambiguous_local_time_rejected_by_default():
    with pytest.raises(TimestampError) as excinfo:
        parse_timestamp("2026-11-01T01:30:00", default_tz="America/Denver")
    assert excinfo.value.code == "ambiguous_local_time"


def test_naive_iso_ambiguous_explicit_choices():
    earliest = parse_timestamp(
        "2026-11-01T01:30:00", default_tz="America/Denver", ambiguous="earliest"
    )
    latest = parse_timestamp(
        "2026-11-01T01:30:00", default_tz="America/Denver", ambiguous="latest"
    )
    assert format_utc(earliest) == "2026-11-01T07:30:00.000000Z"
    assert format_utc(latest) == "2026-11-01T08:30:00.000000Z"


def test_named_zone_suffix_is_also_checked():
    with pytest.raises(TimestampError) as excinfo:
        parse_timestamp("2026-11-01T01:30:00 America/Denver")
    assert excinfo.value.code == "ambiguous_local_time"


def test_ingest_nonexistent_rfc3164_emits_diagnostic_not_record(tmp_path):
    result = _ingest_lines(
        tmp_path,
        ["<34>Mar  8 02:30:00 web-01 app[1000]: spring forward"],
        default_tz="America/Denver",
        assume_year=2026,
    )
    assert result.records == []
    assert result.stats.malformed == 1
    assert result.diagnostics.counts() == {"nonexistent_local_time": 1}


def test_ingest_ambiguous_rfc3164_emits_diagnostic_by_default(tmp_path):
    result = _ingest_lines(
        tmp_path,
        ["<34>Nov  1 01:30:00 web-01 app[1000]: fall back"],
        default_tz="America/Denver",
        assume_year=2026,
    )
    assert result.records == []
    assert result.diagnostics.counts() == {"ambiguous_local_time": 1}


@pytest.mark.parametrize(
    ("ambiguous", "expected"),
    [
        ("earliest", "2026-11-01T07:30:00.000000Z"),
        ("latest", "2026-11-01T08:30:00.000000Z"),
    ],
)
def test_ingest_ambiguous_rfc3164_follows_explicit_option(tmp_path, ambiguous, expected):
    result = _ingest_lines(
        tmp_path,
        ["<34>Nov  1 01:30:00 web-01 app[1000]: fall back"],
        default_tz="America/Denver",
        assume_year=2026,
        ambiguous_time=ambiguous,
    )
    assert len(result.records) == 1
    assert result.records[0].to_canonical()["timestamp"] == expected
    assert result.diagnostics.total == 0


def test_ingest_jsonl_nonexistent_emits_diagnostic(tmp_path):
    result = _ingest_lines(
        tmp_path,
        ['{"timestamp":"2026-03-08T02:30:00","message":"spring forward"}'],
        default_tz="America/Denver",
    )
    assert result.records == []
    assert result.diagnostics.counts() == {"nonexistent_local_time": 1}


def test_ingest_jsonl_ambiguous_emits_diagnostic_by_default(tmp_path):
    result = _ingest_lines(
        tmp_path,
        ['{"timestamp":"2026-11-01T01:30:00","message":"fall back"}'],
        default_tz="America/Denver",
    )
    assert result.records == []
    assert result.diagnostics.counts() == {"ambiguous_local_time": 1}


def test_ingest_jsonl_ambiguous_explicit_latest(tmp_path):
    result = _ingest_lines(
        tmp_path,
        ['{"timestamp":"2026-11-01T01:30:00","message":"fall back"}'],
        default_tz="America/Denver",
        ambiguous_time="latest",
    )
    assert len(result.records) == 1
    assert result.records[0].to_canonical()["timestamp"] == "2026-11-01T08:30:00.000000Z"


def _run_cli(*args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "support_engineer_toolkit.logs", *args],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )


def test_cli_ambiguous_time_option_is_documented_and_effective(tmp_path):
    path = tmp_path / "dst.log"
    path.write_text("<34>Nov  1 01:30:00 web-01 app[1000]: fall back\n", encoding="utf-8")
    rejected = _run_cli(
        "ingest", str(path), "--default-tz", "America/Denver", "--assume-year", "2026"
    )
    assert rejected.returncode == 0
    assert rejected.stdout == b""
    diagnostic = json.loads(rejected.stderr.decode("utf-8").splitlines()[0])
    assert diagnostic["code"] == "ambiguous_local_time"

    latest = _run_cli(
        "ingest",
        str(path),
        "--default-tz",
        "America/Denver",
        "--assume-year",
        "2026",
        "--ambiguous-time",
        "latest",
    )
    assert latest.returncode == 0
    record = json.loads(latest.stdout.decode("utf-8").splitlines()[0])
    assert record["timestamp"] == "2026-11-01T08:30:00.000000Z"
