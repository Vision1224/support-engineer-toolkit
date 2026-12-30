"""Property-based checks for redaction, ingest artifacts, and DST rejection."""

from __future__ import annotations

import io
import json
import string
from datetime import date

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from timing import best

from support_engineer_toolkit.logs import (
    IngestOptions,
    IngestStats,
    iter_records,
    record_json,
)
from support_engineer_toolkit.logs.diagnostics import DiagnosticSink
from support_engineer_toolkit.logs.redaction import redact_text

PROPERTY = settings()
# The 1 s limit is asserted in the test itself, on the steadier stopwatch; Hypothesis's
# own wall-clock deadline would fail the same example only because the machine was busy.
TIME_PROPERTY = settings(deadline=None)
_ONE_MIB = 1_048_576

_MONTH_ABBR = (
    "",
    "Jan",
    "Feb",
    "Mar",
    "Apr",
    "May",
    "Jun",
    "Jul",
    "Aug",
    "Sep",
    "Oct",
    "Nov",
    "Dec",
)

_SECRET = st.text(
    alphabet=string.ascii_letters + string.digits,
    min_size=8,
    max_size=16,
).map(lambda value: "Zq7" + value)
_LONG_SECRET = st.text(
    alphabet=string.ascii_letters + string.digits,
    min_size=37,
    max_size=50,
).map(lambda value: "Zq7" + value)


def _ingest_line(line: str, **options):
    opts = IngestOptions(**options)
    sink = DiagnosticSink(opts.limits.max_diagnostics)
    stats = IngestStats()
    stream = io.BytesIO((line + "\n").encode("utf-8"))
    records = list(
        iter_records(
            [("<memory>", stream)],
            options=opts,
            sink=sink,
            stats=stats,
        )
    )
    return records, stats, sink


def _artifact_text(records, stats, sink) -> str:
    report = stats.to_canonical(sources=["<memory>"], sink=sink)
    parts = [record_json(record) for record in records]
    parts.append(json.dumps(report, sort_keys=True))
    parts.extend(
        json.dumps(diagnostic.to_canonical(), sort_keys=True)
        for diagnostic in sink.items
    )
    return "\n".join(parts)


def _rfc5424(tail: str, *, host: str = "web-01", app: str = "app", msgid: str = "ID1") -> str:
    return f"<34>1 2026-05-01T12:00:00Z {host} {app} 1000 {msgid} {tail}"


def _access(
    request: str,
    *,
    user: str = "-",
    referer: str = "-",
    agent: str = "-",
) -> str:
    return (
        f'127.0.0.1 - {user} [01/May/2026:12:00:00 +0000] '
        f'"{request}" 200 12 "{referer}" "{agent}"'
    )


def _jsonl(**fields) -> str:
    document = {"timestamp": "2026-05-01T12:00:00Z", "message": "ordinary", **fields}
    return json.dumps(document, sort_keys=True)


_CASES = (
    ("rfc5424-message-kv", lambda s: _rfc5424(f"- password={s}"), True),
    (
        "rfc5424-message-auth",
        lambda s: _rfc5424(f"- Authorization: Bearer {s}"),
        True,
    ),
    (
        "rfc5424-message-command",
        lambda s: _rfc5424(f"- mysql -uroot -p{s} prod"),
        True,
    ),
    (
        "rfc5424-message-curl",
        lambda s: _rfc5424(f"- curl -u bob:{s} https://x.example"),
        True,
    ),
    (
        "rfc5424-message-json",
        lambda s: _rfc5424(f"- {json.dumps({'password': s})}"),
        True,
    ),
    (
        "rfc5424-message-json-nested",
        lambda s: _rfc5424(f"- {json.dumps({'auth': {'password': s}})}"),
        True,
    ),
    (
        "rfc5424-message-cookie",
        lambda s: _rfc5424(f"- Cookie: session={s}"),
        True,
    ),
    (
        "rfc5424-structured-data",
        lambda s: _rfc5424(f'[example@1 password="{s}"] message'),
        True,
    ),
    (
        "rfc5424-structured-data-json",
        lambda s: _rfc5424(
            '[example@1 payload="'
            + json.dumps({"password": s}).replace('"', '\\"')
            + '"] message'
        ),
        True,
    ),
    ("rfc5424-host", lambda s: _rfc5424("- message", host=f"password={s}"), True),
    ("rfc5424-app", lambda s: _rfc5424("- message", app=f"password={s}"), True),
    ("rfc5424-message-id", lambda s: _rfc5424("- message", msgid=f"password={s}"), True),
    (
        "rfc3164-message",
        lambda s: f"<34>May  1 12:00:00 web-01 app[1000]: password={s}",
        True,
    ),
    (
        "rfc3164-host",
        lambda s: f"<34>May  1 12:00:00 password={s} app[1000]: message",
        True,
    ),
    (
        "rfc3164-app",
        lambda s: f"<34>May  1 12:00:00 web-01 password={s}[1000]: message",
        True,
    ),
    ("jsonl-top-level", lambda s: _jsonl(password=s), True),
    ("jsonl-nested", lambda s: _jsonl(auth={"password": s}), True),
    (
        "jsonl-nested-private-key-id",
        lambda s: _jsonl(auth={"private_key_id": s}),
        True,
    ),
    ("jsonl-private-key-id", lambda s: _jsonl(private_key_id=s), True),
    ("jsonl-host", lambda s: _jsonl(host=f"password={s}"), True),
    ("jsonl-app", lambda s: _jsonl(app=f"password={s}"), True),
    ("jsonl-message-id", lambda s: _jsonl(message_id=f"password={s}"), True),
    (
        "jsonl-user-agent",
        lambda s: _jsonl(user_agent=f"password={s}"),
        True,
    ),
    (
        "jsonl-user-agent-curl",
        lambda s: _jsonl(user_agent=f"curl -u bob:{s} https://x.example"),
        True,
    ),
    (
        "jsonl-message-command",
        lambda s: _jsonl(message=f"mysql -uroot -p{s} prod"),
        True,
    ),
    (
        "jsonl-message-yaml-block",
        lambda s: _jsonl(message=f"password: |\n  {s}"),
        True,
    ),
    (
        "jsonl-message-yaml-next-line",
        lambda s: _jsonl(message=f"password:\n  {s}"),
        True,
    ),
    (
        "access-path-token",
        lambda s: _access(f"GET /reset?token={s} HTTP/1.1"),
        True,
    ),
    (
        "access-path-code",
        lambda s: _access(f"GET /reset?code={s} HTTP/1.1"),
        True,
    ),
    (
        "access-referer-sid",
        lambda s: _access("GET / HTTP/1.1", referer=f"https://ref.example/?sid={s}"),
        True,
    ),
    (
        "access-referer-session",
        lambda s: _access("GET / HTTP/1.1", referer=f"https://ref.example/?session={s}"),
        True,
    ),
    (
        "access-user-agent",
        lambda s: _access("GET / HTTP/1.1", agent=f"Mozilla/5.0 password={s}"),
        True,
    ),
    (
        "access-user-agent-auth",
        lambda s: _access("GET / HTTP/1.1", agent=f"Mozilla/5.0 Authorization: Bearer {s}"),
        True,
    ),
    (
        "access-remote-user",
        lambda s: _access("GET / HTTP/1.1", user=f"bob:{s}"),
        True,
    ),
    (
        "malformed-json",
        lambda s: json.dumps({"timestamp": "not-a-time", "password": s}),
        False,
    ),
    (
        "unknown-format",
        lambda s: f"not a log line with password={s}",
        False,
    ),
)


@pytest.mark.parametrize("case", _CASES, ids=[case[0] for case in _CASES])
@PROPERTY
@given(secret=_SECRET)
def test_generated_secret_never_appears_in_ingest_artifacts(case, secret):
    case_id, build, expect_record = case
    records, stats, sink = _ingest_line(build(secret), assume_year=2026)
    if expect_record:
        assert records, case_id
    else:
        assert not records, case_id
    assert secret not in _artifact_text(records, stats, sink), case_id


@PROPERTY
@given(secret=_LONG_SECRET)
def test_generated_long_secret_never_appears_in_ingest_artifacts(secret):
    records, stats, sink = _ingest_line(
        _rfc5424(f"- secret {secret} used"), assume_year=2026
    )
    assert records
    assert "used" in records[0].message
    assert secret not in _artifact_text(records, stats, sink)


@PROPERTY
@given(
    text=st.text(
        alphabet=string.ascii_letters
        + string.digits
        + string.punctuation
        + " \t\n",
        max_size=120,
    )
)
def test_redaction_is_idempotent(text):
    once = redact_text(text)
    assert redact_text(once) == once


_ORDINARY_WORDS = (
    "-p",
    "8080",
    "200",
    "Basic",
    "GET",
    "/health",
    "Zm9vYmFy",
    "changed",
    "closed",
    "code",
    "code=200",
    "compass",
    "disk1",
    "expired",
    "key",
    "key=disk1",
    "keyboard",
    "login",
    "none",
    "password",
    "password_file",
    "request",
    "review",
    "served",
    "session",
    "session=closed",
    "started",
    "status",
    "token_count=3",
    "user",
)


@PROPERTY
@given(words=st.lists(st.sampled_from(_ORDINARY_WORDS), min_size=1, max_size=10))
def test_ordinary_log_text_is_unchanged(words):
    text = " ".join(words)
    assert redact_text(text) == text


def test_session_status_followed_by_flag_stays_readable():
    assert redact_text("session=closed -p") == "session=closed -p"


def _nth_weekday(year: int, month: int, weekday: int, occurrence: int) -> date:
    count = 0
    day = 1
    while True:
        candidate = date(year, month, day)
        if candidate.weekday() == weekday:
            count += 1
            if count == occurrence:
                return candidate
        day += 1


@PROPERTY
@given(
    year=st.integers(min_value=2010, max_value=2035),
    kind=st.sampled_from(("gap", "overlap")),
    minute=st.integers(min_value=0, max_value=59),
    second=st.integers(min_value=0, max_value=59),
    source=st.sampled_from(("rfc3164", "jsonl")),
)
def test_dst_reject_never_produces_a_record(year, kind, minute, second, source):
    if kind == "gap":
        month, day, hour = 3, _nth_weekday(year, 3, 6, 2).day, 2
        expected = "nonexistent_local_time"
    else:
        month, day, hour = 11, _nth_weekday(year, 11, 6, 1).day, 1
        expected = "ambiguous_local_time"

    if source == "rfc3164":
        stamp = (
            f"{_MONTH_ABBR[month]} {day:2d} "
            f"{hour:02d}:{minute:02d}:{second:02d}"
        )
        line = f"<34>{stamp} web-01 app: dst test"
    else:
        stamp = (
            f"{year:04d}-{month:02d}-{day:02d}T"
            f"{hour:02d}:{minute:02d}:{second:02d}"
        )
        line = json.dumps({"timestamp": stamp, "message": "dst test"})

    records, stats, sink = _ingest_line(
        line,
        default_tz="America/Denver",
        assume_year=year,
        ambiguous_time="reject",
    )
    assert records == []
    assert stats.records == 0
    assert sink.counts() == {expected: 1}


_TIME_PATTERNS = ('\\"', "a-", "a:", "a@", "a/", "a", "QUJD")


@TIME_PROPERTY
@given(
    pattern=st.sampled_from(_TIME_PATTERNS),
    size=st.integers(min_value=1, max_value=_ONE_MIB),
)
def test_redaction_time_bound(pattern, size):
    text = (pattern * ((size // len(pattern)) + 1))[:size]
    redact_text("warmup")
    elapsed = best(lambda: redact_text(text), limit=1.0)
    assert elapsed < 1.0, f"{pattern!r} size={size} took {elapsed:.3f}s"
