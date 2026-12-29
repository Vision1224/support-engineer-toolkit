"""Boundary and malformed-input coverage for severity, diagnostics and syslog.

The cases here pin exact behaviour: every assertion fails if the parser,
severity mapping or diagnostic sink changes what it returns.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime

import pytest

from support_engineer_toolkit.logs.diagnostics import Diagnostic, DiagnosticSink
from support_engineer_toolkit.logs.limits import TRUNCATION_MARKER
from support_engineer_toolkit.logs.parsers import ParseError, detect_format
from support_engineer_toolkit.logs.parsers.syslog import RFC3164, RFC5424
from support_engineer_toolkit.logs.severity import (
    SEVERITIES,
    SEVERITY_CODE,
    UNKNOWN,
    normalize_severity,
    severity_code,
    severity_from_http_status,
    severity_from_priority,
)

TS = "2024-05-01T12:00:00Z"


def rfc5424(
    *,
    pri: int | str = 34,
    version: int | str = 1,
    ts: str = TS,
    host: str = "host",
    app: str = "app",
    procid: str = "-",
    msgid: str = "-",
    tail: str = "- msg",
) -> str:
    return f"<{pri}>{version} {ts} {host} {app} {procid} {msgid} {tail}"


def rfc3164(
    *,
    pri: int | str = 34,
    ts: str = "Oct 11 22:14:15",
    host: str = "host",
    rest: str = "app: msg",
) -> str:
    return f"<{pri}>{ts} {host} {rest}"


# ---------------------------------------------------------------------------
# severity.py
# ---------------------------------------------------------------------------


def test_severity_vocabulary_and_codes_are_exact():
    assert SEVERITIES == (
        "emergency",
        "alert",
        "critical",
        "error",
        "warning",
        "notice",
        "info",
        "debug",
    )
    assert SEVERITY_CODE == {
        "emergency": 0,
        "alert": 1,
        "critical": 2,
        "error": 3,
        "warning": 4,
        "notice": 5,
        "info": 6,
        "debug": 7,
    }
    assert UNKNOWN == "unknown"


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("emerg", "emergency"),
        ("emergency", "emergency"),
        ("panic", "emergency"),
        ("alert", "alert"),
        ("crit", "critical"),
        ("critical", "critical"),
        ("fatal", "critical"),
        ("severe", "critical"),
        ("err", "error"),
        ("eror", "error"),
        ("error", "error"),
        ("warn", "warning"),
        ("warning", "warning"),
        ("notice", "notice"),
        ("info", "info"),
        ("informational", "info"),
        ("information", "info"),
        ("debug", "debug"),
        ("trace", "debug"),
        ("verbose", "debug"),
    ],
)
def test_normalize_severity_alias_table(raw, expected):
    assert normalize_severity(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("INFO", "info"),
        ("  WARN  ", "warning"),
        ("Fatal", "critical"),
        ("0", "emergency"),
        ("7", "debug"),
        (" 6 ", "info"),
        ("8", "unknown"),
        ("07", "unknown"),
        ("", "unknown"),
        ("   ", "unknown"),
        ("loud", "unknown"),
        ("critical!", "unknown"),
    ],
)
def test_normalize_severity_text_boundaries(raw, expected):
    assert normalize_severity(raw) == expected


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (0, "emergency"),
        (1, "alert"),
        (2, "critical"),
        (3, "error"),
        (4, "warning"),
        (5, "notice"),
        (6, "info"),
        (7, "debug"),
        (8, "unknown"),
        (-1, "unknown"),
        (True, "unknown"),
        (False, "unknown"),
        (None, "unknown"),
        (1.0, "unknown"),
        (object(), "unknown"),
    ],
)
def test_normalize_severity_numeric_and_foreign_types(raw, expected):
    assert normalize_severity(raw) == expected


def test_normalize_severity_is_idempotent_for_canonical_names():
    for name in SEVERITIES:
        once = normalize_severity(name)
        assert once == name
        assert normalize_severity(once) == name


def test_severity_from_priority_covers_every_valid_priority():
    for priority in range(192):
        assert severity_from_priority(priority) == SEVERITIES[priority % 8]


@pytest.mark.parametrize("priority", [-1, 192, 255, 1000])
def test_severity_from_priority_rejects_out_of_range(priority):
    with pytest.raises(ValueError) as excinfo:
        severity_from_priority(priority)
    assert str(excinfo.value) == "syslog priority must be between 0 and 191"


@pytest.mark.parametrize(
    ("status", "expected"),
    [
        (-1, "unknown"),
        (0, "unknown"),
        (99, "unknown"),
        (100, "debug"),
        (199, "debug"),
        (200, "info"),
        (299, "info"),
        (300, "notice"),
        (399, "notice"),
        (400, "warning"),
        (499, "warning"),
        (500, "error"),
        (599, "error"),
        (600, "unknown"),
    ],
)
def test_severity_from_http_status_boundaries(status, expected):
    assert severity_from_http_status(status) == expected


def test_severity_code_matches_the_vocabulary():
    for index, name in enumerate(SEVERITIES):
        assert severity_code(name) == index
    assert severity_code(UNKNOWN) is None
    assert severity_code("INFO") is None
    assert severity_code("") is None
    assert severity_code(None) is None  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# diagnostics.py
# ---------------------------------------------------------------------------


def test_diagnostic_to_canonical_is_exact():
    diagnostic = Diagnostic(code="unparseable", detail="bad", line=7, source="a.log")
    assert diagnostic.to_canonical() == {
        "code": "unparseable",
        "detail": "bad",
        "line": 7,
        "source": "a.log",
    }
    assert Diagnostic(code="x", detail="y").to_canonical() == {
        "code": "x",
        "detail": "y",
        "line": None,
        "source": None,
    }


def test_diagnostic_is_frozen():
    diagnostic = Diagnostic(code="x", detail="y")
    with pytest.raises(FrozenInstanceError):
        diagnostic.code = "z"  # type: ignore[misc]


@pytest.mark.parametrize("max_items", [0, -1, -100])
def test_diagnostic_sink_rejects_non_positive_ceiling(max_items):
    with pytest.raises(ValueError) as excinfo:
        DiagnosticSink(max_items)
    assert str(excinfo.value) == "max_items must be positive"


def test_emit_counts_items_and_metadata():
    sink = DiagnosticSink(10)
    sink.emit("alpha", "first", line=3, source="a.log")
    sink.emit("beta", "second")
    assert sink.total == 2
    assert sink.counts() == {"alpha": 1, "beta": 1}
    assert sink.suppressed() == 0
    assert sink.truncated is False
    assert [item.code for item in sink.items] == ["alpha", "beta"]
    assert sink.items[0].detail == "first"
    assert sink.items[0].line == 3
    assert sink.items[0].source == "a.log"
    assert sink.items[1].line is None
    assert sink.items[1].source is None


def test_counts_are_sorted_by_code():
    sink = DiagnosticSink(10)
    for code in ("zeta", "alpha", "mike", "alpha"):
        sink.emit(code, "detail")
    assert list(sink.counts()) == ["alpha", "mike", "zeta"]
    assert sink.counts() == {"alpha": 2, "mike": 1, "zeta": 1}


def test_items_returns_a_snapshot_tuple():
    sink = DiagnosticSink(10)
    sink.emit("a", "one")
    snapshot = sink.items
    assert isinstance(snapshot, tuple)
    sink.emit("b", "two")
    assert len(snapshot) == 1
    assert len(sink.items) == 2


def test_ceiling_keeps_the_first_items_and_counts_the_rest():
    sink = DiagnosticSink(2)
    sink.emit("a", "one")
    sink.emit("b", "two")
    sink.emit("c", "three")
    sink.emit("a", "four")
    assert sink.total == 4
    assert [item.code for item in sink.items] == ["a", "b"]
    assert sink.counts() == {"a": 2, "b": 1, "c": 1}
    assert sink.suppressed() == 2
    assert sink.truncated is True


def test_exact_ceiling_is_not_truncated():
    sink = DiagnosticSink(2)
    sink.emit("a", "one")
    sink.emit("b", "two")
    assert sink.total == 2
    assert sink.suppressed() == 0
    assert sink.truncated is False


def test_emit_redacts_the_detail():
    sink = DiagnosticSink(1)
    sink.emit("x", "login for user@example.com rejected")
    detail = sink.items[0].detail
    assert detail == "login for [REDACTED:email] rejected"
    assert "user@example.com" not in detail


def test_emit_truncates_the_detail_to_the_fixed_ceiling():
    sink = DiagnosticSink(1)
    sink.emit("x", "a" * 1000)
    detail = sink.items[0].detail
    assert len(detail) == 300
    assert detail.endswith(TRUNCATION_MARKER)
    assert detail == "a" * (300 - len(TRUNCATION_MARKER)) + TRUNCATION_MARKER


def test_emit_redacts_before_truncating():
    address = "user@example.com"
    sink = DiagnosticSink(1)
    sink.emit("x", f"contact {address} " + "b" * 1000)
    detail = sink.items[0].detail
    assert len(detail) == 300
    assert detail.endswith(TRUNCATION_MARKER)
    assert "contact [REDACTED:email]" in detail
    assert address not in detail


def test_emit_keeps_line_and_source_even_when_detail_is_empty():
    sink = DiagnosticSink(1)
    sink.emit("x", "", line=1, source="s")
    item = sink.items[0]
    assert item.detail == ""
    assert item.line == 1
    assert item.source == "s"


# ---------------------------------------------------------------------------
# parsers/syslog.py - shared constants
# ---------------------------------------------------------------------------


def test_syslog_source_format_constants():
    assert RFC5424 == "syslog-rfc5424"
    assert RFC3164 == "syslog-rfc3164"


# ---------------------------------------------------------------------------
# parsers/syslog.py - RFC 5424
# ---------------------------------------------------------------------------


def test_rfc5424_full_record_is_exact(parse_one):
    record = parse_one(
        "rfc5424",
        "<134>1 2024-05-01T12:00:00Z web-01 checkout 1000 REQ-1 "
        '[trace@32473 trace_id="abc123" span_id="def456"] order created',
    )
    assert record.timestamp == datetime(2024, 5, 1, 12, 0, tzinfo=UTC)
    assert record.source_format == RFC5424
    assert record.severity == "info"
    assert record.host == "web-01"
    assert record.app == "checkout"
    assert record.pid == 1000
    assert record.message_id == "REQ-1"
    assert record.message == "order created"
    assert dict(record.fields) == {
        "facility": 16,
        "version": 1,
        "structured_data": {"trace@32473": {"trace_id": "abc123", "span_id": "def456"}},
    }


@pytest.mark.parametrize(
    ("pri", "severity", "facility"),
    [
        (0, "emergency", 0),
        (7, "debug", 0),
        (8, "emergency", 1),
        (13, "notice", 1),
        (34, "critical", 4),
        (190, "info", 23),
        (191, "debug", 23),
    ],
)
def test_rfc5424_priority_boundaries(parse_one, pri, severity, facility):
    record = parse_one("rfc5424", rfc5424(pri=pri, tail="- m"))
    assert record.severity == severity
    assert record.fields["facility"] == facility


@pytest.mark.parametrize("pri", [192, 999])
def test_rfc5424_out_of_range_priority(parse_one, pri):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", rfc5424(pri=pri))
    assert excinfo.value.code == "invalid_priority"


def test_rfc5424_priority_with_four_digits_is_unparseable(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", rfc5424(pri=1234))
    assert excinfo.value.code == "unparseable"


@pytest.mark.parametrize("version", [0, 2, 99])
def test_rfc5424_rejects_unsupported_versions(parse_one, version):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", rfc5424(version=version))
    assert excinfo.value.code == "unsupported_version"


@pytest.mark.parametrize("version", ["00", "01", "001"])
def test_rfc5424_rejects_a_version_with_a_leading_zero(parse_one, version):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", rfc5424(version=version))
    assert excinfo.value.code == "unparseable"


def test_a_leading_zero_version_is_still_recognised_as_rfc5424():
    assert detect_format(rfc5424(version="001")) == "rfc5424"


def test_rfc5424_three_digit_version_is_reported_as_unsupported(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", rfc5424(version=100))
    assert excinfo.value.code == "unsupported_version"


@pytest.mark.parametrize(
    "line",
    [
        f"<34>1 {TS} host app - -",
        f"<34>1 {TS} host app -",
        f"<34>1 {TS} host app",
        f"<34>1 {TS} host",
        f"<34>1 {TS}",
        "<34>1",
        "<34>1 ",
    ],
)
def test_rfc5424_header_requires_six_fields(parse_one, line):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", line)
    assert excinfo.value.code == "unparseable"


def test_rfc5424_nil_structured_data_is_six_fields_and_empty_message(parse_one):
    record = parse_one("rfc5424", f"<34>1 {TS} host app - - -")
    assert record.message == ""
    assert "structured_data" not in record.fields


def test_rfc5424_nil_timestamp_is_rejected(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", "<34>1 - host app - - - m")
    assert excinfo.value.code == "missing_timestamp"


def test_rfc5424_invalid_timestamp_is_rejected(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", "<34>1 not-a-time host app - - - m")
    assert excinfo.value.code == "invalid_timestamp"


def test_rfc5424_naive_timestamp_uses_the_default_timezone(parse_one):
    record = parse_one(
        "rfc5424",
        "<34>1 2024-05-01T12:00:00 host app - - - m",
        default_tz="America/New_York",
    )
    assert record.timestamp == datetime(2024, 5, 1, 16, 0, tzinfo=UTC)


def test_rfc5424_offset_timestamp_is_converted_to_utc(parse_one):
    record = parse_one("rfc5424", "<34>1 2024-05-01T12:00:00+05:30 host app - - - m")
    assert record.timestamp == datetime(2024, 5, 1, 6, 30, tzinfo=UTC)


def test_rfc5424_nil_header_fields_become_none(parse_one):
    record = parse_one(
        "rfc5424", "<34>1 2024-05-01T12:00:01Z - - - - - service heartbeat"
    )
    assert record.host is None
    assert record.app is None
    assert record.pid is None
    assert record.message_id is None
    assert record.message == "service heartbeat"
    assert dict(record.fields) == {"facility": 4, "version": 1}


@pytest.mark.parametrize(
    ("procid", "pid", "preserved"),
    [
        ("123", 123, None),
        ("0", 0, None),
        ("007", 7, None),
        ("web-1", None, "web-1"),
        ("-1", None, "-1"),
        ("-", None, None),
    ],
)
def test_rfc5424_procid_mapping(parse_one, procid, pid, preserved):
    record = parse_one("rfc5424", rfc5424(procid=procid))
    assert record.pid == pid
    assert record.fields.get("procid") == preserved


def test_rfc5424_multiple_structured_data_elements(parse_one):
    record = parse_one("rfc5424", f'<34>1 {TS} host app - - [a x="1"][b y="2"] msg')
    assert record.fields["structured_data"] == {"a": {"x": "1"}, "b": {"y": "2"}}
    assert record.message == "msg"


def test_rfc5424_structured_data_escapes_are_decoded(parse_one):
    record = parse_one(
        "rfc5424",
        r"<34>1 2024-05-01T12:00:00Z host app - - "
        r'[a q="say \"hi\"" b="back\\slash" c="close\]bracket"] msg',
    )
    assert record.fields["structured_data"]["a"] == {
        "q": 'say "hi"',
        "b": "back\\slash",
        "c": "close]bracket",
    }
    assert record.message == "msg"


def test_rfc5424_structured_data_element_without_params(parse_one):
    record = parse_one("rfc5424", f"<34>1 {TS} host app - - [a]")
    assert record.fields["structured_data"] == {"a": {}}
    assert record.message == ""


def test_rfc5424_structured_data_without_message(parse_one):
    record = parse_one("rfc5424", f'<34>1 {TS} host app - - [a x="1"]')
    assert record.fields["structured_data"] == {"a": {"x": "1"}}
    assert record.message == ""


def test_rfc5424_removes_exactly_one_framing_space(parse_one):
    one = parse_one("rfc5424", f"<34>1 {TS} host app - - [a] msg")
    two = parse_one("rfc5424", f"<34>1 {TS} host app - - [a]  msg")
    assert one.message == "msg"
    assert two.message == " msg"


@pytest.mark.parametrize(
    "tail",
    [
        "[]",
        "[a",
        "[a x]",
        "[a x=1]",
        '[a x="1]',
        "[a]x",
        '[a x="1" y]',
        "[ a]",
        '[a x="1"',
        '[a x="a\\',
    ],
)
def test_rfc5424_malformed_structured_data(parse_one, tail):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", f"<34>1 {TS} host app - - {tail}")
    assert excinfo.value.code == "unparseable"


def test_rfc5424_structured_data_must_start_with_dash_or_bracket(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", f"<34>1 {TS} host app - - not-sd")
    assert excinfo.value.code == "unparseable"


@pytest.mark.parametrize(
    ("tail", "message"),
    [("- msg", "msg"), ("-", ""), ("- ", "")],
)
def test_rfc5424_nil_structured_data_message(parse_one, tail, message):
    record = parse_one("rfc5424", f"<34>1 {TS} host app - - {tail}")
    assert record.message == message
    assert "structured_data" not in record.fields


@pytest.mark.xfail(
    strict=True,
    reason=(
        "RFC 5424 requires SP between NILVALUE structured data and MSG; "
        "a tail such as '-x' is accepted and 'x' is reported as the message"
    ),
)
@pytest.mark.parametrize("tail", ["-x", "--"])
def test_rfc5424_nil_structured_data_requires_a_separating_space(parse_one, tail):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", f"<34>1 {TS} host app - - {tail}")
    assert excinfo.value.code == "unparseable"


@pytest.mark.xfail(
    strict=True,
    reason=(
        "RFC 5424 requires SD-IDs to be unique; a duplicate ID silently "
        "replaces the first element and drops its parameters"
    ),
)
def test_rfc5424_duplicate_structured_data_id_is_rejected(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", f'<34>1 {TS} host app - - [a x="1"][a y="2"] msg')
    assert excinfo.value.code == "unparseable"


@pytest.mark.xfail(
    strict=True,
    reason=(
        "empty header fields from repeated spaces are not rejected; the "
        "record is silently misaligned (host=None, app='host', procid='app')"
    ),
)
def test_rfc5424_rejects_empty_header_fields(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", f"<34>1 {TS}  host app - - - msg")
    assert excinfo.value.code == "unparseable"


# ---------------------------------------------------------------------------
# parsers/syslog.py - RFC 3164
# ---------------------------------------------------------------------------


def test_rfc3164_full_record_is_exact(parse_one):
    record = parse_one(
        "rfc3164",
        "<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed",
        assume_year=2024,
    )
    assert record.timestamp == datetime(2024, 10, 11, 22, 14, 15, tzinfo=UTC)
    assert record.source_format == RFC3164
    assert record.severity == "critical"
    assert record.host == "mymachine"
    assert record.app == "su"
    assert record.pid == 123
    assert record.message_id is None
    assert record.message == "'su root' failed"
    assert dict(record.fields) == {"facility": 4}


def test_rfc3164_double_space_day_and_ip_host(parse_one):
    record = parse_one(
        "rfc3164",
        "<13>Feb  5 17:32:18 192.0.2.99 tags: disk almost full",
        assume_year=2024,
    )
    assert record.timestamp == datetime(2024, 2, 5, 17, 32, 18, tzinfo=UTC)
    assert record.severity == "notice"
    assert record.host == "192.0.2.99"
    assert record.app == "tags"
    assert record.pid is None
    assert record.message == "disk almost full"


def test_rfc3164_without_tag_keeps_the_whole_remainder(parse_one):
    record = parse_one(
        "rfc3164",
        "<13>Feb  5 17:32:19 192.0.2.99 just a message with no tag",
        assume_year=2024,
    )
    assert record.app is None
    assert record.pid is None
    assert record.message == "just a message with no tag"


@pytest.mark.parametrize(
    ("pri", "severity", "facility"),
    [
        (0, "emergency", 0),
        (7, "debug", 0),
        (8, "emergency", 1),
        (13, "notice", 1),
        (34, "critical", 4),
        (191, "debug", 23),
    ],
)
def test_rfc3164_priority_boundaries(parse_one, pri, severity, facility):
    record = parse_one("rfc3164", rfc3164(pri=pri), assume_year=2024)
    assert record.severity == severity
    assert record.fields["facility"] == facility


@pytest.mark.parametrize("pri", [192, 999])
def test_rfc3164_out_of_range_priority(parse_one, pri):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc3164", rfc3164(pri=pri), assume_year=2024)
    assert excinfo.value.code == "invalid_priority"


def test_rfc3164_missing_year_is_reported(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc3164", rfc3164())
    assert excinfo.value.code == "missing_year"


@pytest.mark.parametrize(
    "line",
    [
        "<34>October 1 00:00:00 host app: msg",
        "<34>Oct 1 0:00:00 host app: msg",
        "<34>Oct 1 00:00 host app: msg",
        "<34> Oct 1 00:00:00 host app: msg",
        "<34>Oct 1 00:00:00host app: msg",
    ],
)
def test_rfc3164_malformed_timestamp_shape_is_unparseable(parse_one, line):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc3164", line, assume_year=2024)
    assert excinfo.value.code == "unparseable"


@pytest.mark.parametrize(
    "ts",
    [
        "Xyz 1 00:00:00",
        "Oct 0 00:00:00",
        "Oct 32 00:00:00",
        "Oct 1 24:00:00",
        "Oct 1 00:60:00",
        "Oct 1 00:00:60",
        "Feb 30 00:00:00",
    ],
)
def test_rfc3164_invalid_date_values(parse_one, ts):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc3164", rfc3164(ts=ts), assume_year=2024)
    assert excinfo.value.code == "invalid_timestamp"


def test_rfc3164_accepts_leap_day_in_a_leap_year(parse_one):
    record = parse_one("rfc3164", rfc3164(ts="Feb 29 00:00:00"), assume_year=2024)
    assert record.timestamp == datetime(2024, 2, 29, 0, 0, tzinfo=UTC)


def test_rfc3164_rejects_leap_day_in_a_common_year(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc3164", rfc3164(ts="Feb 29 00:00:00"), assume_year=2023)
    assert excinfo.value.code == "invalid_timestamp"


def test_rfc3164_accepts_the_last_second_of_the_day(parse_one):
    record = parse_one("rfc3164", rfc3164(ts="Dec 31 23:59:59"), assume_year=2024)
    assert record.timestamp == datetime(2024, 12, 31, 23, 59, 59, tzinfo=UTC)


@pytest.mark.parametrize(
    "line",
    [
        "<34>Oct 1 00:00:00 ",
        "<34>Oct 1 00:00:00 - app: msg",
        "<34>Oct 1 00:00:00  host app: msg",
    ],
)
def test_rfc3164_requires_a_hostname(parse_one, line):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc3164", line, assume_year=2024)
    assert excinfo.value.code == "unparseable"


@pytest.mark.parametrize(
    ("rest", "app", "pid", "message"),
    [
        ("app: msg", "app", None, "msg"),
        ("app:msg", "app", None, "msg"),
        ("app[12]: msg", "app", 12, "msg"),
        ("app[000]: msg", "app", 0, "msg"),
        ("APP: msg", "APP", None, "msg"),
        ("app: msg: more", "app", None, "msg: more"),
        ("app[12]:", "app", 12, ""),
        ("app:", "app", None, ""),
        ("app[12] msg", None, None, "app[12] msg"),
        ("app[abc]: msg", None, None, "app[abc]: msg"),
        ("[1]: msg", None, None, "[1]: msg"),
        (": msg", None, None, ": msg"),
    ],
)
def test_rfc3164_tag_mapping(parse_one, rest, app, pid, message):
    record = parse_one("rfc3164", rfc3164(rest=rest), assume_year=2024)
    assert record.app == app
    assert record.pid == pid
    assert record.message == message


def test_rfc3164_applies_default_timezone(parse_one):
    record = parse_one(
        "rfc3164",
        "<34>Oct 11 22:14:15 host app: msg",
        assume_year=2024,
        default_tz="America/New_York",
    )
    assert record.timestamp == datetime(2024, 10, 12, 2, 14, 15, tzinfo=UTC)


def test_rfc3164_rejects_a_dst_spring_forward_gap(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one(
            "rfc3164",
            "<34>Mar 10 02:30:00 host app: msg",
            assume_year=2024,
            default_tz="America/New_York",
        )
    assert excinfo.value.code == "nonexistent_local_time"


def test_rfc3164_rejects_a_dst_fall_back_overlap_by_default(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one(
            "rfc3164",
            "<34>Nov  3 01:30:00 host app: msg",
            assume_year=2024,
            default_tz="America/New_York",
        )
    assert excinfo.value.code == "ambiguous_local_time"


@pytest.mark.parametrize(
    ("ambiguous", "expected"),
    [
        ("earliest", datetime(2024, 11, 3, 5, 30, tzinfo=UTC)),
        ("latest", datetime(2024, 11, 3, 6, 30, tzinfo=UTC)),
    ],
)
def test_rfc3164_dst_overlap_follows_the_explicit_choice(
    parse_one, ambiguous, expected
):
    record = parse_one(
        "rfc3164",
        "<34>Nov  3 01:30:00 host app: msg",
        assume_year=2024,
        default_tz="America/New_York",
        ambiguous=ambiguous,
    )
    assert record.timestamp == expected


def test_rfc3164_removes_a_bom_after_the_tag_separator(parse_one):
    record = parse_one(
        "rfc3164", "<34>Oct 11 22:14:15 host app: \ufeffmsg", assume_year=2024
    )
    assert record.message == "msg"
