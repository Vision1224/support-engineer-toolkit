from __future__ import annotations

from datetime import UTC, datetime

import pytest

from support_engineer_toolkit.logs.parsers import ParseError, detect_format
from support_engineer_toolkit.logs.parsers.syslog import RFC3164, RFC5424


def test_rfc5424_full_record(parse_one):
    record = parse_one(
        "rfc5424",
        '<134>1 2024-05-01T12:00:00Z web-01 checkout 1000 REQ-1 '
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
    assert record.fields["facility"] == 16
    assert record.fields["version"] == 1
    assert record.fields["structured_data"] == {
        "trace@32473": {"trace_id": "abc123", "span_id": "def456"}
    }


def test_rfc5424_structured_data_escapes(parse_one):
    record = parse_one(
        "rfc5424",
        '<34>1 2024-05-01T12:00:02Z host app 123 ID47 '
        '[exampleSDID@32473 eventSource="Application\\"X\\""] escaped quote',
    )
    assert record.fields["structured_data"]["exampleSDID@32473"]["eventSource"] == 'Application"X"'
    assert record.message == "escaped quote"


def test_rfc5424_nil_fields(parse_one):
    record = parse_one(
        "rfc5424",
        "<34>1 2024-05-01T12:00:01Z - - - - - service heartbeat",
    )
    assert record.host is None
    assert record.app is None
    assert record.pid is None
    assert record.message_id is None
    assert record.message == "service heartbeat"


def test_rfc5424_non_numeric_procid_is_preserved(parse_one):
    record = parse_one("rfc5424", "<34>1 2024-05-01T12:00:00Z host app web-1 - - msg")
    assert record.pid is None
    assert record.fields["procid"] == "web-1"


@pytest.mark.parametrize(
    ("line", "code"),
    [
        ("<999>1 2024-05-01T12:00:00Z host app - - - bad", "invalid_priority"),
        ("<34>2 2024-05-01T12:00:00Z host app - - - bad", "unsupported_version"),
        ("<34>1 - host app - - - nil time", "missing_timestamp"),
        ("<34>1 2024-05-01T12:00:00Z host app - - [broken", "unparseable"),
        ("<34>1 2024-05-01T12:00:00Z host app", "unparseable"),
        ("<34>1 2024-05-01T12:00:00Z host app - - not-sd", "unparseable"),
    ],
)
def test_rfc5424_malformed_records(parse_one, line, code):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc5424", line)
    assert excinfo.value.code == code


def test_rfc3164_tag_and_pid(parse_one):
    record = parse_one(
        "rfc3164",
        "<34>Oct 11 22:14:15 mymachine su[123]: 'su root' failed",
        assume_year=2024,
    )
    assert record.source_format == RFC3164
    assert record.timestamp == datetime(2024, 10, 11, 22, 14, 15, tzinfo=UTC)
    assert record.severity == "critical"
    assert record.host == "mymachine"
    assert record.app == "su"
    assert record.pid == 123
    assert record.message == "'su root' failed"


def test_rfc3164_double_space_day_and_ip_host(parse_one):
    record = parse_one(
        "rfc3164",
        "<13>Feb  5 17:32:18 192.0.2.99 tags: disk almost full",
        assume_year=2024,
    )
    assert record.timestamp == datetime(2024, 2, 5, 17, 32, 18, tzinfo=UTC)
    assert record.host == "192.0.2.99"
    assert record.app == "tags"
    assert record.message == "disk almost full"


def test_rfc3164_without_tag(parse_one):
    record = parse_one(
        "rfc3164",
        "<13>Feb  5 17:32:19 192.0.2.99 just a message with no tag",
        assume_year=2024,
    )
    assert record.app is None
    assert record.message == "just a message with no tag"


def test_rfc3164_missing_year(parse_one):
    with pytest.raises(ParseError) as excinfo:
        parse_one("rfc3164", "<34>Oct 11 22:14:15 host app: msg")
    assert excinfo.value.code == "missing_year"


def test_rfc3164_applies_default_timezone(parse_one):
    record = parse_one(
        "rfc3164",
        "<34>Oct 11 22:14:15 host app: msg",
        assume_year=2024,
        default_tz="America/New_York",
    )
    assert record.timestamp == datetime(2024, 10, 12, 2, 14, 15, tzinfo=UTC)


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("<34>1 2024-05-01T12:00:00Z host app - - - msg", "rfc5424"),
        ("<34>Oct 11 22:14:15 host app: msg", "rfc3164"),
        ('{"timestamp":"2024-05-01T12:00:00Z"}', "jsonl"),
        (
            '192.0.2.10 - - [01/May/2024:12:34:56 +0000] "GET / HTTP/1.1" 200 1',
            "access",
        ),
        ("plain text", None),
    ],
)
def test_detect_format(line, expected):
    assert detect_format(line) == expected


@pytest.mark.parametrize("structured", ["-", '[x@1 a="b"]'])
def test_rfc5424_bom_is_removed_after_the_framing_space(parse_one, structured):
    record = parse_one("rfc5424", f"<34>1 2024-01-02T03:04:05Z host app 1 ID {structured} \ufeffHello")
    assert record.message == "Hello"
