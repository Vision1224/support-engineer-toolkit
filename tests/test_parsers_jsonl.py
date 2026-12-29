from __future__ import annotations

from datetime import UTC, datetime

import pytest

from support_engineer_toolkit.logs.parsers import ParseError


def test_jsonl_basic(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","level":"INFO","message":"started",'
        '"service":"api","host":"api-01","pid":"123"}',
    )
    assert record.timestamp == datetime(2024, 5, 1, 12, 0, tzinfo=UTC)
    assert record.severity == "info"
    assert record.host == "api-01"
    assert record.app == "api"
    assert record.pid == 123
    assert record.message == "started"
    assert record.fields == {}


def test_jsonl_literal_dotted_keys(parse_one):
    record = parse_one(
        "jsonl",
        '{"@timestamp":"2024-05-01T12:00:03Z","log.level":"debug",'
        '"service.name":"search","host.name":"search-01","process.pid":4321,'
        '"event.id":"evt-9","message":"cache warm"}',
    )
    assert record.severity == "debug"
    assert record.app == "search"
    assert record.host == "search-01"
    assert record.pid == 4321
    assert record.message_id == "evt-9"
    assert record.fields == {}


def test_jsonl_nested_ecs_keys(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","log":{"level":"warning"},'
        '"service":{"name":"billing"},"host":{"name":"api-02"},'
        '"process":{"pid":3333},"message":"retry"}',
    )
    assert record.severity == "warning"
    assert record.app == "billing"
    assert record.host == "api-02"
    assert record.pid == 3333
    assert record.fields == {}


def test_jsonl_epoch_milliseconds(parse_one):
    record = parse_one("jsonl", '{"ts":1714564802000,"severity":3,"message":"disk error"}')
    assert record.timestamp == datetime(2024, 5, 1, 12, 0, 2, tzinfo=UTC)
    assert record.severity == "error"


def test_jsonl_naive_timestamp_uses_default_zone(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-01-15T12:00:00","message":"x"}',
        default_tz="America/New_York",
    )
    assert record.timestamp == datetime(2024, 1, 15, 17, 0, tzinfo=UTC)


def test_jsonl_message_aliases(parse_one):
    record = parse_one("jsonl", '{"time":"2024-05-01T12:00:00Z","msg":"short"}')
    assert record.message == "short"
    assert record.severity == "unknown"


def test_jsonl_missing_message_is_allowed(parse_one):
    record = parse_one("jsonl", '{"timestamp":"2024-05-01T12:00:00Z","level":"info"}')
    assert record.message == ""


def test_jsonl_non_string_message_is_preserved_as_field(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","message":{"code":42}}',
    )
    assert record.message == ""
    assert record.fields["message"] == {"code": 42}


@pytest.mark.parametrize(
    ("line", "code"),
    [
        ("not json", "unparseable_json"),
        ("[1,2,3]", "unparseable_json"),
        ('{"level":"info"}', "missing_timestamp"),
        ('{"timestamp":"bad","message":"x"}', "invalid_timestamp"),
        ('{"timestamp":{},"message":"x"}', "invalid_timestamp"),
    ],
)
def test_jsonl_malformed_records(parse_one, line, code):
    with pytest.raises(ParseError) as excinfo:
        parse_one("jsonl", line)
    assert excinfo.value.code == code


def test_jsonl_extra_fields_are_retained(parse_one):
    record = parse_one(
        "jsonl",
        '{"timestamp":"2024-05-01T12:00:00Z","message":"x","http":{"status_code":503},'
        '"request_id":"req-1"}',
    )
    assert record.fields == {"http": {"status_code": 503}, "request_id": "req-1"}
