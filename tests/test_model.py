from __future__ import annotations

from datetime import UTC, datetime, timedelta, timezone

import pytest

from support_engineer_toolkit.logs.model import SCHEMA_ID, LogRecord
from support_engineer_toolkit.logs.severity import (
    normalize_severity,
    severity_code,
    severity_from_http_status,
    severity_from_priority,
)


def _record(**overrides):
    defaults = {
        "timestamp": datetime(2024, 5, 1, 12, 0, tzinfo=UTC),
        "source_format": "jsonl",
        "message": "hello",
        "severity": "info",
    }
    defaults.update(overrides)
    return LogRecord(**defaults)


def test_naive_timestamp_is_rejected():
    with pytest.raises(ValueError):
        _record(timestamp=datetime(2024, 5, 1, 12, 0))


def test_invalid_severity_is_rejected():
    with pytest.raises(ValueError):
        _record(severity="loud")


def test_negative_pid_is_rejected():
    with pytest.raises(ValueError):
        _record(pid=-1)


def test_fields_are_read_only():
    record = _record(fields={"a": 1})
    with pytest.raises(TypeError):
        record.fields["a"] = 2


def test_timestamp_is_stored_in_utc():
    record = _record(timestamp=datetime(2024, 5, 1, 8, 0, tzinfo=timezone(timedelta(hours=-4))))
    assert record.timestamp == datetime(2024, 5, 1, 12, 0, tzinfo=UTC)


def test_canonical_payload_has_schema_and_code():
    payload = _record().to_canonical()
    assert payload["schema"] == SCHEMA_ID
    assert payload["severity_code"] == 6
    assert payload["timestamp"] == "2024-05-01T12:00:00.000000Z"


def test_identity_omits_provenance():
    first = _record(source_format="jsonl", sequence=3)
    second = _record(source_format="syslog-rfc5424", sequence=9)
    assert first.identity() == second.identity()


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("INFO", "info"),
        ("warn", "warning"),
        ("fatal", "critical"),
        ("trace", "debug"),
        ("notice", "notice"),
        ("7", "debug"),
        (7, "debug"),
        (0, "emergency"),
        ("unknown-level", "unknown"),
        (None, "unknown"),
        (True, "unknown"),
        (99, "unknown"),
    ],
)
def test_normalize_severity(value, expected):
    assert normalize_severity(value) == expected


def test_priority_severity_mapping():
    assert severity_from_priority(0) == "emergency"
    assert severity_from_priority(6) == "info"
    assert severity_from_priority(191) == "debug"
    with pytest.raises(ValueError):
        severity_from_priority(192)


@pytest.mark.parametrize(
    ("status", "expected"),
    [(100, "debug"), (204, "info"), (302, "notice"), (404, "warning"), (500, "error"), (600, "unknown")],
)
def test_http_status_severity(status, expected):
    assert severity_from_http_status(status) == expected


def test_severity_code_unknown_is_none():
    assert severity_code("info") == 6
    assert severity_code("unknown") is None
