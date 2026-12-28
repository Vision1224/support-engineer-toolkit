from __future__ import annotations

from collections import Counter

from support_engineer_toolkit.logs import IngestOptions, ingest_paths


def _identity(path, *, assume_year=2024):
    result = ingest_paths([str(path)], options=IngestOptions(assume_year=assume_year))
    assert len(result.records) == 1
    return result.records[0].identity()


def test_same_event_in_three_formats_is_identical(fixtures):
    identities = [
        _identity(fixtures / "interop" / "event.rfc5424.log"),
        _identity(fixtures / "interop" / "event.jsonl.log"),
        _identity(fixtures / "interop" / "event.rfc3164.log"),
    ]
    assert identities[0] == identities[1] == identities[2]
    assert identities[0] == {
        "timestamp": "2024-05-01T12:34:56.000000Z",
        "severity": "info",
        "host": "api-01",
        "app": "payments",
        "pid": 4242,
        "message": "charge accepted for order 1234",
    }


def test_access_common_and_combined_are_identical(fixtures):
    combined = _identity(fixtures / "interop" / "access.combined.log")
    common = _identity(fixtures / "interop" / "access.common.log")
    assert combined == common
    assert combined["timestamp"] == "2024-05-01T12:34:56.000000Z"
    assert combined["message"] == "GET /v1/orders/1234 HTTP/1.1"


def test_mixed_file_auto_detects_every_format(fixtures):
    result = ingest_paths(
        [str(fixtures / "mixed.log")],
        options=IngestOptions(assume_year=2024, sort=True),
    )
    assert result.stats.records == 9
    assert result.stats.malformed == 4
    formats = Counter(record.source_format for record in result.records)
    assert formats == {
        "syslog-rfc5424": 2,
        "syslog-rfc3164": 2,
        "jsonl": 3,
        "access-combined": 1,
        "access-common": 1,
    }
    timestamps = [record.timestamp for record in result.records]
    assert timestamps == sorted(timestamps)


def test_syslog_alias_only_accepts_syslog(fixtures):
    result = ingest_paths(
        [str(fixtures / "mixed.log")],
        options=IngestOptions(format="syslog", assume_year=2024),
    )
    assert all(record.source_format.startswith("syslog-") for record in result.records)
    assert result.stats.records == 4
    assert result.diagnostics.counts()["unknown_format"] == 8


def test_multiple_paths_merge_chronologically(fixtures):
    result = ingest_paths(
        [str(fixtures / "access_common.log"), str(fixtures / "app.jsonl")],
        options=IngestOptions(sort=True),
    )
    timestamps = [record.timestamp for record in result.records]
    assert timestamps == sorted(timestamps)
    assert result.stats.records == 6
