from __future__ import annotations

import json
import re

from support_engineer_toolkit.logs import IngestOptions, ingest_paths, record_json


def _serialize(path, *, options=None):
    result = ingest_paths([str(path)], options=options or IngestOptions(assume_year=2024, sort=True))
    return "".join(record_json(record) + "\n" for record in result.records).encode("utf-8")


def test_repeated_runs_are_byte_identical(fixtures):
    first = _serialize(fixtures / "mixed.log")
    second = _serialize(fixtures / "mixed.log")
    assert first == second
    assert first


def test_json_keys_are_sorted(fixtures):
    result = ingest_paths([str(fixtures / "app.jsonl")])
    for record in result.records:
        document = json.loads(record_json(record))
        assert list(document) == sorted(document)


def test_timestamps_have_fixed_width(fixtures):
    result = ingest_paths([str(fixtures / "mixed.log")], options=IngestOptions(assume_year=2024))
    for record in result.records:
        assert re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{6}Z", record.to_canonical()["timestamp"])


def test_sort_is_stable_for_equal_timestamps(ingest_text):
    payload = (
        '{"timestamp":"2024-05-01T12:00:00Z","message":"first"}\n'
        '{"timestamp":"2024-05-01T12:00:00Z","message":"second"}\n'
    )
    result = ingest_text(payload, sort=True)
    assert [record.message for record in result.records] == ["first", "second"]
    assert [record.sequence for record in result.records] == [0, 1]


def test_unicode_is_preserved_and_deterministic(ingest_text):
    payload = '{"timestamp":"2024-05-01T12:00:00Z","message":"café ✓"}\n'
    first = ingest_text(payload)
    second = ingest_text(payload)
    assert first.records[0].message == "café ✓"
    assert record_json(first.records[0]) == record_json(second.records[0])
    assert "café ✓" in record_json(first.records[0])


def test_non_finite_json_numbers_become_valid_json(ingest_text):
    result = ingest_text('{"timestamp":"2024-05-01T12:00:00Z","message":"x","value":NaN}\n')
    payload = record_json(result.records[0])
    assert '"NaN"' in payload
    json.loads(payload)


def test_gzip_and_plain_inputs_produce_identical_bytes(tmp_path, fixtures):
    import gzip

    plain = fixtures / "app.jsonl"
    compressed = tmp_path / "app.jsonl.gz"
    with gzip.open(compressed, "wb") as handle:
        handle.write(plain.read_bytes())
    options = IngestOptions(sort=True)
    assert _serialize(plain, options=options) == _serialize(compressed, options=options)
