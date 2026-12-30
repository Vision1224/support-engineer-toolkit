from __future__ import annotations

import pytest
from timing import best

from support_engineer_toolkit.logs.diagnostics import DiagnosticSink
from support_engineer_toolkit.logs.limits import (
    TRUNCATION_MARKER,
    Limits,
    limit_fields,
    truncate_text,
)
from support_engineer_toolkit.logs.pipeline import _truncate_value


def test_truncate_text_is_bounded_and_stable():
    assert truncate_text("short", 10) == "short"
    bounded = truncate_text("a" * 100, 20)
    assert len(bounded) == 20
    assert bounded.endswith(TRUNCATION_MARKER)
    assert truncate_text("a" * 100, 20) == bounded


def test_limit_fields_returns_dropped_count():
    kept, dropped = limit_fields({"a": 1, "b": 2, "c": 3}, 2)
    assert kept == {"a": 1, "b": 2}
    assert dropped == 1
    kept, dropped = limit_fields({"a": 1}, 2)
    assert kept == {"a": 1}
    assert dropped == 0


@pytest.mark.parametrize(
    "kwargs",
    [
        {"max_line_bytes": 0},
        {"max_diagnostics": 0},
        {"max_message_chars": 0},
        {"max_field_chars": 0},
        {"max_fields": 0},
        {"max_records": -1},
    ],
)
def test_invalid_limits_are_rejected(kwargs):
    with pytest.raises(ValueError):
        Limits(**kwargs)


def test_message_truncation(ingest_text):
    result = ingest_text(
        '{"timestamp":"2024-05-01T12:00:00Z","message":"' + "x" * 100 + '"}\n',
        limits=Limits(max_message_chars=20),
    )
    message = result.records[0].message
    assert len(message) == 20
    assert message.endswith(TRUNCATION_MARKER)


def test_nested_field_truncation(ingest_text):
    result = ingest_text(
        '{"timestamp":"2024-05-01T12:00:00Z","message":"x","a":"'
        + "y" * 100
        + '","b":{"c":"'
        + "z" * 100
        + '"}}\n',
        limits=Limits(max_field_chars=20),
    )
    fields = dict(result.records[0].fields)
    assert len(fields["a"]) == 20
    assert len(fields["b"]["c"]) == 20


def test_truncated_field_key_collisions_are_disambiguated_recursively(ingest_text):
    result = ingest_text(
        '{"timestamp":"2024-05-01T12:00:00Z","message":"x",'
        '"abcdefgh1":1,"abcdefgh2":2,'
        '"nested":{"abcdefgh1":3,"abcdefgh2":4}}\n',
        limits=Limits(max_field_chars=8),
    )
    fields = dict(result.records[0].fields)
    assert len(fields) == 3
    assert sorted(value for key, value in fields.items() if key != "nested") == [1, 2]
    assert all(len(key) <= 8 for key in fields)
    nested = fields["nested"]
    assert sorted(nested.values()) == [3, 4]
    assert len(nested) == 2
    assert all(len(key) <= 8 for key in nested)


def test_one_character_key_limit_uses_ordinal_fallback_recursively():
    fields = {f"key{index}": index for index in range(12)}
    fields["nested"] = {f"key{index}": index for index in range(12)}
    sink = DiagnosticSink(100)
    bounded = _truncate_value(fields, 1, sink=sink)
    nested = next(value for value in bounded.values() if isinstance(value, dict))
    actual = {key: value for key, value in bounded.items() if not isinstance(value, dict)}
    assert sorted(actual.values()) == list(range(12))
    assert sorted(nested.values()) == list(range(12))
    assert len(actual) == len(nested) == 12
    assert sink.counts()["field_key_disambiguation_fallback"] > 0


def test_field_count_truncation_emits_diagnostic(ingest_text):
    result = ingest_text(
        '{"timestamp":"2024-05-01T12:00:00Z","message":"x",'
        '"a":1,"b":2,"c":3,"d":4,"e":5}\n',
        limits=Limits(max_fields=2),
    )
    assert list(result.records[0].fields) == ["a", "b"]
    assert result.diagnostics.counts() == {"fields_truncated": 1}
    assert "dropped 3" in result.diagnostics.items[0].detail


def test_many_small_objects_are_bounded_quickly():
    """The ordinal fallback counter must not be built for every dictionary."""
    record = {"items": [{} for _ in range(50_000)]}
    bounded = _truncate_value(record, Limits().max_field_chars)
    elapsed = best(lambda: _truncate_value(record, Limits().max_field_chars), limit=1.0)
    assert bounded == record
    assert elapsed < 1.0, f"50,000 empty objects took {elapsed:.3f}s"
