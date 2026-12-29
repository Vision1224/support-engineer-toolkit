from __future__ import annotations

from support_engineer_toolkit.logs.limits import (
    TRUNCATION_MARKER,
    Limits,
    limit_fields,
    truncate_text,
)


def test_truncate_text_exact_limit_returns_text():
    limit = 5
    text = "a" * limit
    assert truncate_text(text, limit) == text


def test_truncate_text_one_over_limit_truncates():
    limit = 5
    text = "a" * (limit + 1)
    result = truncate_text(text, limit)
    assert len(result) == limit


def test_truncate_text_limit_zero_returns_empty():
    assert truncate_text("abc", 0) == ""


def test_truncate_text_limit_negative_returns_empty():
    assert truncate_text("abc", -1) == ""


def test_truncate_text_limit_one_returns_marker_prefix():
    assert truncate_text("abc", 1) == TRUNCATION_MARKER[:1]


def test_truncate_text_limit_equals_marker_length():
    m = len(TRUNCATION_MARKER)
    assert truncate_text("a" * (m + 10), m) == TRUNCATION_MARKER


def test_truncate_text_limit_one_over_marker_length():
    m = len(TRUNCATION_MARKER)
    result = truncate_text("a" * (m + 10), m + 1)
    assert len(result) == m + 1
    assert result.endswith(TRUNCATION_MARKER)


def test_limit_fields_exact_max_fields_no_drop():
    fields = {f"k{i}": i for i in range(3)}
    kept, dropped = limit_fields(fields, 3)
    assert kept == fields
    assert dropped == 0


def test_limit_fields_one_over_max_fields_drops_one():
    fields = {f"k{i}": i for i in range(4)}
    kept, dropped = limit_fields(fields, 3)
    assert len(kept) == 3
    assert dropped == 1


def test_limit_fields_zero_max_fields_drops_all():
    fields = {"a": 1, "b": 2}
    kept, dropped = limit_fields(fields, 0)
    assert kept == {}
    assert dropped == 2


def test_limits_positive_exact_one_allowed():
    for name in ("max_line_bytes", "max_diagnostics", "max_message_chars", "max_field_chars", "max_fields"):
        L = Limits(**{name: 1})
        assert getattr(L, name) == 1


def test_limits_positive_zero_rejected():
    for name in ("max_line_bytes", "max_diagnostics", "max_message_chars", "max_field_chars", "max_fields"):
        with __import__("pytest").raises(ValueError):
            Limits(**{name: 0})


def test_limits_max_records_zero_allowed():
    L = Limits(max_records=0)
    assert L.max_records == 0


def test_limits_max_records_negative_one_rejected():
    with __import__("pytest").raises(ValueError):
        Limits(max_records=-1)


def test_limits_max_records_one_allowed():
    L = Limits(max_records=1)
    assert L.max_records == 1


def test_limits_negative_rejected():
    for name in ("max_line_bytes", "max_diagnostics", "max_message_chars", "max_field_chars", "max_fields"):
        with __import__("pytest").raises(ValueError):
            Limits(**{name: -1})


def test_truncate_text_shorter_than_limit_returns_unchanged():
    assert truncate_text("ab", 5) == "ab"


def test_limit_fields_fewer_than_max_keeps_all():
    fields = {"a": 1, "b": 2}
    kept, dropped = limit_fields(fields, 3)
    assert kept == fields
    assert dropped == 0


def test_truncate_text_boundary_len_equals_limit():
    assert truncate_text("abcde", 5) == "abcde"


def test_truncate_text_boundary_limit_equals_marker_length():
    m = len(TRUNCATION_MARKER)
    text = "x" * (m + 1)
    # limit == marker length: returns marker prefix of length m
    assert truncate_text(text, m) == TRUNCATION_MARKER


def test_limit_fields_boundary_len_equals_max():
    fields = {"a": 1, "b": 2}
    kept, dropped = limit_fields(fields, 2)
    assert kept == fields
    assert dropped == 0
