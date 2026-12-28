"""Escaped JSON and unicode-escaped keys inside log strings."""

from __future__ import annotations

import pytest

from support_engineer_toolkit.logs.redaction import redact_text

_CASES = (
    (
        "single-escaped",
        r'{"msg":"body={\"password\":\"FakeJ7\"}"}',
        "FakeJ7",
    ),
    (
        "double-escaped",
        r'{"msg":"body={\\\"password\\\":\\\"FakeJ7\\\"}"}',
        "FakeJ7",
    ),
    (
        "unicode-key",
        r'{"pass\u0077ord":"FakeJ6"}',
        "FakeJ6",
    ),
    (
        "double-escaped-raw",
        '{"ts":"2024-01-01T00:00:00Z","msg":"body=\\"{\\\\\\\"password\\\\\\":\\\\\\"FakeJ8\\\\\\"}\\""}',
        "FakeJ8",
    ),
)


@pytest.mark.parametrize(("case_id", "text", "secret"), _CASES, ids=[c[0] for c in _CASES])
def test_escaped_json_secret_is_redacted(case_id, text, secret):
    cleaned = redact_text(text)
    assert secret not in cleaned, case_id
    assert redact_text(cleaned) == cleaned, case_id


@pytest.mark.parametrize(("case_id", "text", "secret"), _CASES, ids=[c[0] for c in _CASES])
def test_escaped_json_secret_is_redacted_without_breaking_json(case_id, text, secret):
    import json

    cleaned = redact_text(text)
    decoded = json.loads(cleaned)
    assert secret not in json.dumps(decoded, ensure_ascii=False), case_id
