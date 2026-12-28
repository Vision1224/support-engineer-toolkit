"""Performance regression tests for redaction on large adversarial lines."""

from __future__ import annotations

import time

import pytest

from support_engineer_toolkit.logs.redaction import redact_text

ONE_MIB = 1_048_576
_ADVERSARIAL = {
    "backslash-quote": '\\"' * (ONE_MIB // 2),
    "a-dash": "a-" * (ONE_MIB // 2),
    "a-colon": "a:" * (ONE_MIB // 2),
    "a-at": "a@" * (ONE_MIB // 2),
    "a-slash": "a/" * (ONE_MIB // 2),
    "letters": "a" * ONE_MIB,
    "base64": "QUJD" * (ONE_MIB // 4),
}


@pytest.mark.parametrize("label", sorted(_ADVERSARIAL))
def test_one_mib_adversarial_line_is_redacted_under_one_second(label):
    text = _ADVERSARIAL[label]
    assert len(text) == ONE_MIB
    start = time.perf_counter()
    redact_text(text)
    elapsed = time.perf_counter() - start
    assert elapsed < 1.0, f"{label} took {elapsed:.3f}s"
