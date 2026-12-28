"""Performance regression tests for redaction on large adversarial lines."""

from __future__ import annotations

import time

import pytest

from support_engineer_toolkit.logs.redaction import (
    _redact_password_flags,
    redact_text,
    redact_value,
)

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


def test_one_mib_repeated_email_addresses_are_redacted_under_one_second():
    address = "user@example.com "
    text = address * (ONE_MIB // len(address))
    start = time.perf_counter()
    cleaned = redact_text(text)
    elapsed = time.perf_counter() - start
    assert "user@example.com" not in cleaned
    assert elapsed < 1.0, f"repeated addresses took {elapsed:.3f}s"


def test_repeated_password_flags_are_redacted_under_one_second():
    flag = "mysql --password=secret "
    text = flag * 16_000
    start = time.perf_counter()
    cleaned = _redact_password_flags(text)
    elapsed = time.perf_counter() - start
    assert cleaned == flag.replace("secret", "[REDACTED:command_password]") * 16_000
    assert elapsed < 1.0, f"repeated password flags took {elapsed:.3f}s"


def test_colliding_redacted_mapping_keys_are_processed_under_five_seconds():
    value = {f"user{index}@example.com": index for index in range(16_000)}
    start = time.perf_counter()
    cleaned = redact_value(value)
    elapsed = time.perf_counter() - start
    assert len(cleaned) == len(value)
    assert cleaned["[REDACTED:email]"] == 0
    assert cleaned["[REDACTED:email] [16000]"] == 15_999
    assert elapsed < 5.0, f"colliding email keys took {elapsed:.3f}s"
