from __future__ import annotations

import pytest

from support_engineer_toolkit.logs.redaction import (
    Redactor,
    is_sensitive_key,
    redact_text,
    redact_value,
)

GITHUB_TOKEN = "ghp_" + "a" * 36
GOOGLE_KEY = "AIza" + "A" * 35
PRIVATE_KEY = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "MIIEowIBAAKCAQEA0000000000000000000000000000000000000000\n"
    "-----END RSA PRIVATE KEY-----"
)


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "key AKIAIOSFODNN7EXAMPLE done",
            "key [REDACTED:aws_access_key_id] done",
        ),
        (f"token {GITHUB_TOKEN}", "token [REDACTED:github_token]"),
        ("slack xoxb-1234567890-abcdefghij", "slack [REDACTED:slack_token]"),
        (f"google {GOOGLE_KEY}", "google [REDACTED:google_api_key]"),
        (
            "jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJzeW50aGV0aWMifQ.c2lnbmF0dXJl",
            "jwt [REDACTED:jwt]",
        ),
        (
            "Authorization: Bearer abcdefghijkl",
            "Authorization: Bearer [REDACTED:bearer_token]",
        ),
        (
            "https://user:pass@example.com/path",
            "https://[REDACTED:credentials]@example.com/path",
        ),
        ("password=hunter2", "password=[REDACTED:secret]"),
        ("?token=abc123&x=1", "?token=[REDACTED:query_secret]&x=1"),
        ("mail alice@example.com", "mail [REDACTED:email]"),
        ("ssn 123-45-6789", "ssn [REDACTED:ssn]"),
        ("card 4111 1111 1111 1111", "card [REDACTED:payment_card]"),
        (PRIVATE_KEY, "[REDACTED:private_key]"),
    ],
)
def test_known_secret_types_are_redacted(text, expected):
    assert redact_text(text) == expected


def test_invalid_card_number_is_not_redacted():
    assert redact_text("card 4111 1111 1111 1112") == "card 4111 1111 1111 1112"


def test_card_scan_uses_only_ascii_digits():
    value = "411111111111111¹"
    assert redact_text(value) == value


@pytest.mark.parametrize(
    "text",
    ("8080 200 8080 8080 8080", "8080 8080 8080 200"),
)
def test_irregular_digit_groups_are_not_a_card(text):
    assert redact_text(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "key AKIAIOSFODNN7EXAMPLE",
        f"token {GITHUB_TOKEN}",
        "password=hunter2",
        "mail alice@example.com",
        "card 4111 1111 1111 1111",
        "https://user:pass@example.com/path",
        "?token=abc123",
        PRIVATE_KEY,
    ],
)
def test_redaction_is_idempotent(text):
    once = redact_text(text)
    assert redact_text(once) == once


def test_safe_operational_text_is_unchanged():
    text = (
        "2024-05-01T12:34:56Z host 192.0.2.1 cidr 10.0.0.0/24 "
        "version 1.2.3 uuid 123e4567-e89b-12d3-a456-426614174000"
    )
    assert redact_text(text) == text


def test_indented_hash_line_in_sensitive_yaml_block_is_redacted():
    text = "password: |\n  # secretvalue123\n  more\n# ordinary comment\n"

    cleaned = redact_text(text)

    assert "secretvalue123" not in cleaned
    assert "# ordinary comment" in cleaned


def test_nested_sensitive_keys_are_replaced_wholesale():
    cleaned = redact_value(
        {
            "password": "hunter2",
            "user": {"api_key": "sk_live_synthetic", "email": "alice@example.com"},
            "count": 3,
        }
    )
    assert cleaned == {
        "password": "[REDACTED:secret]",
        "user": {"api_key": "[REDACTED:secret]", "email": "[REDACTED:email]"},
        "count": 3,
    }


def test_mapping_keys_are_content_redacted_without_losing_collisions():
    cleaned = redact_value(
        {
            "users": {
                "alice@example.com": {"count": 1},
                "bob@example.com": {"count": 2},
                "token": "keep-secret-redacted-by-original-key",
            }
        }
    )
    users = cleaned["users"]
    assert len(users) == 3
    assert users["[REDACTED:email]"] == {"count": 1}
    assert users["[REDACTED:email] [2]"] == {"count": 2}
    assert users["token"] == "[REDACTED:secret]"


@pytest.mark.parametrize(
    ("key", "expected"),
    [
        ("password", True),
        ("db_password", True),
        ("github_token", True),
        ("api-key", True),
        ("token_count", False),
        ("username", False),
        ("host", False),
    ],
)
def test_sensitive_key_detection(key, expected):
    assert is_sensitive_key(key) is expected


def test_non_finite_floats_become_deterministic_strings():
    cleaned = redact_value({"nan": float("nan"), "pos": float("inf"), "neg": float("-inf")})
    assert cleaned == {"nan": "NaN", "pos": "Infinity", "neg": "-Infinity"}


def test_recursion_depth_is_bounded():
    nested: object = "value"
    for _ in range(40):
        nested = {"level": nested}
    cleaned = redact_value(nested)
    text = repr(cleaned)
    assert "[TRUNCATED:depth]" in text


def test_redactor_facade():
    redactor = Redactor()
    assert redactor.text("password=x") == "password=[REDACTED:secret]"
    assert redactor.mapping({"token": "x"}) == {"token": "[REDACTED:secret]"}
