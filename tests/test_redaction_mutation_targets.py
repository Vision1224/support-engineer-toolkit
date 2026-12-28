"""Targeted tests for redaction branches that mutation testing found weak."""

from __future__ import annotations

import pytest

from support_engineer_toolkit.logs.redaction import redact_text


@pytest.mark.parametrize(
    ("card", "redacted"),
    [
        ("4000000000006", True),  # 13 digits, valid Luhn
        ("4222222222222", True),
        ("4000000000000000006", True),  # 19 digits, valid Luhn
        ("400000000002", False),  # 12 digits, too short even though Luhn-valid
        ("40000000000000000002", False),  # 20 digits, too long
        ("4000000000007", False),  # 13 digits, invalid Luhn
        ("4000000000000000007", False),  # 19 digits, invalid Luhn
        ("4111111111111112", False),  # 16 digits, invalid Luhn
    ],
)
def test_card_length_and_luhn_boundaries(card, redacted):
    cleaned = redact_text(card)
    if redacted:
        assert cleaned == "[REDACTED:payment_card]"
    else:
        assert cleaned == card


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Basic YWJjOmRlZg==", "Basic [REDACTED:authorization]"),
        ("Basic YTpi", "Basic [REDACTED:authorization]"),
        ("Basic Om5vcGFzcw==", "Basic [REDACTED:authorization]"),
        ("Basic Zm9vYmFy", "Basic Zm9vYmFy"),
        ("Basic YQ==", "Basic YQ=="),
        ("Basic !!!", "Basic !!!"),
        ("Basic -p", "Basic -p"),
        ("Basic /health", "Basic /health"),
        ("Basic password_file", "Basic password_file"),
        (
            "Proxy-Authorization: Basic YWJjOmRlZg==",
            "Proxy-Authorization: Basic [REDACTED:authorization]",
        ),
        (
            "Proxy-Authorization: Basic Zm9vYmFy",
            "Proxy-Authorization: Basic [REDACTED:authorization]",
        ),
        (
            "Proxy-Authorization: Basic !!!",
            "Proxy-Authorization: Basic [REDACTED:authorization]",
        ),
    ],
)
def test_basic_auth_decoding_and_proxy_authorization(text, expected):
    assert redact_text(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "GET /reset?code=Zq7CodeValue HTTP/1.1",
            "GET /reset?code=[REDACTED:query_secret] HTTP/1.1",
        ),
        (
            "?code=Zq7CodeValue&next=1",
            "?code=[REDACTED:query_secret]&next=1",
        ),
        (
            "?code=Zq7CodeValue#fragment",
            "?code=[REDACTED:query_secret]#fragment",
        ),
        (
            "?code=Zq7CodeValue;next=1",
            "?code=[REDACTED:query_secret];next=1",
        ),
    ],
)
def test_code_query_value_stops_at_delimiters(text, expected):
    assert redact_text(text) == expected


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        (
            "password:\n  # keep\n  Zq7NextLine\nnext: keep\n",
            "password:\n  # keep\n  [REDACTED:secret]\nnext: keep\n",
        ),
        (
            "password: |\n  Zq7Block\n  second\nnext: keep\n",
            "password: [REDACTED:secret]\nnext: keep\n",
        ),
        (
            "password: &ref Zq7Anchor\nnext: keep\n",
            "password: &ref [REDACTED:secret]\nnext: keep\n",
        ),
        (
            (
                "env:\n"
                "  - name: DB_PASSWORD\n"
                "    value: Zq7Env\n"
                "  - name: READABLE\n"
                "    value: keep\n"
                "next: keep\n"
            ),
            (
                "env:\n"
                "  - name: DB_PASSWORD\n"
                "    value: [REDACTED:secret]\n"
                "  - name: READABLE\n"
                "    value: keep\n"
                "next: keep\n"
            ),
        ),
    ],
)
def test_yaml_helpers_preserve_the_rest_of_the_text(text, expected):
    assert redact_text(text) == expected
