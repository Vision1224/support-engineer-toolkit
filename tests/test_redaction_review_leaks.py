"""Regression tests for the second review: environment names and nested forms."""

from __future__ import annotations

import pytest

from support_engineer_toolkit.logs.redaction import redact_text, redact_value


@pytest.mark.parametrize(
    ("text", "secret", "kept"),
    [
        ("SMTP_PASS=Zq7SmtpPass", "Zq7SmtpPass", "SMTP_PASS="),
        ("db_pass=Zq7DbPass", "Zq7DbPass", "db_pass="),
        ("DB_PASSPHRASE=Zq7Passphrase", "Zq7Passphrase", "DB_PASSPHRASE="),
        ("AWS_CREDENTIALS=Zq7Credentials", "Zq7Credentials", "AWS_CREDENTIALS="),
        ("BASIC_AUTH=Zq7BasicAuth", "Zq7BasicAuth", "BASIC_AUTH="),
        (
            '[{"name":"DB_PASSWORD","value":"Zq7JsonListValue"}]',
            "Zq7JsonListValue",
            '"name":"DB_PASSWORD"',
        ),
        (
            '{"name":"DB_PASSWORD","value":"Zq7JsonObjectValue"}',
            "Zq7JsonObjectValue",
            '"name":"DB_PASSWORD"',
        ),
        (
            "env:\n  - name: DB_PASSWORD\n    value: Zq7YamlEnvValue\n",
            "Zq7YamlEnvValue",
            "name: DB_PASSWORD",
        ),
        (
            "DB_PASSWORD=Zq7BeforeAmp&after=Zq7AfterAmp",
            "Zq7AfterAmp",
            "DB_PASSWORD=",
        ),
        (
            "DB_PASSWORD=Zq7BeforeSemi;after=Zq7AfterSemi",
            "Zq7AfterSemi",
            "DB_PASSWORD=",
        ),
        (
            "GET /reset?user[password]=Zq7BracketValue HTTP/1.1",
            "Zq7BracketValue",
            "user[password]=",
        ),
        (
            "GET /reset?user[profile][password]=Zq7NestedBracketValue HTTP/1.1",
            "Zq7NestedBracketValue",
            "user[profile][password]=",
        ),
        (
            "password: &ref Zq7AnchorValue",
            "Zq7AnchorValue",
            "&ref",
        ),
        (
            'password: &ref "Zq7QuotedAnchorValue"',
            "Zq7QuotedAnchorValue",
            "&ref",
        ),
        (
            "password:\n  # keep this comment\n  Zq7CommentValue\n",
            "Zq7CommentValue",
            "# keep this comment",
        ),
    ],
)
def test_review_leak_forms_are_redacted(text, secret, kept):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert kept in cleaned
    assert "[REDACTED:" in cleaned


def test_named_value_json_list_value_is_redacted_in_structured_data():
    cleaned = redact_value([{"name": "DB_PASSWORD", "value": "Zq7StructuredValue"}])
    assert "Zq7StructuredValue" not in str(cleaned)
    assert cleaned[0]["name"] == "DB_PASSWORD"
    assert cleaned[0]["value"] == "[REDACTED:secret]"


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('[example@1 SMTP_PASS="Zq7Structured"]', "Zq7Structured"),
        ('{"env":{"SMTP_PASS":"Zq7NestedJson"}}', "Zq7NestedJson"),
        ("agent SMTP_PASS=Zq7UserAgent", "Zq7UserAgent"),
        ("SMTP_PASS:Zq7RemoteUser", "Zq7RemoteUser"),
        (
            '{"env":[{"name":"SMTP_PASS","value":"Zq7NestedNamedValue"}]}',
            "Zq7NestedNamedValue",
        ),
    ],
)
def test_new_env_names_do_not_leak_from_other_fields(text, secret):
    assert secret not in redact_text(text)


def test_new_env_names_do_not_leak_from_nested_structured_data():
    cleaned = redact_value({"env": {"SMTP_PASS": "Zq7StructuredNested"}})
    assert "Zq7StructuredNested" not in str(cleaned)
    assert cleaned == {"env": {"SMTP_PASS": "[REDACTED:secret]"}}
