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
        ("passwords:\n  secret123\n", "secret123", "passwords:"),
        ("- name: password\n  value:\n    secret123\n", "secret123", "name: password"),
        ("mysql -p first -p second", "first", "mysql -p"),
        ("mysql -p first -p second", "second", "mysql -p"),
    ],
)
def test_review_leak_forms_are_redacted(text, secret, kept):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert kept in cleaned
    assert "[REDACTED:" in cleaned


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("# password=MySecretPassword", "MySecretPassword"),
        ("  # alice@example.com", "alice@example.com"),
        ("\t# password=IndentedSecret", "IndentedSecret"),
    ],
)
def test_yaml_comments_still_redact_content(text, secret):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert cleaned.lstrip().startswith("#")
    assert "[REDACTED:" in cleaned


@pytest.mark.parametrize(
    "text",
    [
        "GET https://example.com:443/orders status=500 user=alice@example.com",
        "GET https://example.com:443 status=500 user=alice@example.com",
    ],
)
def test_url_port_does_not_capture_following_email_as_userinfo(text):
    cleaned = redact_text(text)
    expected_url = "https://example.com:443/orders" if "/orders" in text else "https://example.com:443"
    assert expected_url in cleaned
    assert "[REDACTED:credentials]" not in cleaned


def test_two_urls_with_userinfo_on_one_line_are_redacted():
    text = "fetch https://a:secretA@example.com/x and https://b:secretB@example.net/y"
    cleaned = redact_text(text)
    assert "secretA" not in cleaned
    assert "secretB" not in cleaned
    assert cleaned.count("[REDACTED:credentials]@") == 2


@pytest.mark.parametrize(
    "text",
    [
        "https://bob:1234 567@host/x",
        "https://bob:1234/abc@host/x",
    ],
)
def test_numeric_passwords_before_later_at_are_redacted(text):
    cleaned = redact_text(text)
    assert "bob:1234" not in cleaned
    assert "[REDACTED:credentials]@host/x" in cleaned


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


@pytest.mark.parametrize(
    ("text", "secrets"),
    [
        ("cards 4111111111111111 5555555555554444", ("4111111111111111", "5555555555554444")),
        ("ssn 123-45-6789 42", ("123-45-6789",)),
    ],
)
def test_adjacent_numeric_identifiers_are_redacted_individually(text, secrets):
    cleaned = redact_text(text)
    for secret in secrets:
        assert secret not in cleaned
    assert cleaned.count("[REDACTED:") == len(secrets)


def test_longest_same_start_grouped_card_candidate_is_redacted():
    assert redact_text("4111 1111 1111 1111 003") == "[REDACTED:payment_card]"
