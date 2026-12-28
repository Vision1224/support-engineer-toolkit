"""Regression tests for JSON-in-message, YAML blocks, auth headers, and keys."""

from __future__ import annotations

import json

import pytest

from support_engineer_toolkit.logs.redaction import redact_text


def test_nested_yaml_password_is_redacted():
    text = "db:\n  password: Zq7NestedYaml\n"
    cleaned = redact_text(text)
    assert "Zq7NestedYaml" not in cleaned
    assert "password: [REDACTED:secret]" in cleaned


def test_yaml_password_value_on_next_indented_line_is_redacted():
    text = "password:\n  Zq7NextLineYaml\n"
    cleaned = redact_text(text)
    assert "Zq7NextLineYaml" not in cleaned
    assert cleaned == "password:\n  [REDACTED:secret]\n"
    assert redact_text(cleaned) == cleaned


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("password:\n  Zq7Actual:Password\n", "Zq7Actual:Password"),
        ("password:\n  \"Zq7Quoted: ActualPassword\"\n", "Zq7Quoted: ActualPassword"),
        ("passwords:\n  Zq7List:Password\n", "Zq7List:Password"),
        (
            "- name: DB_PASSWORD\n  value:\n    Zq7Env:Password\n",
            "Zq7Env:Password",
        ),
        (
            '- name: DB_PASSWORD\n  value: "Zq7Env: ActualPassword"\n',
            "Zq7Env: ActualPassword",
        ),
    ],
)
def test_yaml_secret_values_with_colons_are_redacted(text, secret):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert "[REDACTED:secret]" in cleaned


def test_aws_style_secret_without_equals_is_redacted():
    secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYFAKEKEY0001"
    text = f"secret {secret} used"
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert "used" in cleaned
    assert "[REDACTED:aws_secret_access_key]" in cleaned


@pytest.mark.parametrize("status", ["closed", "expired", "none"])
def test_session_status_words_and_following_key_stay_readable(status):
    text = f"session={status} key=disk1"
    assert redact_text(text) == text


def test_session_secret_stops_at_next_key():
    cleaned = redact_text("session=Zq7SessionSecret key=disk1")
    assert "Zq7SessionSecret" not in cleaned
    assert cleaned == "session=[REDACTED:secret] key=disk1"


def test_json_text_in_message_redacts_sensitive_keys_but_keeps_other_fields():
    text = '{"user":"a","password":"Zq7JsonPassword","token_count":3,"code":200}'
    cleaned = redact_text(text)
    assert "Zq7JsonPassword" not in cleaned
    assert '"user":"a"' in cleaned
    assert '"password":"[REDACTED:secret]"' in cleaned
    assert '"token_count":3' in cleaned
    assert '"code":200' in cleaned


def test_json_text_in_message_redacts_snake_and_camel_keys():
    for text, secret in [
        ('{"db_password": "Zq7DbPassword"}', "Zq7DbPassword"),
        ('{"clientSecret": "Zq7ClientSecret"}', "Zq7ClientSecret"),
        ('{"private_key_id": "Zq7PrivateKeyId"}', "Zq7PrivateKeyId"),
    ]:
        cleaned = redact_text(text)
        assert secret not in cleaned
        assert "[REDACTED:" in cleaned
        assert text.split(":")[0] in cleaned


def test_json_message_string_through_ingest_is_redacted(ingest_text):
    payload = json.dumps(
        {
            "timestamp": "2024-05-01T12:00:00Z",
            "message": '{"user":"a","password":"Zq7JsonMessagePassword"}',
        }
    )
    result = ingest_text(payload)
    record = result.records[0]
    blob = json.dumps({"message": record.message, "fields": record.fields}, default=str)
    assert "Zq7JsonMessagePassword" not in blob
    assert '"user":"a"' in record.message


def test_escaped_json_text_is_redacted():
    text = '{\\"user\\":\\"a\\",\\"password\\":\\"Zq7EscapedJson\\"}'
    cleaned = redact_text(text)
    assert "Zq7EscapedJson" not in cleaned
    assert '\\"user\\":\\"a\\"' in cleaned


def test_json_text_with_escaped_quote_is_fully_redacted():
    text = '{"password":"Zq7Before\\"Zq7After"}'
    cleaned = redact_text(text)
    assert "Zq7Before" not in cleaned
    assert "Zq7After" not in cleaned
    assert cleaned == '{"password":"[REDACTED:secret]"}'


def test_json_false_positives_stay_readable():
    text = '{"user":"a","code":200,"key":"value","token_count":3,"password":false}'
    assert redact_text(text) == text


def test_yaml_camel_secret_key_is_redacted():
    cleaned = redact_text("secretKey: Zq7SecretKey")
    assert "Zq7SecretKey" not in cleaned
    assert "secretKey:" in cleaned
    assert "[REDACTED:" in cleaned


def test_yaml_block_scalars_are_redacted_and_following_yaml_survives():
    for indicator in ("|", ">", "|-", ">+"):
        text = f"password: {indicator}\n  Zq7BlockPassword\n  second secret line\nnext: ok\n"
        cleaned = redact_text(text)
        assert "Zq7BlockPassword" not in cleaned
        assert "second secret line" not in cleaned
        assert "password:" in cleaned
        assert "next: ok" in cleaned


def test_yaml_secret_data_block_scalar_is_redacted():
    text = (
        "kind: Secret\n"
        "data:\n"
        "  config: |\n"
        "    Zq7SecretBlockValue\n"
        "next: ok\n"
    )
    cleaned = redact_text(text)
    assert "Zq7SecretBlockValue" not in cleaned
    assert "kind: Secret" in cleaned
    assert "config:" in cleaned
    assert "next: ok" in cleaned


def test_yaml_non_secret_block_scalar_stays_readable():
    text = "note: |\n  readable text\n"
    assert redact_text(text) == text


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ('"database password": leakQuotedSpace', "leakQuotedSpace"),
        ("'api key': leakQuotedKey", "leakQuotedKey"),
        ("password: !vault |\n  taggedBlockSecret\n", "taggedBlockSecret"),
        ("password: &pw >-\n  anchoredBlockSecret\n", "anchoredBlockSecret"),
        (
            "- name: DB_PASSWORD\n  value: !secret |\n    envBlockSecret\n",
            "envBlockSecret",
        ),
        ("{password: flowSecret, keep: readable}", "flowSecret"),
        ("{database password: flowSpaceKeySecret, keep: readable}", "flowSpaceKeySecret"),
        ('[{name: DB_PASSWORD, value: "flowNamedSecret"}]', "flowNamedSecret"),
        ('[{value: "reverseFlowSecret", name: DB_PASSWORD}]', "reverseFlowSecret"),
        ("password:\n  quotedAcrossRecords", "quotedAcrossRecords"),
    ],
)
def test_adversarial_yaml_sensitive_values_are_redacted(text, secret):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert "[REDACTED:secret]" in cleaned


def test_yaml_pending_secret_state_crosses_record_calls():
    from support_engineer_toolkit.logs.redaction import RedactionState

    state = RedactionState()
    first = redact_text("password:\n", state=state)
    second = redact_text("  splitRecordSecret\n", state=state)
    assert "splitRecordSecret" not in first + second


def test_authorization_token_scheme_is_redacted():
    cleaned = redact_text("Authorization: Token Zq7AuthorizationToken")
    assert "Zq7AuthorizationToken" not in cleaned
    assert "Authorization: Token" in cleaned
    assert "[REDACTED:authorization]" in cleaned


def test_standalone_basic_credential_is_redacted():
    for text in (
        "curl -H 'Basic dXNlcjpwYXNzd29yZA=='",
        'curl -H "Basic dXNlcjpwYXNzd29yZA=="',
    ):
        cleaned = redact_text(text)
        assert "dXNlcjpwYXNzd29yZA==" not in cleaned
        assert "Basic" in cleaned
        assert "[REDACTED:authorization]" in cleaned


def test_short_non_numeric_reset_code_is_redacted():
    cleaned = redact_text("GET /reset?code=abc123 HTTP/1.1")
    assert "abc123" not in cleaned
    assert "/reset?code=[REDACTED:query_secret]" in cleaned
    assert redact_text("?code=200") == "?code=200"


def test_environment_assignment_with_spaces_is_fully_redacted():
    for text in (
        "DB_PASSWORD=my secret value",
        "export DB_PASSWORD=my secret value",
    ):
        cleaned = redact_text(text)
        assert "my secret value" not in cleaned
        assert "DB_PASSWORD=" in cleaned
        assert "[REDACTED:secret]" in cleaned


def test_short_basic_credential_is_redacted():
    cleaned = redact_text("Basic YTpi")
    assert "YTpi" not in cleaned
    assert "[REDACTED:authorization]" in cleaned


def test_basic_prose_and_non_credential_base64_stay_readable():
    for text in ("basic authentication is required", "basic setup", "Basic Zm9vYmFy"):
        assert redact_text(text) == text


def test_azure_account_key_in_connection_string_is_redacted():
    text = (
        "DefaultEndpointsProtocol=https;AccountName=acct;"
        "AccountKey=Zq7AzureAccountKeyValue;EndpointSuffix=core.windows.net"
    )
    cleaned = redact_text(text)
    assert "Zq7AzureAccountKeyValue" not in cleaned
    assert "AccountKey=" in cleaned
    assert ";EndpointSuffix=core.windows.net" in cleaned


def test_adonet_password_with_spaces_stops_at_semicolon():
    text = "Server=db;Password=Zq7AdoPassword WithSpacesHere;Encrypt=true"
    cleaned = redact_text(text)
    assert "Zq7AdoPassword" not in cleaned
    assert "WithSpacesHere" not in cleaned
    assert "Server=db" in cleaned
    assert ";Encrypt=true" in cleaned


def test_aws_secret_after_word_secret_is_redacted():
    secret = "Zq7" + ("A" * 37)
    cleaned = redact_text(f"secret {secret}")
    assert secret not in cleaned
    assert "secret " in cleaned
    assert "[REDACTED:" in cleaned


def test_truncated_private_key_header_is_redacted_to_end():
    text = "-----BEGIN RSA PRIVATE KEY-----\nZq7TruncatedPrivateKey\n"
    cleaned = redact_text(text)
    assert "Zq7TruncatedPrivateKey" not in cleaned
    assert "[REDACTED:private_key]" in cleaned


def test_pgp_private_key_block_is_redacted():
    text = (
        "-----BEGIN PGP PRIVATE KEY BLOCK-----\n"
        "Zq7PgpPrivateKey\n"
        "-----END PGP PRIVATE KEY BLOCK-----\n"
        "trailing text\n"
    )
    cleaned = redact_text(text)
    assert "Zq7PgpPrivateKey" not in cleaned
    assert "[REDACTED:private_key]" in cleaned
    assert "trailing text" in cleaned


def test_truncated_pgp_private_key_header_is_redacted():
    text = "-----BEGIN PGP PRIVATE KEY BLOCK-----\nZq7TruncatedPgpKey\n"
    cleaned = redact_text(text)
    assert "Zq7TruncatedPgpKey" not in cleaned
    assert "[REDACTED:private_key]" in cleaned


@pytest.mark.parametrize(
    "text",
    [
        '{"user":"a","password":"Zq7JsonPassword"}',
        "secretKey: Zq7SecretKey",
        "password: |\n  Zq7BlockPassword\nnext: ok\n",
        "Authorization: Token Zq7AuthorizationToken",
        "curl -H 'Basic dXNlcjpwYXNzd29yZA=='",
        "AccountKey=Zq7AccountKey;EndpointSuffix=core.windows.net",
        "Password=Zq7 Ado Password;Encrypt=true",
        "secret " + "Zq7" + ("A" * 37),
        "-----BEGIN RSA PRIVATE KEY-----\nZq7TruncatedPrivateKey\n",
        (
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\nZq7PgpPrivateKey\n"
            "-----END PGP PRIVATE KEY BLOCK-----\n"
        ),
    ],
)
def test_round4_forms_are_idempotent(text):
    once = redact_text(text)
    assert redact_text(once) == once

