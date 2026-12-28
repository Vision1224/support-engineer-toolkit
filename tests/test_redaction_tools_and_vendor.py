"""Regression tests for encoded, tool-specific, vendor, and YAML secret forms."""

from __future__ import annotations

import json

import pytest

from support_engineer_toolkit.logs.redaction import redact_text, redact_value


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("password%3DZq7EncodedPw", "Zq7EncodedPw"),
        ('password%3D%22Zq7EncodedPw%22', "Zq7EncodedPw"),
        ("user=a&pass=Zq7FormPw", "Zq7FormPw"),
        ("pass=Zq7BareFormPw", "Zq7BareFormPw"),
        ("user%3Da%26pass%3DZq7EncodedFormPw", "Zq7EncodedFormPw"),
        ("user=a&password=Zq7FormPw", "Zq7FormPw"),
        ("?X-Amz-Signature=Zq7AmzSignature", "Zq7AmzSignature"),
        ("&X-Amz-Credential=Zq7AmzCredential", "Zq7AmzCredential"),
        ("?X-Amz-Security-Token=Zq7AmzToken", "Zq7AmzToken"),
        ("X-Amz-Signature: Zq7AmzHeaderSignature", "Zq7AmzHeaderSignature"),
        ("X-Amz-Credential=Zq7AmzBareCredential", "Zq7AmzBareCredential"),
        ("?X-Goog-Signature=Zq7GoogSignature", "Zq7GoogSignature"),
    ],
)
def test_encoded_and_form_encoded_secrets_do_not_leak(text, secret):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert "[REDACTED:" in cleaned


def test_unquoted_password_value_with_spaces_is_fully_redacted():
    cleaned = redact_text("password: Zq7SpacePassword and more words")
    assert "Zq7SpacePassword" not in cleaned
    assert "and more words" not in cleaned
    assert cleaned == "password: [REDACTED:secret]"


def test_unquoted_password_value_with_punctuation_is_fully_redacted():
    cleaned = redact_text("password: Zq7SpacePassword, and more words")
    assert "Zq7SpacePassword" not in cleaned
    assert "and more words" not in cleaned
    assert cleaned == "password: [REDACTED:secret]"


def test_environment_prefix_before_command_is_redacted():
    cleaned = redact_text("PGPASSWORD=Zq7PgPassword psql -h db.example -U bob")
    assert "Zq7PgPassword" not in cleaned
    assert "PGPASSWORD=" in cleaned
    assert "psql -h db.example -U bob" in cleaned


@pytest.mark.parametrize(
    "text",
    [
        "kubectl create secret generic db --from-literal=ANYKEY=Zq7LiteralValue",
        "kubectl create secret generic db --from-literal ANYKEY=Zq7LiteralValue",
        "kubectl create secret generic db --from-literal='ANYKEY=Zq7LiteralValue'",
    ],
)
def test_kubectl_from_literal_values_are_redacted(text):
    cleaned = redact_text(text)
    assert "Zq7LiteralValue" not in cleaned
    assert "ANYKEY=" in cleaned
    assert "[REDACTED:" in cleaned


def test_yaml_secret_data_entries_are_redacted_but_keys_survive():
    yaml = (
        "kind: Secret\n"
        "metadata:\n"
        "  name: demo\n"
        "data:\n"
        "  username: WXE3VXNlcg==\n"
        "  password: WXE3UGFzcw==\n"
        "stringData:\n"
        "  api-key: Zq7YamlApiKey\n"
    )
    cleaned = redact_text(yaml)
    for secret in ("WXE3VXNlcg==", "WXE3UGFzcw==", "Zq7YamlApiKey"):
        assert secret not in cleaned
    for kept in ("kind: Secret", "metadata:", "name: demo", "username:", "password:", "api-key:"):
        assert kept in cleaned


@pytest.mark.parametrize(
    ("text", "secret", "kept"),
    [
        ("sshpass -pZq7NoSpacePw ssh bob@host", "Zq7NoSpacePw", "sshpass"),
        (
            "echo Zq7StdinPassword | docker login --password-stdin registry.example",
            "Zq7StdinPassword",
            "docker login --password-stdin",
        ),
        (
            "echo -n Zq7StdinPassword | docker login --password-stdin registry.example",
            "Zq7StdinPassword",
            "docker login --password-stdin",
        ),
        ("az login -p Zq7AzurePassword", "Zq7AzurePassword", "az login"),
        (
            "htpasswd -b /etc/nginx/.htpasswd bob Zq7HtpasswdPassword",
            "Zq7HtpasswdPassword",
            "/etc/nginx/.htpasswd bob",
        ),
        (
            "net use \\\\srv\\share Zq7NetPassword /user:bob",
            "Zq7NetPassword",
            "net use \\\\srv\\share",
        ),
        ("psexec -p Zq7PsExecPassword \\\\host cmd.exe", "Zq7PsExecPassword", "psexec"),
        (
            "ConvertTo-SecureString 'Zq7SecureStringPassword' -AsPlainText -Force",
            "Zq7SecureStringPassword",
            "ConvertTo-SecureString",
        ),
        (
            "openssl pkcs12 -passout pass:Zq7PassOutPassword -in in.p12",
            "Zq7PassOutPassword",
            "-passout pass:",
        ),
        (
            "openssl pkcs12 -passin pass:Zq7PassInPassword -in in.p12",
            "Zq7PassInPassword",
            "-passin pass:",
        ),
    ],
)
def test_tool_specific_passwords_do_not_leak(text, secret, kept):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert kept in cleaned
    assert "[REDACTED:" in cleaned


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("key sk_live_51H8Zq7FakeStripeLive99", "sk_live_51H8Zq7FakeStripeLive99"),
        ("key sk_test_51H8Zq7FakeStripeTest99", "sk_test_51H8Zq7FakeStripeTest99"),
        ("key sk-proj-Zq7FakeOpenAIProjectKey123", "sk-proj-Zq7FakeOpenAIProjectKey123"),
        ("key sk-Zq7FakeOpenAIKey1234567890", "sk-Zq7FakeOpenAIKey1234567890"),
        (
            "https://hooks.slack.com/services/T00000000/B00000000/Zq7SlackWebhookSecret",
            "Zq7SlackWebhookSecret",
        ),
    ],
)
def test_vendor_keys_do_not_leak(text, secret):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert "[REDACTED:" in cleaned


@pytest.mark.parametrize(
    "text",
    [
        "cookie: sid=Zq7LowerCookie; Path=/app",
        "set-cookie: session=Zq7LowerCookie; HttpOnly",
        "COOKIE: sid=Zq7LowerCookie; Path=/app",
    ],
)
def test_lowercase_cookie_headers_are_redacted(text):
    cleaned = redact_text(text)
    assert "Zq7LowerCookie" not in cleaned
    assert "sid=" in cleaned or "session=" in cleaned
    assert "Path=/app" in cleaned or "HttpOnly" in cleaned


def test_cookie_inside_json_is_redacted_but_keeps_name_and_path():
    cleaned = redact_value({"headers": {"Cookie": "sid=Zq7JsonCookie; Path=/"}})
    text = json.dumps(cleaned)
    assert "Zq7JsonCookie" not in text
    assert "sid=" in text
    assert "Path=/" in text


@pytest.mark.parametrize(
    "text",
    [
        "net use \\\\srv\\share /user:bob",
        "openssl pkcs12 -passout env:MY_PASS -in in.p12",
        "compass=value",
        "pass: true",
    ],
)
def test_tool_false_positives_stay_readable(text):
    assert redact_text(text) == text
