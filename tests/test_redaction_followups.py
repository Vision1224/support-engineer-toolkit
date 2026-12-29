"""Leaks and data loss found while checking earlier review comments."""

from __future__ import annotations

import io
import json
import sys

import pytest

from support_engineer_toolkit.logs.cli import main
from support_engineer_toolkit.logs.redaction import RedactionState, redact_text

_AWS = "AKIAIOSFODNN7EXAMPLE"
_GITHUB = "ghp_" + "A" * 36


@pytest.mark.parametrize(
    "text",
    [
        f"rotate {_AWS}- today",
        f"file {_AWS}_backup.csv",
        f"key {_AWS}.Next",
        f"key={_AWS}-prod",
        f"AWS key {_AWS}--",
    ],
)
def test_aws_key_followed_by_punctuation_is_redacted(text):
    assert _AWS not in redact_text(text)


@pytest.mark.parametrize(
    "text",
    [
        f"Cookie: a=b; {_GITHUB}",
        f"Set-Cookie: a=b; Path=/; {_GITHUB}",
        f"Cookie: a=b; {_AWS}",
        "Cookie: a=b; alice@example.com",
    ],
)
def test_bare_secret_inside_a_cookie_header_is_redacted(text):
    cleaned = redact_text(text)
    for secret in (_GITHUB, _AWS, "alice@example.com"):
        assert secret not in cleaned


@pytest.mark.parametrize(
    "url",
    [
        "HTTPS://HOOKS.SLACK.COM/services/T000/B000/SecretHere",
        "https://Hooks.Slack.com/workflows/T000/A000/SecretHere",
    ],
)
def test_slack_webhook_host_matches_in_any_case(url):
    assert "SecretHere" not in redact_text(f"post {url} now")


@pytest.mark.parametrize("header", ["stringData:", "stringData: # c", "data:"])
def test_secret_flow_mapping_on_the_next_line_is_redacted(header):
    cleaned = redact_text(f"kind: Secret\n{header}\n  {{config: Zq7ActualCredential}}")
    assert "Zq7ActualCredential" not in cleaned


def test_second_key_joined_to_the_first_is_redacted():
    text = (
        "-----BEGIN PRIVATE KEY-----\nAAAA\n"
        "-----END PRIVATE KEY----------BEGIN PRIVATE KEY-----\n"
        "Zq7SecretKeyData\n-----END PRIVATE KEY-----\nafter"
    )
    cleaned = redact_text(text)
    assert "Zq7SecretKeyData" not in cleaned
    assert cleaned.endswith("after")


@pytest.mark.parametrize("flag", ["--output", "--report"])
def test_redirected_stdin_is_never_overwritten(tmp_path, monkeypatch, flag):
    source = tmp_path / "s.jsonl"
    original = json.dumps({"timestamp": "2024-01-01T00:00:00Z", "message": "keep"}) + "\n"
    source.write_text(original, encoding="utf-8")
    with source.open("rb") as handle:
        monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(handle, encoding="utf-8"))
        code = main(["ingest", "-", "--format", "jsonl", flag, str(source)])
    assert code == 1
    assert source.read_text(encoding="utf-8") == original


@pytest.mark.parametrize(
    "text",
    [
        "Cookie: rejected for bob@example.com, password: Zq7Hunter2",
        "Cookie: user alice@example.com ran curl -u admin:Zq7Hunter2 https://x",
        'cookie: rejected a@b.co {"password":"Zq7Hunter2"}',
        "Set-Cookie: bad value from alice@example.com api_key: Zq7Hunter2abcdef",
        "Cookie: a=b; password: Zq7Hunter2",
    ],
)
def test_cookie_line_with_other_text_is_still_fully_scanned(text):
    cleaned = redact_text(text)
    assert "Zq7Hunter2" not in cleaned
    assert "@example.com" not in cleaned


@pytest.mark.parametrize("joiner", ["/", "+", "_", "-"])
def test_access_key_id_does_not_split_a_longer_secret(joiner):
    tail = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    cleaned = redact_text(f"secret {_AWS}{joiner}{tail}")
    assert "K7MDENG" not in cleaned
    assert _AWS not in cleaned


@pytest.mark.parametrize(
    "url",
    [
        'redis://localhost:6379",Zq7Hunter2@cache:6379',
        '//john.doe:123",Zq7Hunter2@fileserver/share',
    ],
)
def test_password_with_quote_and_comma_stays_redacted(url):
    assert "Zq7Hunter2" not in redact_text(url)


def test_anchored_secret_flow_mapping_is_redacted():
    cleaned = redact_text("kind: Secret\ndata:\n  &x {a: Zq7Hunter2, b: c}")
    assert "Zq7Hunter2" not in cleaned


@pytest.mark.parametrize(
    "text",
    [
        "Cookie: Zq7SessionSecret; bob@example.com",
        "Cookie: session Zq7SessionSecret rejected for bob@example.com",
        "Set-Cookie: Zq7SessionSecret bob@example.com",
        f"Cookie: Zq7SessionSecret {_GITHUB}",
        "Cookie: Zq7SessionSecret 123-45-6789",
        f"Cookie: {_AWS}/Zq7SessionSecret",
        "Cookie: Zq7SessionSecret; a=b",
        "Cookie: password: Zq7SessionSecret token=abc",
    ],
)
def test_bare_cookie_text_never_survives_beside_a_recognised_value(text):
    assert "Zq7SessionSecret" not in redact_text(text)


def test_folded_cookie_header_still_hides_the_next_line():
    assert "Zq7SessionSecret" not in redact_text("Set-Cookie: Bearer \n  Zq7SessionSecret")


def test_address_containing_a_key_shaped_run_is_hidden_whole():
    cleaned = redact_text(f"Zq7SessionSecret@{_AWS}.Path=/")
    assert "Zq7SessionSecret" not in cleaned
    assert _AWS not in cleaned


def test_a_hidden_cookie_value_does_not_swallow_the_next_record():
    state = RedactionState()
    redact_text("Cookie: session expired; grant=refresh_token", state=state)
    assert redact_text("ordinary line", state=state) == "ordinary line"
