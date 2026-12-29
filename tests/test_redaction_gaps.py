"""Regression tests for redaction gaps found in review.

Each test builds a synthetic log line, ingests it through the real pipeline,
and asserts that the fake secret appears in no record, report, or diagnostic.
"""

from __future__ import annotations

import base64
import json

import pytest

from support_engineer_toolkit.logs import IngestOptions, ingest_paths, record_json
from support_engineer_toolkit.logs.redaction import RedactionState, redact_text

BASIC_VALUE = base64.b64encode(b"alice:hunter2").decode("ascii")


def test_long_digit_line_after_bearer_header_uses_carried_state():
    state = RedactionState()

    assert redact_text("Authorization: Bearer\n", state=state) == "Authorization: Bearer\n"
    assert redact_text("12345678901234567890\n", state=state) != "12345678901234567890\n"


def _all_text(result) -> str:
    records = "".join(record_json(record) + "\n" for record in result.records)
    report = json.dumps(
        result.stats.to_canonical(sources=result.sources, sink=result.diagnostics),
        sort_keys=True,
    )
    diagnostics = "\n".join(
        json.dumps(item.to_canonical(), sort_keys=True) for item in result.diagnostics.items
    )
    return records + report + diagnostics


def _ingest_lines(tmp_path, lines, *, name="input.log", **options):
    path = tmp_path / name
    path.write_bytes(("\n".join(lines) + "\n").encode("utf-8"))
    return ingest_paths([str(path)], options=IngestOptions(**options))


@pytest.mark.parametrize(
    ("message", "secret", "placeholder"),
    [
        (
            f"Authorization: Basic {BASIC_VALUE}",
            BASIC_VALUE,
            "[REDACTED:authorization]",
        ),
        (
            "mysql -uroot -pS3cr3tPr0d prod",
            "S3cr3tPr0d",
            "[REDACTED:command_password]",
        ),
        (
            "curl -u bob:hunter2pw https://x.example",
            "hunter2pw",
            "[REDACTED:command_password]",
        ),
        (
            "curl --user bob:curlpw99 https://x.example",
            "curlpw99",
            "[REDACTED:command_password]",
        ),
    ],
)
def test_rfc5424_message_credentials_do_not_leak(tmp_path, message, secret, placeholder):
    result = _ingest_lines(
        tmp_path,
        [f"<34>1 2026-05-01T12:00:00Z web-01 app 1000 ID1 - {message}"],
    )
    text = _all_text(result)
    assert result.stats.records == 1
    assert secret not in text
    assert placeholder in text


@pytest.mark.parametrize("key", ["code", "key", "sig", "signature", "session", "sid", "auth"])
def test_access_request_query_values_do_not_leak(tmp_path, key):
    secret = f"Zq9{key}SecretValue"
    line = (
        '203.0.113.5 - - [01/May/2026:12:00:03 +0000] '
        f'"GET /reset?{key}={secret} HTTP/1.1" 200 12 "-" "Mozilla/5.0"'
    )
    result = _ingest_lines(tmp_path, [line])
    text = _all_text(result)
    assert result.stats.records == 1
    assert secret not in text
    assert "[REDACTED:query_secret]" in text


def test_access_referer_query_value_does_not_leak(tmp_path):
    line = (
        '203.0.113.5 - - [01/May/2026:12:00:04 +0000] '
        '"GET / HTTP/1.1" 200 12 "https://ref.example/?sid=zzz999" "Mozilla/5.0"'
    )
    result = _ingest_lines(tmp_path, [line])
    text = _all_text(result)
    assert result.stats.records == 1
    assert "zzz999" not in text
    assert "[REDACTED:query_secret]" in text


def test_structured_data_credentials_do_not_leak(tmp_path):
    line = (
        "<34>1 2026-05-01T12:00:00Z web-01 app 1000 ID1 "
        f'[auth@32473 authorization="Basic {BASIC_VALUE}" apikey="sk_live_synthetic_abc"] msg'
    )
    result = _ingest_lines(tmp_path, [line])
    text = _all_text(result)
    assert result.stats.records == 1
    assert BASIC_VALUE not in text
    assert "sk_live_synthetic_abc" not in text


def test_nested_json_headers_and_query_do_not_leak(tmp_path):
    payload = json.dumps(
        {
            "timestamp": "2026-05-01T12:00:00Z",
            "message": "request received",
            "headers": {
                "authorization": f"Basic {BASIC_VALUE}",
                "user_agent": "curl -u bob:hunter2pw https://x.example",
            },
            "query": "?sid=zzz999",
        }
    )
    result = _ingest_lines(tmp_path, [payload])
    text = _all_text(result)
    assert result.stats.records == 1
    assert BASIC_VALUE not in text
    assert "hunter2pw" not in text
    assert "zzz999" not in text


def test_access_user_agent_command_password_does_not_leak(tmp_path):
    line = (
        '203.0.113.5 - - [01/May/2026:12:00:04 +0000] "GET / HTTP/1.1" 200 12 "-" '
        '"curl -u bob:hunter2pw https://x.example"'
    )
    result = _ingest_lines(tmp_path, [line])
    text = _all_text(result)
    assert result.stats.records == 1
    assert "hunter2pw" not in text


def test_access_remote_user_email_is_redacted(tmp_path):
    line = (
        '203.0.113.5 - alice@example.com [01/May/2026:12:00:04 +0000] '
        '"GET / HTTP/1.1" 200 12 "-" "Mozilla/5.0"'
    )
    result = _ingest_lines(tmp_path, [line])
    text = _all_text(result)
    assert "alice@example.com" not in text
    assert "[REDACTED:email]" in text


def test_nested_json_signature_and_session_fields_are_redacted(tmp_path):
    payload = json.dumps(
        {
            "timestamp": "2026-05-01T12:00:00Z",
            "message": "signed request",
            "signature": "deadbeefcafe",
            "sig": "feedface",
            "sid": "sess-123456",
            "code": "review",
            "key": "public-identifier",
        }
    )
    result = _ingest_lines(tmp_path, [payload])
    text = _all_text(result)
    assert result.stats.records == 1
    for secret in ("deadbeefcafe", "feedface", "sess-123456"):
        assert secret not in text
    # ``code`` and ``key`` are too generic to treat as secret field names.
    assert "review" in text
    assert "public-identifier" in text


def test_long_password_flag_space_form_is_redacted():
    assert redact_text("mysql --password S3cr3tPr0d prod") == (
        "mysql --password [REDACTED:command_password] prod"
    )
    assert redact_text('--password "S3cr3tPr0d"') == (
        '--password "[REDACTED:command_password]"'
    )
    assert redact_text("--password-file=/etc/pass") == "--password-file=/etc/pass"


def test_quoted_command_forms_keep_their_quotes():
    assert redact_text("curl -u 'bob:hunter2pw' https://x.example") == (
        "curl -u 'bob:[REDACTED:command_password]' https://x.example"
    )
    assert redact_text("curl -H 'Authorization: Basic YWJjOmRlZg==' https://x.example") == (
        "curl -H 'Authorization: Basic [REDACTED:authorization]' https://x.example"
    )
    assert redact_text("mysql -p'S3cr3tPr0d' prod") == (
        "mysql -p'[REDACTED:command_password]' prod"
    )


@pytest.mark.parametrize(
    "text",
    [
        f"Authorization: Basic {BASIC_VALUE}",
        "mysql -uroot -pS3cr3tPr0d prod",
        "mysql --password S3cr3tPr0d prod",
        "mysql -p'S3cr3tPr0d' prod",
        "curl -u 'bob:hunter2pw' https://x.example",
        "curl -H 'Authorization: Basic YWJjOmRlZg==' https://x.example",
        "curl -u bob:hunter2pw https://x.example",
        "?code=abc123",
        "?sid=abc123",
    ],
)
def test_new_rules_are_idempotent(text):
    once = redact_text(text)
    assert redact_text(once) == once
    assert once != text


@pytest.mark.parametrize(
    "text",
    [
        "python -m http.server -p 8080",
        "-p 8080",
        "session started",
        "code review",
        "curl https://example.com/?keyword=abc",
        "mysqladmin status",
    ],
)
def test_non_secret_text_stays_readable(text):
    assert redact_text(text) == text
