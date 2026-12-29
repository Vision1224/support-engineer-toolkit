"""Regression tests for further redaction gaps found by independent review.

Every test builds synthetic input and checks that fake secrets appear in no
record, report, or diagnostic. False-positive tests keep ordinary text intact.
"""

from __future__ import annotations

import json

import pytest

from support_engineer_toolkit.logs import IngestOptions, ingest_paths, record_json
from support_engineer_toolkit.logs.redaction import is_sensitive_key, redact_text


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


def _rfc5424(message: str) -> str:
    return f"<34>1 2026-05-01T12:00:00Z web-01 app 1000 ID1 - {message}"


@pytest.mark.parametrize(
    ("message", "secret"),
    [
        ("sshpass -p sshpasspw99 ssh bob@host.example", "sshpasspw99"),
        ("sshpass -psshpasspw99 ssh bob@host.example", "sshpasspw99"),
        ("docker login -u bob -p dockerpw99 registry.example", "dockerpw99"),
        ("docker login --password=dockerpw99 registry.example", "dockerpw99"),
        ("podman login --password podmanpw99 registry.example", "podmanpw99"),
        ("helm registry login -u bob -p helmpw99 registry.example", "helmpw99"),
    ],
)
def test_login_tool_passwords_do_not_leak(tmp_path, message, secret):
    result = _ingest_lines(tmp_path, [_rfc5424(message)])
    text = _all_text(result)
    assert result.stats.records == 1
    assert secret not in text
    assert "[REDACTED:command_password]" in text


@pytest.mark.parametrize(
    "text",
    [
        "docker run -p 8080:80 nginx",
        "python -m http.server -p 8080",
        "kubectl port-forward svc/web -p 8080",
    ],
)
def test_ports_outside_login_tools_stay_readable(text):
    assert redact_text(text) == text


def test_cookie_header_redacts_values_but_keeps_names_and_path():
    text = "Cookie: session=abc123secret; theme=dark; Path=/app"
    cleaned = redact_text(text)
    assert "abc123secret" not in cleaned
    assert "dark" not in cleaned
    assert "session=" in cleaned
    assert "theme=" in cleaned
    assert "Path=/app" in cleaned
    assert "[REDACTED:cookie]" in cleaned


def test_set_cookie_keeps_attributes_and_redacts_only_the_value():
    text = (
        "Set-Cookie: sessionid=abc123secret; Path=/; Domain=example.com; "
        "Expires=Wed, 21 Oct 2026 07:28:00 GMT; Max-Age=3600; "
        "HttpOnly; Secure; SameSite=Lax"
    )
    cleaned = redact_text(text)
    assert "abc123secret" not in cleaned
    assert "sessionid=" in cleaned
    for attribute in (
        "Path=/",
        "Domain=example.com",
        "Expires=Wed, 21 Oct 2026 07:28:00 GMT",
        "Max-Age=3600",
        "HttpOnly",
        "Secure",
        "SameSite=Lax",
    ):
        assert attribute in cleaned


def test_cookie_redaction_stops_at_the_end_of_the_header_value():
    text = "Set-Cookie: a=secretvalue99; Path=/\nX-Trace: b=keepme"
    cleaned = redact_text(text)
    assert "secretvalue99" not in cleaned
    assert "X-Trace: b=keepme" in cleaned
    assert "[REDACTED:cookie]" in cleaned


def test_json_set_cookie_value_keeps_attributes(tmp_path):
    payload = json.dumps(
        {
            "timestamp": "2026-05-01T12:00:00Z",
            "message": "response",
            "headers": {"Set-Cookie": "session=abc123secret; Path=/; HttpOnly"},
        }
    )
    result = _ingest_lines(tmp_path, [payload])
    text = _all_text(result)
    assert result.stats.records == 1
    assert "abc123secret" not in text
    assert "session=" in text
    assert "Path=/" in text
    assert "[REDACTED:cookie]" in text


@pytest.mark.parametrize(
    ("url", "secret", "host_part"),
    [
        ("redis://:redispass99@cache:6379/0", "redispass99", "cache:6379/0"),
        (
            "postgres://user:pa/ssword99@db.example:5432/prod",
            "pa/ssword99",
            "db.example:5432/prod",
        ),
        ("https://user:p@ssword99@host.example/path", "p@ssword99", "host.example/path"),
        ("https://u:pa@ss@w0rd@host/path", "pa@ss@w0rd", "host/path"),
        ("amqp://guest:guestpw99@mq.example/", "guestpw99", "mq.example/"),
    ],
)
def test_url_userinfo_passwords_do_not_leak(url, secret, host_part):
    cleaned = redact_text(url)
    assert secret not in cleaned
    assert "[REDACTED:credentials]@" in cleaned
    assert host_part in cleaned


@pytest.mark.parametrize(
    "key",
    [
        "secretKey",
        "dbPassword",
        "client_secret",
        "APIKEY",
        "apiKey",
        "private_key",
        "privateKey",
        "myToken",
        "accessToken",
        "PassWd",
        "api-key",
    ],
)
def test_json_key_case_styles_are_sensitive(key):
    assert is_sensitive_key(key)


def test_nested_json_keys_with_sensitive_substrings_are_redacted(tmp_path):
    payload = json.dumps(
        {
            "timestamp": "2026-05-01T12:00:00Z",
            "message": "config",
            "secretKey": "secretkey99",
            "dbPassword": "dbpassword99",
            "client_secret": "clientsecret99",
            "APIKEY": "apikey99",
            "nested": {"private_key": "privatekey99", "myToken": "mytoken99"},
            "code": "review",
            "key": "public-identifier",
        }
    )
    result = _ingest_lines(tmp_path, [payload])
    text = _all_text(result)
    assert result.stats.records == 1
    for secret in (
        "secretkey99",
        "dbpassword99",
        "clientsecret99",
        "apikey99",
        "privatekey99",
        "mytoken99",
    ):
        assert secret not in text
    assert "review" in text
    assert "public-identifier" in text


@pytest.mark.parametrize(
    ("text", "secret"),
    [
        ("export DB_PASSWORD=dbpassword99", "dbpassword99"),
        ("DB_PASSWORD=dbpassword99", "dbpassword99"),
        ("GITHUB_TOKEN=syntheticvalue99", "syntheticvalue99"),
        ("export MY_CLIENT_SECRET='clientsecret99'", "clientsecret99"),
        ("MY_API_KEY=apikey99", "apikey99"),
    ],
)
def test_environment_assignments_are_redacted(text, secret):
    cleaned = redact_text(text)
    assert secret not in cleaned
    assert "[REDACTED:" in cleaned
    assert text.split("=")[0] in cleaned


@pytest.mark.parametrize(
    "text",
    [
        "secret: false",
        "user changed password: success",
        "?code=200",
        "/search?key=value&page=2",
        "PATH=/usr/bin",
        "MONKEY=value",
        "PAGE_NUMBER=2",
        "https://example.com/path@thing",
    ],
)
def test_false_positives_stay_readable(text):
    assert redact_text(text) == text
