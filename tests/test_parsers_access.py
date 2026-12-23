from __future__ import annotations

from datetime import UTC, datetime

import pytest

from support_engineer_toolkit.logs.parsers import ParseError
from support_engineer_toolkit.logs.parsers.access import ACCESS_COMBINED, ACCESS_COMMON


def test_combined_access_log(parse_one):
    record = parse_one(
        "access",
        '192.0.2.20 - - [01/May/2024:12:03:00 +0000] "POST /v1/charges HTTP/1.1" '
        '502 128 "-" "curl/8.0"',
    )
    assert record.source_format == ACCESS_COMBINED
    assert record.timestamp == datetime(2024, 5, 1, 12, 3, tzinfo=UTC)
    assert record.severity == "error"
    assert record.message == "POST /v1/charges HTTP/1.1"
    assert record.fields == {
        "remote_addr": "192.0.2.20",
        "http_status": 502,
        "bytes": 128,
        "http_method": "POST",
        "path": "/v1/charges",
        "protocol": "HTTP/1.1",
        "user_agent": "curl/8.0",
    }


def test_common_access_log(parse_one):
    record = parse_one(
        "access",
        '192.0.2.10 - - [01/May/2024:12:34:56 +0000] "GET /v1/orders/1234 HTTP/1.1" 200 512',
    )
    assert record.source_format == ACCESS_COMMON
    assert record.severity == "info"
    assert record.fields == {
        "remote_addr": "192.0.2.10",
        "http_status": 200,
        "bytes": 512,
        "http_method": "GET",
        "path": "/v1/orders/1234",
        "protocol": "HTTP/1.1",
    }


def test_access_log_dash_bytes_and_user(parse_one):
    record = parse_one(
        "access",
        '203.0.113.40 - alice [01/May/2024:12:03:02 +0000] "GET /redirect HTTP/1.1" '
        '301 - "https://example.com/" "synthetic-agent"',
    )
    assert record.severity == "notice"
    assert record.fields["remote_user"] == "alice"
    assert "bytes" not in record.fields


def test_access_log_escaped_quotes(parse_one):
    record = parse_one(
        "access",
        '192.0.2.10 - - [01/May/2024:12:34:56 +0000] "GET / HTTP/1.1" 200 1 "-" '
        '"agent \\"quoted\\""',
    )
    assert record.fields["user_agent"] == 'agent "quoted"'


def test_access_log_nonstandard_request_is_kept(parse_one):
    record = parse_one(
        "access",
        '192.0.2.10 - - [01/May/2024:12:34:56 +0000] "BROKEN" 400 0',
    )
    assert record.message == "BROKEN"
    assert record.fields["request"] == "BROKEN"
    assert record.severity == "warning"


@pytest.mark.parametrize(
    ("status", "severity"),
    [(100, "debug"), (200, "info"), (301, "notice"), (404, "warning"), (503, "error"), (600, "unknown")],
)
def test_access_status_to_severity(parse_one, status, severity):
    record = parse_one(
        "access",
        f'192.0.2.10 - - [01/May/2024:12:34:56 +0000] "GET / HTTP/1.1" {status} 0',
    )
    assert record.severity == severity


@pytest.mark.parametrize(
    "line",
    [
        "not an access log",
        '192.0.2.10 - - [32/Foo/2024:99:99:99 +0000] "GET / HTTP/1.1" 200 1',
        '192.0.2.10 - - [01/May/2024:12:34:56 +0000] "GET / HTTP/1.1" 20 1',
    ],
)
def test_access_malformed_records(parse_one, line):
    with pytest.raises(ParseError):
        parse_one("access", line)
