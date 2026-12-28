"""False-positive regressions: harmless numbers, ports, and identifiers stay readable."""

from __future__ import annotations

import pytest

from support_engineer_toolkit.logs.redaction import redact_text


@pytest.mark.parametrize(
    "text",
    [
        "sid=1 event",
        "sid=1",
        "sid=123 event",
        "sid=65535",
        "session=1 event",
        "pass=120",
        "pass=120 users",
        "pass=120ms",
        "pass=1.2",
        "pass=120&foo=bar",
        "sid=1&foo=bar",
        "session=1;foo=bar",
        "pass=120,foo",
        "pass=1234",
        "pass=65535",
        "mysql -P 3306",
        "mysql -P3306",
        "MYSQL -P 3306",
        "python -m http.server -p 8080",
        "-p 8080",
        "docker run -p 8080:80 image",
        "session started",
        "code review",
    ],
)
def test_harmless_values_stay_readable(text):
    assert redact_text(text) == text


@pytest.mark.parametrize(
    "text",
    [
        "pass=65536",
        "sid=65536",
        "session=123456",
        "mysql -p 3306",
        "mysql -p3306",
        "mysql --password 3306",
    ],
)
def test_real_secret_looking_values_are_still_redacted(text):
    assert redact_text(text) != text
