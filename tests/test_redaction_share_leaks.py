"""Four shapes that reached the output unchanged, found by a cross-tool leak test."""

from __future__ import annotations

import time

import pytest

from support_engineer_toolkit.logs.redaction import redact_text

FILL = "q7Zr2LmX9vKt4BnC8wHy3DfG6sJp1RaE"  # made up
PASSWORD = "Fake" + "Pass9x7"
SENDGRID = "SG" + "." + FILL[:22] + "." + FILL + FILL[:11]
HUGGINGFACE = "hf" + "_" + FILL + "ab"


@pytest.mark.parametrize(
    ("line", "secret"),
    [
        (f"mailer key {SENDGRID} rejected", SENDGRID),
        (f"login with {HUGGINGFACE}.", HUGGINGFACE),
        (rf"net use Z: \\fs01\share {PASSWORD} /user:corp\svc", PASSWORD),
        (rf"net use \\fs01\share /user:bob {PASSWORD}", PASSWORD),
        (rf'net use Z: "\\fs01\my share" {PASSWORD}', PASSWORD),
        (rf'net use \\fs01\share "{PASSWORD} two"', PASSWORD),
        (rf"net.exe  use \\fs01\share {PASSWORD}", PASSWORD),
        (rf"net use '\\fs01\share' {PASSWORD}", PASSWORD),
        (rf"net use //fs01/share {PASSWORD}", PASSWORD),
        (rf"net use %SHARE% {PASSWORD}", PASSWORD),
        (rf"net use $share {PASSWORD}", PASSWORD),
        (rf"net use \\fs01\share /delete & net use \\fs01\share {PASSWORD}", PASSWORD),
        (rf"net use \\a\b x1 && net use \\fs01\share {PASSWORD}", PASSWORD),
        (rf"net use \\fs01\share *{PASSWORD}", PASSWORD),
        (rf"net use \\fs01\share &{PASSWORD}", PASSWORD),
        (rf'net use \\fs01\share /user:"corp\my user" {PASSWORD}', PASSWORD),
        (f'<add key="Password" value="ab\'{PASSWORD}"/>', PASSWORD),
        (f'<add key="Password" value="ab>{PASSWORD}"/>', PASSWORD),
        (f'<add value="ab>{PASSWORD}" key="Password"/>', PASSWORD),
        (rf"net use \\fs01\share Tom's{PASSWORD}", PASSWORD),
        (rf"net use Z: \\fs01\share Pa'ss{PASSWORD} /user:bob", PASSWORD),
        (rf"Running 'net use \\fs01\Tom's {PASSWORD}' failed", PASSWORD),
        (f'<add key="ApiSecret" value="{PASSWORD}" />', PASSWORD),
        (f"<add value='{PASSWORD}' key='Password'/>", PASSWORD),
    ],
)
def test_secret_is_hidden(line: str, secret: str) -> None:
    assert secret not in redact_text(line)


@pytest.mark.parametrize(
    "line",
    [
        r"net use Z: \\fs01\share /user:corp\svc",
        r"net use Z: \\fs01\share *",
        r"net use \\fs01\share && echo done",
        r"net use Z: /delete",
        r"net use Z: \\fs01\share >nul",
        r"net use Z: \\fs01\share 2>nul",
        '<add key="Theme" value="dark" />',
        "see hf_hub_download and SG.example in the docs",
    ],
)
def test_ordinary_line_is_unchanged(line: str) -> None:
    assert redact_text(line) == line


def test_share_path_survives() -> None:
    out = redact_text(rf"net use Z: \\fs01\share {PASSWORD}")
    assert r"\\fs01\share" in out


@pytest.mark.parametrize("unit", ["<a ", "<add key=", r"net use \\s ", '<a "', "<a 'x' ", 'net use "', "hf_", "SG."])
def test_repeated_fragments_stay_fast(unit: str) -> None:
    start = time.perf_counter()
    redact_text(unit * 20000)
    assert time.perf_counter() - start < 5


@pytest.mark.parametrize(
    "line",
    [
        rf"net use \\fs01\share {PASSWORD} failed with error 1326",
        rf"net use Z: \\fs01\share {PASSWORD} /user:bob failed",
    ],
)
def test_redacting_twice_changes_nothing_more(line: str) -> None:
    once = redact_text(line)
    assert redact_text(once) == once


def test_many_commands_on_one_line_stay_linear() -> None:
    def cost(count: int) -> float:
        line = "net use \\\\s\\share hunter9 & " * count
        start = time.perf_counter()
        redact_text(line)
        return time.perf_counter() - start

    small = min(cost(4000) for _ in range(3))
    assert cost(32000) < small * 24 + 1


@pytest.mark.parametrize(
    "line",
    [
        rf"net use \\srv\share [REDACTED:command_password]{PASSWORD}",
        rf"net use Z: [REDACTED:x]{PASSWORD}",
        rf'cmd /c "net use \\fs01\share {PASSWORD}"',
        rf'net use * /delete && cmd /c "%windir%\system32\net use \\fs01\share {PASSWORD}"',
        rf'net use \\s\h x1 & cmd /c "%windir%\net use \\s2\h2 {PASSWORD}"',
        rf'net use Z: /delete & cmd /c "\\fs01\tools\net.exe use \\fs02\share {PASSWORD}"',
        rf'net use X: /delete; log "//nas/share failed, retry: net use //nas/share {PASSWORD}',
        f'<add key="Password" value="[REDACTED:x]{PASSWORD}"/>',
        f'<add name="label" key="Password" value="{PASSWORD}"/>',
        f'<add key="Password" name="label" value="{PASSWORD}"/>',
        f'<add key="Password"\n     value="{PASSWORD}"/>',
        f'<add value="{PASSWORD}"\n     key="Password"/>',
        f'<add key="Password" value="{PASSWORD}"\n />',
    ],
)
def test_review_findings_are_hidden(line: str) -> None:
    once = redact_text(line)
    assert PASSWORD not in once
    assert redact_text(once) == once


def test_quoted_password_is_hidden_whole() -> None:
    assert "two" not in redact_text(rf'net use \\fs01\share "{PASSWORD} two"')


@pytest.mark.parametrize(
    "line",
    [
        rf"net use \\srv\share|curl -u svc:{PASSWORD} https://example.com",
        rf"net use \\srv\share&&docker login -u bob -p {PASSWORD}",
        rf"net use \\srv\share &&docker login -u bob -p {PASSWORD}",
        rf"net use \\srv\share x1|curl -u svc:{PASSWORD} https://example.com",
        f'<add key="Bob\'sPassword" value="{PASSWORD}"/>',
        rf"net use \\srv\share Pa|{PASSWORD} /user:bob",
        rf"net use \\srv\share Pa&&{PASSWORD}",
        rf"net use Z: \\srv\share Pa||{PASSWORD}",
        rf"net use \\srv\share Pa^|{PASSWORD}",
        rf'net use \\\\srv\\share Pa^|"{PASSWORD}"',
        rf'net use \\\\srv\\share Pa|x"{PASSWORD}"',
        rf"net use \\\\srv\\share&docker login -p {PASSWORD}",
        rf"net use \\\\srv\\share&curl -u svc:{PASSWORD} https://example.com",
        rf"net use \\\\srv\\share&sshpass -p {PASSWORD} ssh host",
        rf"net use \\\\srv\\share &docker login -p {PASSWORD}",
        rf"net use \\\\srv\\share alice@example.com|{PASSWORD}",
        rf"net use Z: \\\\srv\\share alice@example.com&&{PASSWORD}",
        f'<meta-data android:name="api_key" android:value="{PASSWORD}"/>',
        f'<add x:Key="Password" Value="{PASSWORD}"/>',
        f'<property name="password" default-value="{PASSWORD}"/>',
    ],
)
def test_attached_separators_and_quotes(line: str) -> None:
    assert PASSWORD not in redact_text(line)


@pytest.mark.parametrize(
    "line",
    [
        """<add key="Theme" note='key="Password"' value="dark"/>""",
    ],
)
def test_attribute_like_text_is_kept(line: str) -> None:
    assert redact_text(line) == line
