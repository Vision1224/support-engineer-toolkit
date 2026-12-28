"""Adversarial one-line units must stay linear and must never raise."""

from __future__ import annotations

import subprocess
import sys

import pytest

from support_engineer_toolkit.logs.redaction import redact_text

ONE_MIB = 1_048_576

UNITS = [
    "=",
    ":",
    ";",
    "&",
    "?",
    "/",
    "@",
    '"',
    "'",
    "{",
    "}",
    "[",
    "]",
    "<",
    ">",
    " ",
    "-",
    "_",
    ".",
    "%",
    "+",
    "a",
    "1",
    "a1",
    "=:",
    "=&",
    "?x=",
    "&x=",
    '"a":',
    '{"a":',
    '["a"',
    "<password>",
    "<password>X</password>",
    "password:",
    "password=",
    "token=",
    "key=",
    "secret=",
    "Bearer ",
    "--password ",
    "u:p@",
    "a/b",
    "a@b",
    "a_b",
    "a-b",
    "a.b",
    "a%b",
    "a+b",
    "a;b",
    "a&b",
    "a?b",
    'a"b',
    "a'b",
    "a{b",
    "a[b",
    "a<b",
    "a>b",
    "a1-",
    "token%3D",
    "password=a,",
    "key: ",
    '="',
    '\\"',
    "-----BEGIN ",
    "mysql ;",
    "mysql -p ",
    "curl ;",
    "curl -u ",
    "sshpass -p ",
    "docker login -p ",
    "kubectl ",
    "echo ",
]


def _line(unit: str) -> str:
    return (unit * (ONE_MIB // len(unit) + 1))[:ONE_MIB]


@pytest.mark.parametrize("unit", UNITS, ids=[repr(unit) for unit in UNITS])
def test_repeated_unit_is_linear_and_does_not_raise(unit):
    code = (
        "import time\n"
        "from support_engineer_toolkit.logs.redaction import redact_text\n"
        f"u = {unit!r}\n"
        "s = (u * (1048576 // len(u) + 1))[:1048576]\n"
        "t = time.perf_counter()\n"
        "redact_text(s)\n"
        "print(time.perf_counter() - t)\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        check=False,
        capture_output=True,
        text=True,
        timeout=15,
    )
    assert result.returncode == 0, result.stderr
    assert float(result.stdout.strip().splitlines()[-1]) < 1.0


def test_xml_password_element_is_redacted():
    text = "<password>XmlFake31</password>"
    cleaned = redact_text(text)
    assert "XmlFake31" not in cleaned
    assert cleaned == "<password>[REDACTED:secret]</password>"
