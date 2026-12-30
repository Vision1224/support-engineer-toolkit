"""Adversarial one-line units must stay linear and must never raise."""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from support_engineer_toolkit.logs.redaction import redact_text

SMALL = 262_144
ONE_MIB = 1_048_576
CEILING_S = 3.0
MAX_GROWTH = 6.0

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


@pytest.mark.parametrize("unit", UNITS, ids=[repr(unit) for unit in UNITS])
def test_repeated_unit_is_linear_and_does_not_raise(unit):
    code = (
        "import sys\n"
        f"sys.path.append({str(Path(__file__).parent)!r})\n"
        "from support_engineer_toolkit.logs.redaction import redact_text\n"
        "from timing import best_pair\n"
        f"u = {unit!r}\n"
        f"small, big = ((u * (n // len(u) + 1))[:n] for n in ({SMALL}, {ONE_MIB}))\n"
        "print(*best_pair(\n"
        "    lambda: redact_text(small),\n"
        "    lambda: redact_text(big),\n"
        f"    passes=lambda a, b: b < {CEILING_S} and (b < 0.25 or b / a < {MAX_GROWTH}),\n"
        "))\n"
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        check=False,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stderr
    small, big = (float(value) for value in result.stdout.strip().splitlines()[-1].split())
    assert big < CEILING_S, f"{unit!r} 1 MiB took {big:.2f}s"
    if big >= 0.25:
        assert big / small < MAX_GROWTH, (
            f"{unit!r} grew {big / small:.1f}x from 256 KiB to 1 MiB"
        )


def test_xml_password_element_is_redacted():
    text = "<password>XmlFake31</password>"
    cleaned = redact_text(text)
    assert "XmlFake31" not in cleaned
    assert cleaned == "<password>[REDACTED:secret]</password>"
