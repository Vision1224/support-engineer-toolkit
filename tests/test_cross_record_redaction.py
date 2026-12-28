"""Secrets whose key and value are split across consecutive records."""

from __future__ import annotations

import subprocess
import sys

import pytest

from support_engineer_toolkit.logs.pipeline import (
    IngestOptions,
    ingest_paths,
    record_json,
)

_SYSLOG_CASES = (
    ("yaml-scalar", ("db:", "  password:", "    FakeY1"), ("FakeY1",)),
    ("yaml-block", ("password: |", "  FakeY2"), ("FakeY2",)),
    ("yaml-list", ("secrets:", "  - FakeY3"), ("FakeY3",)),
    (
        "yaml-name-value",
        ("env:", "  - name: DB_PASSWORD", "    value: FakeY4"),
        ("FakeY4",),
    ),
    ("yaml-tab", ("password:", "\tFakeY5"), ("FakeY5",)),
    ("yaml-comment", ("password:", "  # set by ops", "  FakeY6"), ("FakeY6",)),
    (
        "pem-block",
        (
            "-----BEGIN RSA PRIVATE KEY-----",
            "FakePem1",
            "FakePem2",
            "-----END RSA PRIVATE KEY-----",
        ),
        ("FakePem1", "FakePem2"),
    ),
)


def _syslog(messages: tuple[str, ...], newline: str = "\n") -> str:
    lines = [
        f"<34>May  1 12:00:00 web-01 app[1000]: {message}" for message in messages
    ]
    return newline.join(lines) + newline


def _write(path, messages: tuple[str, ...], newline: str = "\n") -> str:
    path.write_text(_syslog(messages, newline), encoding="utf-8", newline="")
    return str(path)


def _assert_absent(text: str, secrets: tuple[str, ...]) -> None:
    for secret in secrets:
        assert secret not in text


@pytest.mark.parametrize(("case_id", "messages", "secrets"), _SYSLOG_CASES)
@pytest.mark.parametrize("newline", ("\n", "\r\n"), ids=("lf", "crlf"))
def test_secret_split_across_records_is_redacted(
    tmp_path, case_id, messages, secrets, newline
):
    path = _write(tmp_path / f"{case_id}.log", messages, newline)
    result = ingest_paths(
        [path], options=IngestOptions(format="rfc3164", assume_year=2026)
    )
    assert len(result.records) == len(messages)
    payload = "\n".join(record_json(record) for record in result.records)
    _assert_absent(payload, secrets)


@pytest.mark.parametrize(("case_id", "messages", "secrets"), _SYSLOG_CASES)
def test_secret_split_across_records_is_redacted_by_cli(
    tmp_path, case_id, messages, secrets
):
    path = _write(tmp_path / f"{case_id}.log", messages)
    report = tmp_path / f"{case_id}-report.json"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "support_engineer_toolkit.logs",
            "ingest",
            path,
            "--format",
            "rfc3164",
            "--assume-year",
            "2026",
            "--report",
            str(report),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr
    _assert_absent(completed.stdout, secrets)
    _assert_absent(completed.stderr, secrets)
    _assert_absent(report.read_text(encoding="utf-8"), secrets)


def test_pending_state_resets_on_blank_gap(tmp_path):
    path = tmp_path / "gap.log"
    path.write_text(
        _syslog(("password:",)) + "\n" + _syslog(("FakeAfterGap",)),
        encoding="utf-8",
    )
    result = ingest_paths(
        [str(path)], options=IngestOptions(format="rfc3164", assume_year=2026)
    )
    assert [record.message for record in result.records] == [
        "password:",
        "FakeAfterGap",
    ]
    assert "FakeAfterGap" in "\n".join(record_json(record) for record in result.records)


def test_pending_state_resets_on_new_source(tmp_path):
    first = _write(tmp_path / "first.log", ("password:",))
    second = _write(tmp_path / "second.log", ("FakeNewSource",))
    result = ingest_paths(
        [first, second], options=IngestOptions(format="rfc3164", assume_year=2026)
    )
    payload = "\n".join(record_json(record) for record in result.records)
    assert "FakeNewSource" in payload


def test_redact_text_still_hides_joined_yaml():
    from support_engineer_toolkit.logs.redaction import redact_text

    joined = "db:\n  password:\n    FakeY1"
    assert "FakeY1" not in redact_text(joined)


def test_cli_report_does_not_contain_secret(tmp_path):
    path = _write(tmp_path / "report.log", ("password:", "  FakeReport"))
    report = tmp_path / "report.json"
    completed = subprocess.run(
        [
            sys.executable,
            "-m",
            "support_engineer_toolkit.logs",
            "ingest",
            path,
            "--format",
            "rfc3164",
            "--assume-year",
            "2026",
            "--report",
            str(report),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert completed.returncode == 0
    assert "FakeReport" not in report.read_text(encoding="utf-8")
