from __future__ import annotations

import gzip
import json
import os
import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from support_engineer_toolkit.logs.cli import _serialize_records, main
from support_engineer_toolkit.logs.model import LogRecord

ROOT = Path(__file__).resolve().parents[1]
VALID = '{"timestamp":"2024-05-01T12:00:00Z","level":"info","message":"ok"}'


def run_cli(*args: str, input_bytes: bytes | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "support_engineer_toolkit.logs", *args],
        cwd=ROOT,
        input=input_bytes,
        capture_output=True,
        check=False,
    )


def _json_lines(payload: bytes) -> list[dict]:
    return [json.loads(line) for line in payload.decode("utf-8").splitlines() if line]


def test_ingest_writes_canonical_jsonl(fixtures):
    completed = run_cli("ingest", str(fixtures / "app.jsonl"))
    assert completed.returncode == 0
    records = _json_lines(completed.stdout)
    assert len(records) == 4
    assert all(record["schema"] == "set.log/v1" for record in records)
    assert records[0]["timestamp"] == "2024-05-01T12:00:00.000000Z"


def test_strict_mode_exits_two_on_malformed(fixtures):
    completed = run_cli("ingest", str(fixtures / "malformed.log"), "--strict")
    assert completed.returncode == 2
    assert completed.stdout == b""
    diagnostics = _json_lines(completed.stderr)
    assert len(diagnostics) == 7
    assert {item["code"] for item in diagnostics} >= {
        "unknown_format",
        "invalid_priority",
        "invalid_timestamp",
        "missing_timestamp",
        "unparseable",
        "unparseable_json",
    }


def test_missing_file_exits_one(tmp_path):
    completed = run_cli("ingest", str(tmp_path / "absent.log"))
    assert completed.returncode == 1
    assert b"cannot open" in completed.stderr


def test_invalid_timezone_exits_one(fixtures):
    completed = run_cli("ingest", str(fixtures / "app.jsonl"), "--default-tz", "Mars/Olympus")
    assert completed.returncode == 1
    assert b"timezone" in completed.stderr.lower()


def test_output_and_report_files(tmp_path, fixtures):
    output = tmp_path / "out.jsonl"
    report = tmp_path / "report.json"
    completed = run_cli(
        "ingest",
        str(fixtures / "app.jsonl"),
        "--output",
        str(output),
        "--report",
        str(report),
    )
    assert completed.returncode == 0
    assert completed.stdout == b""
    assert len(_json_lines(output.read_bytes())) == 4
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["schema"] == "set.ingest.report/v1"
    assert document["records"] == 4
    assert document["malformed"] == 0
    assert document["truncated"] is False
    assert document["options"]["default_tz"] == "UTC"
    assert document["sources"] == [str(fixtures / "app.jsonl")]


@pytest.mark.parametrize("alias_kind", ["same", "symlink", "hardlink"])
def test_output_alias_of_input_is_refused_before_truncation(tmp_path, alias_kind):
    source = tmp_path / "input.jsonl"
    source.write_text(VALID + "\n", encoding="utf-8")
    output = source
    if alias_kind == "symlink":
        output = tmp_path / "alias.jsonl"
        output.symlink_to(source)
    elif alias_kind == "hardlink":
        output = tmp_path / "alias.jsonl"
        output.hardlink_to(source)

    completed = run_cli("ingest", str(source), "--output", str(output))

    assert completed.returncode == 1
    assert source.read_text(encoding="utf-8") == VALID + "\n"
    assert b"different from every input" in completed.stderr


@pytest.mark.parametrize("alias_kind", ["same", "symlink", "hardlink"])
def test_report_alias_of_input_is_refused_before_processing(tmp_path, alias_kind):
    source = tmp_path / "input.jsonl"
    source.write_text(VALID + "\n", encoding="utf-8")
    report = source
    if alias_kind == "symlink":
        report = tmp_path / "report.json"
        report.symlink_to(source)
    elif alias_kind == "hardlink":
        report = tmp_path / "report.json"
        report.hardlink_to(source)

    completed = run_cli("ingest", str(source), "--report", str(report))

    assert completed.returncode == 1
    assert source.read_text(encoding="utf-8") == VALID + "\n"
    assert b"--report must be different" in completed.stderr


def test_report_and_output_hardlink_alias_is_refused(tmp_path):
    output = tmp_path / "out.jsonl"
    report = tmp_path / "report.json"
    output.write_text("preserve me\n", encoding="utf-8")
    report.hardlink_to(output)

    completed = run_cli(
        "ingest", "--output", str(output), "--report", str(report),
        input_bytes=(VALID + "\n").encode(),
    )

    assert completed.returncode == 1
    assert output.read_text(encoding="utf-8") == "preserve me\n"
    assert report.read_text(encoding="utf-8") == "preserve me\n"
    assert b"must be different files" in completed.stderr


def test_jsonl_unpaired_surrogate_is_emitted_without_stopping_stream(tmp_path):
    source = tmp_path / "surrogate.jsonl"
    report = tmp_path / "report.json"
    source.write_text(
        '{"timestamp":"2024-05-01T12:00:00Z","message":"bad \\ud800"}\n'
        + VALID
        + "\n",
        encoding="utf-8",
    )

    completed = run_cli("ingest", str(source), "--report", str(report))

    assert completed.returncode == 0
    records = _json_lines(completed.stdout)
    assert len(records) == 2
    assert records[0]["message"] == "bad \ud800"
    document = json.loads(report.read_text(encoding="utf-8"))
    assert document["records"] == 2
    assert document["malformed"] == 0


def test_buffered_record_serialization_escapes_unpaired_surrogate():
    record = LogRecord(
        timestamp=datetime(2024, 5, 1, 12, tzinfo=UTC),
        source_format="jsonl",
        message="bad \ud800",
    )

    payload = _serialize_records([record])

    records = _json_lines(payload)
    assert records[0]["message"] == "bad \ud800"


def test_version_flag():
    completed = run_cli("--version")
    assert completed.returncode == 0
    assert b"set-logs" in completed.stdout


def test_demo_manifest_is_self_verifying():
    completed = run_cli("demo")
    assert completed.returncode == 0
    manifest = json.loads(completed.stdout)
    assert manifest["schema"] == "set.demo/v1"
    assert manifest["records"] == 9
    assert manifest["malformed"] == 4
    assert manifest["deterministic"] is True
    assert manifest["redaction_verified"] is True
    assert manifest["formats_verified"] is True
    assert len(manifest["sha256"]) == 64
    assert "ingest" in manifest["reproduce"]


def test_stdin_input():
    completed = run_cli("ingest", input_bytes=(VALID + "\n").encode())
    assert completed.returncode == 0
    assert len(_json_lines(completed.stdout)) == 1


def test_gzip_input(tmp_path):
    path = tmp_path / "input.log.gz"
    with gzip.open(path, "wb") as handle:
        handle.write((VALID + "\n").encode())
    completed = run_cli("ingest", str(path))
    assert completed.returncode == 0
    assert len(_json_lines(completed.stdout)) == 1


def test_max_records_limits_output(tmp_path, fixtures):
    report = tmp_path / "report.json"
    completed = run_cli(
        "ingest",
        str(fixtures / "app.jsonl"),
        "--max-records",
        "1",
        "--report",
        str(report),
    )
    assert completed.returncode == 0
    assert len(_json_lines(completed.stdout)) == 1
    assert json.loads(report.read_text())["truncated"] is True


def test_no_diagnostics_suppresses_stderr(fixtures):
    completed = run_cli("ingest", str(fixtures / "malformed.log"), "--no-diagnostics")
    assert completed.returncode == 0
    assert completed.stderr == b""


def test_diagnostics_are_bounded_with_summary(fixtures):
    completed = run_cli("ingest", str(fixtures / "malformed.log"), "--max-diagnostics", "2")
    diagnostics = _json_lines(completed.stderr)
    assert len(diagnostics) == 3
    assert diagnostics[-1]["code"] == "diagnostics_truncated"
    assert "suppressed 5" in diagnostics[-1]["detail"]


def test_rfc3164_without_year_is_reported(fixtures):
    completed = run_cli("ingest", str(fixtures / "syslog_rfc3164.log"), "--format", "rfc3164", "--strict")
    assert completed.returncode == 2
    assert completed.stdout == b""
    diagnostics = _json_lines(completed.stderr)
    assert {item["code"] for item in diagnostics} == {"missing_year"}


def test_sorted_output_is_chronological(fixtures):
    completed = run_cli(
        "ingest",
        str(fixtures / "mixed.log"),
        "--assume-year",
        "2024",
        "--sort",
    )
    assert completed.returncode == 0
    timestamps = [record["timestamp"] for record in _json_lines(completed.stdout)]
    assert timestamps == sorted(timestamps)


def test_invalid_format_choice_is_a_usage_error(fixtures):
    completed = run_cli("ingest", str(fixtures / "app.jsonl"), "--format", "nope")
    assert completed.returncode == 2
    assert b"invalid choice" in completed.stderr


def test_closed_stdin_is_reported_without_a_traceback(monkeypatch, capsys):
    monkeypatch.setattr(sys, "stdin", None)
    assert main(["ingest", "-"]) == 1
    assert "standard input" in capsys.readouterr().err


@pytest.mark.parametrize("link", ["same", "hardlink", "symlink"])
def test_demo_output_never_overwrites_the_fixture(tmp_path, link):
    fixture = tmp_path / "mixed.log"
    original = (Path(__file__).resolve().parents[1] / "fixtures" / "mixed.log").read_bytes()
    fixture.write_bytes(original)
    destination = fixture
    if link != "same":
        destination = tmp_path / "alias.log"
        try:
            (os.link if link == "hardlink" else os.symlink)(fixture, destination)
        except OSError:
            pytest.skip("links unavailable")

    completed = run_cli("demo", "--fixtures", str(fixture), "--output", str(destination))

    assert completed.returncode == 1
    assert b"--output" in completed.stderr
    assert fixture.read_bytes() == original
