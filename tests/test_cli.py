from __future__ import annotations

import gzip
import json
import subprocess
import sys
from pathlib import Path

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
