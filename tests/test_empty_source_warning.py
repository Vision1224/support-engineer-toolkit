from __future__ import annotations

import json

import pytest

from support_engineer_toolkit.logs.cli import main

GOOD = '{"timestamp": "2026-01-01T00:00:00Z", "level": "error", "message": "boom"}\n'


def _no_records(stderr):
    diagnostics = [json.loads(line) for line in stderr.splitlines()]
    return [item["source"] for item in diagnostics if item["code"] == "no_records"]


@pytest.mark.parametrize("content", [b"", b"\n\n", b"  \r\n"])
def test_an_input_with_no_records_is_named(tmp_path, capfd, content):
    good = tmp_path / "good.log"
    good.write_text(GOOD, encoding="utf-8")
    bad = tmp_path / "bad.log"
    bad.write_bytes(content)
    code = main(["ingest", str(good), str(bad)])
    captured = capfd.readouterr()
    assert code == 0
    assert _no_records(captured.err) == [str(bad)]
    assert captured.out.count("\n") == 1


def test_an_input_that_already_reported_is_not_reported_twice(tmp_path, capfd):
    bad = tmp_path / "bad.log"
    bad.write_bytes(GOOD.encode("utf-16"))
    main(["ingest", str(bad)])
    captured = capfd.readouterr()
    assert captured.err
    assert _no_records(captured.err) == []


def test_no_such_diagnostic_when_every_input_gives_records(tmp_path, capfd):
    good = tmp_path / "good.log"
    good.write_text(GOOD, encoding="utf-8")
    main(["ingest", str(good), str(good)])
    assert capfd.readouterr().err == ""


def test_inputs_not_reached_at_the_record_limit_are_not_called_empty(tmp_path, capfd):
    good = tmp_path / "good.log"
    good.write_text(GOOD * 2, encoding="utf-8")
    other = tmp_path / "other.log"
    other.write_text(GOOD, encoding="utf-8")
    main(["ingest", str(good), str(other), "--max-records", "1"])
    assert _no_records(capfd.readouterr().err) == []
