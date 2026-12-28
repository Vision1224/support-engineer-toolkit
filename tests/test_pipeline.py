from __future__ import annotations

import gzip
from pathlib import Path

import pytest

from support_engineer_toolkit.logs import IngestOptions, Limits, ingest_paths

VALID = '{"timestamp":"2024-05-01T12:00:00Z","level":"info","message":"ok"}'
SYSLOG = "<134>1 2024-05-01T12:00:00Z host app 1 - - ok"


def _write(tmp_path: Path, name: str, payload: bytes) -> Path:
    path = tmp_path / name
    path.write_bytes(payload)
    return path


def test_invalid_utf8_is_skipped_and_stream_continues(tmp_path):
    path = _write(tmp_path, "bad.log", b"\xff\xfe\n" + VALID.encode() + b"\n")
    result = ingest_paths([str(path)])
    assert len(result.records) == 1
    assert result.records[0].message == "ok"
    assert result.stats.lines_read == 2
    assert result.stats.malformed == 1
    assert result.diagnostics.counts() == {"invalid_utf8": 1}
    assert result.diagnostics.items[0].line == 1


def test_overlong_line_is_drained_and_next_line_parsed(tmp_path):
    payload = b"x" * 200 + b"\n" + VALID.encode() + b"\n"
    path = _write(tmp_path, "long.log", payload)
    result = ingest_paths([str(path)], options=IngestOptions(limits=Limits(max_line_bytes=80)))
    assert [record.message for record in result.records] == ["ok"]
    assert result.stats.malformed == 1
    assert result.stats.bytes_read == len(payload)
    assert result.diagnostics.counts() == {"line_too_long": 1}


def test_line_at_exact_limit_is_accepted(tmp_path):
    content = VALID
    payload = content.encode() + b"\n"
    path = _write(tmp_path, "exact.log", payload)
    result = ingest_paths(
        [str(path)],
        options=IngestOptions(limits=Limits(max_line_bytes=len(content))),
    )
    assert len(result.records) == 1


def test_crlf_and_missing_final_newline(tmp_path):
    payload = b"\r\n" + VALID.encode() + b"\r\n" + SYSLOG.encode()
    path = _write(tmp_path, "crlf.log", payload)
    result = ingest_paths([str(path)], options=IngestOptions(assume_year=2024))
    assert len(result.records) == 2
    assert result.stats.empty_lines == 1


def test_empty_lines_are_counted_not_malformed(tmp_path):
    payload = ("\n\n" + VALID + "\n\n").encode()
    path = _write(tmp_path, "empty.log", payload)
    result = ingest_paths([str(path)])
    assert len(result.records) == 1
    assert result.stats.empty_lines == 3
    assert result.stats.malformed == 0


def test_max_records_stops_bounded(tmp_path):
    payload = ("\n".join([VALID] * 5) + "\n").encode()
    path = _write(tmp_path, "many.log", payload)
    result = ingest_paths([str(path)], options=IngestOptions(limits=Limits(max_records=2)))
    assert len(result.records) == 2
    assert result.stats.truncated is True
    assert result.diagnostics.counts() == {"record_limit_reached": 1}


def test_max_records_zero_yields_nothing(tmp_path):
    path = _write(tmp_path, "many.log", (VALID + "\n").encode())
    result = ingest_paths([str(path)], options=IngestOptions(limits=Limits(max_records=0)))
    assert result.records == []
    assert result.stats.truncated is True


def test_diagnostics_are_bounded(tmp_path):
    payload = ("\n".join(["garbage"] * 10) + "\n").encode()
    path = _write(tmp_path, "garbage.log", payload)
    result = ingest_paths(
        [str(path)],
        options=IngestOptions(limits=Limits(max_diagnostics=3)),
    )
    assert result.diagnostics.total == 10
    assert len(result.diagnostics.items) == 3
    assert result.diagnostics.suppressed() == 7
    assert result.diagnostics.counts() == {"unknown_format": 10}


def test_unknown_format_and_explicit_mismatch(tmp_path):
    path = _write(tmp_path, "mixed.log", ("garbage\n" + VALID + "\n").encode())
    auto = ingest_paths([str(path)])
    assert len(auto.records) == 1
    assert auto.diagnostics.counts() == {"unknown_format": 1}

    forced = ingest_paths([str(path)], options=IngestOptions(format="jsonl"))
    assert len(forced.records) == 1
    assert forced.diagnostics.counts() == {"unparseable_json": 1}


def test_multiple_sources_and_sources_report(tmp_path):
    first = _write(tmp_path, "a.log", (VALID + "\n").encode())
    second = _write(tmp_path, "b.log", (SYSLOG + "\n").encode())
    result = ingest_paths([str(first), str(second)], options=IngestOptions(assume_year=2024))
    assert len(result.records) == 2
    assert result.sources == [str(first), str(second)]
    report = result.stats.to_canonical(sources=result.sources, sink=result.diagnostics)
    assert report["records"] == 2
    assert report["sources"] == [str(first), str(second)]


def test_gzip_input_is_detected_by_magic(tmp_path):
    payload = (VALID + "\n").encode()
    path = tmp_path / "compressed.data"
    with gzip.open(path, "wb") as handle:
        handle.write(payload)
    result = ingest_paths([str(path)])
    assert len(result.records) == 1
    assert result.records[0].message == "ok"


def test_missing_file_is_an_operational_error(tmp_path):
    from support_engineer_toolkit.logs.pipeline import IngestError

    with pytest.raises(IngestError):
        ingest_paths([str(tmp_path / "absent.log")])


def test_record_sequence_is_input_order(tmp_path):
    path = _write(tmp_path, "many.log", ("\n".join([VALID] * 3) + "\n").encode())
    result = ingest_paths([str(path)])
    assert [record.sequence for record in result.records] == [0, 1, 2]
