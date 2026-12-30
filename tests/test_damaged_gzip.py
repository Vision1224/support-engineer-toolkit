from __future__ import annotations

import gzip

import pytest

from support_engineer_toolkit.logs.cli import main
from support_engineer_toolkit.logs.pipeline import IngestError, ingest_paths

LINES = b"".join(
    b'{"timestamp":"2026-01-01T00:00:00Z","level":"error","message":"m%d"}\n' % i
    for i in range(2000)
)
WHOLE = gzip.compress(LINES, mtime=0)


def _damaged():
    corrupt = bytearray(WHOLE)
    corrupt[40:60] = b"\xff" * 20
    return {
        "cut-short": WHOLE[: len(WHOLE) // 2],
        "magic-only": WHOLE[:2],
        "bad-checksum": WHOLE[:-8] + b"\0" * 8,
        "corrupt-body": bytes(corrupt),
        "trailing-junk": WHOLE + b"junk",
    }


@pytest.mark.parametrize("kind", list(_damaged()))
@pytest.mark.parametrize("sort", [[], ["--sort"]])
def test_damaged_gzip_is_named_and_fails(tmp_path, capsys, kind, sort):
    path = tmp_path / "app.log.gz"
    path.write_bytes(_damaged()[kind])
    code = main(["ingest", str(path), "--output", str(tmp_path / "out.jsonl"), *sort])
    assert code == 1
    assert capsys.readouterr().err == (
        f"set-logs: cannot read {path}: damaged or truncated gzip data\n"
    )


def test_library_callers_get_an_ingest_error(tmp_path):
    path = tmp_path / "app.log.gz"
    path.write_bytes(WHOLE[:2])
    with pytest.raises(IngestError, match="damaged or truncated"):
        ingest_paths([str(path)])


def test_a_whole_gzip_still_reads(tmp_path):
    path = tmp_path / "app.log.gz"
    path.write_bytes(WHOLE)
    assert len(ingest_paths([str(path)]).records) == 2000
