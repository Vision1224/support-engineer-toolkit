from __future__ import annotations

import gzip
import os
import subprocess
import sys
import threading

import pytest

LINE = b'{"timestamp":"2026-01-01T00:00:00Z","level":"error","message":"boom"}\n'
INGEST = [sys.executable, "-m", "support_engineer_toolkit.logs", "ingest"]


def _feed(path, payload, pause):
    with open(path, "wb", buffering=0) as handle:
        for start, end in ((0, 1), (1, None)) if pause else ((0, None),):
            handle.write(payload[start:end])
            threading.Event().wait(0.2 if pause else 0)


@pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="needs named pipes")
@pytest.mark.parametrize("pause", [False, True])
@pytest.mark.parametrize("payload", [LINE, gzip.compress(LINE)], ids=["plain", "gzip"])
def test_a_named_pipe_is_read_once_and_in_full(tmp_path, payload, pause):
    pipe = tmp_path / "pipe"
    os.mkfifo(pipe)
    writer = threading.Thread(target=_feed, args=(pipe, payload, pause), daemon=True)
    writer.start()
    done = subprocess.run([*INGEST, str(pipe)], capture_output=True, timeout=30, check=False)
    assert done.returncode == 0
    assert done.stdout.count(b"boom") == 1
    assert done.stderr == b""


@pytest.mark.parametrize("payload", [LINE, gzip.compress(LINE)], ids=["plain", "gzip"])
def test_standard_input_may_be_compressed(payload):
    done = subprocess.run(INGEST, input=payload, capture_output=True, timeout=30, check=False)
    assert done.returncode == 0
    assert done.stdout.count(b"boom") == 1
    assert done.stderr == b""


def test_damaged_compressed_standard_input_fails():
    done = subprocess.run(
        INGEST, input=gzip.compress(LINE)[:12], capture_output=True, timeout=30, check=False
    )
    assert done.returncode == 1
    assert done.stderr == b"set-logs: cannot read <stdin>: damaged or truncated gzip data\n"
