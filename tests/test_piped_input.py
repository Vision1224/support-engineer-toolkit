from __future__ import annotations

import gzip
import io
import os
import subprocess
import sys
import threading

import pytest

from support_engineer_toolkit.logs.pipeline import _decompressing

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


@pytest.mark.parametrize("payload", [LINE, gzip.compress(LINE)], ids=["plain", "gzip"])
def test_standard_input_named_twice_loses_nothing(payload):
    done = subprocess.run(
        [*INGEST, "-", "-"], input=payload, capture_output=True, timeout=30, check=False
    )
    assert done.returncode == 0
    assert done.stdout.count(b"boom") == 1
    assert done.stderr.count(b"no_records") == 1


def test_an_idle_standard_input_does_not_hold_back_earlier_files(tmp_path):
    history = tmp_path / "history.log"
    history.write_bytes(LINE)
    with subprocess.Popen(
        [*INGEST, str(history), "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE
    ) as process:
        watchdog = threading.Timer(20, process.kill)
        watchdog.start()
        first = process.stdout.readline()
        alive = watchdog.is_alive()
        watchdog.cancel()
        process.stdin.close()
    assert alive and b"boom" in first


def test_nothing_is_read_ahead_from_a_terminal():
    class Terminal:
        def isatty(self):
            return True

        def read(self, size=-1):
            raise AssertionError("read ahead")

    terminal = Terminal()
    assert _decompressing(terminal) is terminal


@pytest.mark.parametrize("payload", [LINE, gzip.compress(LINE)], ids=["plain", "gzip"])
def test_a_raw_pipe_that_gives_one_byte_first_is_read_in_full(payload):
    class OneByteFirst:
        def __init__(self):
            self.rest = io.BytesIO(payload)
            self.first = True

        def read(self, size=-1):
            size, self.first = (1, False) if self.first else (size, False)
            return self.rest.read(size)

    assert _decompressing(OneByteFirst()).readline() == LINE


def test_a_non_blocking_input_with_nothing_there_does_not_crash():
    class Idle:
        def read(self, size=-1):
            return None

        def readline(self, size=-1):
            return b""

    assert _decompressing(Idle()).readline() == b""
