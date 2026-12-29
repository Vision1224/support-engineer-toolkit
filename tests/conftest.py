from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest
from hypothesis import settings

settings.register_profile("default", max_examples=25, deadline=1000, derandomize=True)
settings.register_profile("ci", max_examples=500, deadline=None, derandomize=False)
settings.load_profile(os.environ.get("HYPOTHESIS_PROFILE", "default"))


ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from support_engineer_toolkit.logs import IngestOptions, ingest_paths
from support_engineer_toolkit.logs.parsers import PARSERS, ParseContext

FIXTURES = ROOT / "fixtures"


@pytest.fixture
def ingest_text(tmp_path):
    def _ingest(payload, *, name="input.log", **options):
        path = tmp_path / name
        if isinstance(payload, str):
            path.write_bytes(payload.encode("utf-8"))
        else:
            path.write_bytes(payload)
        return ingest_paths([str(path)], options=IngestOptions(**options))

    return _ingest


@pytest.fixture
def parse_one():
    def _parse(fmt, line, **context):
        return PARSERS[fmt].parse(line, ParseContext(**context))

    return _parse


@pytest.fixture
def fixtures():
    return FIXTURES
