"""`set-logs demo` has to work from an installed package, not only a checkout."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PACKAGED = ROOT / "support_engineer_toolkit" / "logs" / "sample" / "mixed.log"


def test_demo_runs_without_the_repository_around_it(tmp_path):
    site = tmp_path / "site"
    shutil.copytree(ROOT / "support_engineer_toolkit", site / "support_engineer_toolkit")
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    done = subprocess.run(
        [sys.executable, "-m", "support_engineer_toolkit.logs", "demo"],
        cwd=elsewhere,
        env={**os.environ, "PYTHONPATH": str(site)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert done.returncode == 0, done.stderr


def test_packaged_sample_matches_the_fixture():
    assert PACKAGED.read_bytes() == (ROOT / "fixtures" / "mixed.log").read_bytes()


def test_the_sample_is_declared_as_package_data():
    text = (ROOT / "pyproject.toml").read_text(encoding="utf-8")
    assert '"support_engineer_toolkit.logs" = ["sample/mixed.log"]' in text
