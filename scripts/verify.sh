#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
python3 -m pytest
python3 -m support_engineer_toolkit.logs demo
