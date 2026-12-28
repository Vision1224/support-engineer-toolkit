#!/usr/bin/env sh
set -eu
cd "$(dirname "$0")/.."
exec python3 -m support_engineer_toolkit.logs demo "$@"
