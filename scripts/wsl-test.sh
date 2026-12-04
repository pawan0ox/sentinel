#!/usr/bin/env bash
# Run the test suite inside WSL/Linux using the project venv.
set -euo pipefail
cd "$(dirname "$0")/.."
VENV="${SENTINEL_VENV:-$HOME/.venvs/sentinel}"
exec "$VENV/bin/python" -m pytest -p no:cacheprovider "$@"
