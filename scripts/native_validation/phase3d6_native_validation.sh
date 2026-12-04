#!/usr/bin/env bash
# Phase 3D.6 Kali orchestration entry point. --mode plan-only is non-native and executes no workload.
set -euo pipefail
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
PYTHON="${PYTHON:-python3}"
exec "$PYTHON" "$SCRIPT_DIR/phase3d6_native_runner.py" "$@"
