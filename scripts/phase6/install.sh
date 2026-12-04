#!/usr/bin/env bash
# Install the pinned local application dependencies from a source checkout.
set -euo pipefail
cd "$(dirname "$0")/../.."
umask 077
python_bin=${SENTINEL_PYTHON:-python3}
venv_path=${SENTINEL_VENV:-"$HOME/.venvs/sentinel-local"}
command -v "$python_bin" >/dev/null || { echo "Python is required." >&2; exit 2; }
command -v node >/dev/null && command -v npm >/dev/null || { echo "Node.js and npm are required." >&2; exit 2; }
"$python_bin" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 12) else "Python 3.12 or newer is required.")'
node -e 'if (+process.versions.node.split(".")[0] < 20) { console.error("Node.js 20 or newer is required."); process.exit(2) }'
if [[ ! -e "$venv_path" ]]; then
  "$python_bin" -m venv "$venv_path"
fi
test -x "$venv_path/bin/python" || { echo "The requested environment is not a Python virtual environment." >&2; exit 2; }
"$venv_path/bin/python" -m pip install -r requirements.txt -c scripts/phase6/python-constraints.txt
"$venv_path/bin/python" -m pip check
(
  cd dashboard
  npm ci --no-audit --no-fund
  npm run build
)
echo "Sentinel local build complete. Next, create a viewer in your private state directory."
