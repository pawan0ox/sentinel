#!/usr/bin/env bash
# Sequential 12-hour labelled TPAD pilot. Invoke with: bash scripts/run_tpad_labelled_pilot.sh
set -Eeuo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CONFIG="${1:-tpad-capture.yaml}"
DATA_ROOT="${TPAD_DATA_ROOT:-$HOME/sentinel-data/tpad}"
LOG_ROOT="$HOME/sentinel-data/tpad-generator-logs"
WORKSPACE="$HOME/sentinel-tpad-lab/benign-generator"
SYNTHETIC_SOCKET="$HOME/.local/share/sentinel/synthetic-ingress.sock"
SENTINEL_PID=""

if [[ "$CONFIG" != /* ]]; then
  CONFIG="$REPO_ROOT/$CONFIG"
fi
if [[ ! -f "$CONFIG" ]]; then
  echo "Config not found: $CONFIG" >&2
  exit 2
fi

mkdir -p "$WORKSPACE" "$DATA_ROOT" "$LOG_ROOT"
cd "$REPO_ROOT"

cleanup() {
  if [[ -n "$SENTINEL_PID" ]] && kill -0 "$SENTINEL_PID" 2>/dev/null; then
    echo "Stopping active Sentinel session gracefully..."
    kill -INT "$SENTINEL_PID" 2>/dev/null || true
    wait "$SENTINEL_PID" || true
  fi
}
trap cleanup INT TERM EXIT

run_segment() {
  local label="$1"
  local profile="$2"
  local duration="$3"
  local seed="$4"
  local stamp
  stamp="$(date -u +%Y%m%dT%H%M%SZ)"
  local sentinel_log="$LOG_ROOT/sentinel-$label-$stamp.log"
  local generator_summary="$LOG_ROOT/generator-$label-$stamp-summary.json"
  local session_dir=""

  echo
  echo "=== Starting $label phase ($duration seconds) ==="
  python3 -m sentinel --config "$CONFIG" run --duration "$((duration + 60))" --no-api \
    >"$sentinel_log" 2>&1 &
  SENTINEL_PID=$!

  # Wait for this runtime's fresh recorder directory and open JSONL file.
  for _ in $(seq 1 120); do
    local candidate
    candidate="$(find "$DATA_ROOT" -mindepth 1 -maxdepth 1 -type d -printf '%T@ %p\n' 2>/dev/null | sort -nr | head -n1 | cut -d' ' -f2- || true)"
    if [[ -n "$candidate" && -f "$candidate/events.jsonl" && "$candidate" -nt "$sentinel_log" ]]; then
      session_dir="$candidate"
      break
    fi
    if ! kill -0 "$SENTINEL_PID" 2>/dev/null; then
      echo "Sentinel exited before its recorder became ready. Log: $sentinel_log" >&2
      cat "$sentinel_log" >&2
      return 1
    fi
    sleep 1
  done

  if [[ -z "$session_dir" ]]; then
    echo "Timed out waiting for a new Sentinel dataset session. Log: $sentinel_log" >&2
    return 1
  fi

  if [[ ! -S "$SYNTHETIC_SOCKET" ]]; then
    echo "Synthetic ingress socket is unavailable: $SYNTHETIC_SOCKET" >&2
    echo "Enable synthetic_ingress in the config and keep policy.enforcement.mode set to audit." >&2
    return 1
  fi

  echo "Sentinel dataset: $session_dir"
  echo "Generator profile: $profile (seed $seed)"
  python3 -m sentinel.tpad.dataset.benign_activity \
    --duration-seconds "$duration" \
    --profile "$profile" \
    --workspace "$WORKSPACE" \
    --log-dir "$LOG_ROOT" \
    --sentinel-dataset-dir "$session_dir" \
    --seed "$seed" >"$generator_summary"
  python3 - "$generator_summary" <<'PY'
import json
import sys
from pathlib import Path

summary = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
sent = summary.get("synthetic_events_sent", 0)
failed = summary.get("synthetic_events_failed", 0)
print("Synthetic USEF delivery:", {"sent": sent, "failed": failed})
if sent <= 0 or failed:
    raise SystemExit("Synthetic USEF delivery was incomplete; do not accept this pilot phase.")
PY

  echo "Generator finished. Waiting for Sentinel to finalize the labelled manifest..."
  wait "$SENTINEL_PID"
  SENTINEL_PID=""
  echo "Phase complete: $label"
  echo "Dataset: $session_dir"
  echo "Generator summary: $generator_summary"
  echo "Sentinel log: $sentinel_log"
  python3 - "$session_dir/manifest.json" "$label" <<'PY'
import json
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1])
expected = sys.argv[2]
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
collection = manifest.get("collection") or {}
scenario_ids = set(collection.get("scenario_ids") or [])
completed = {
    item.get("scenario_id") for item in collection.get("scenario_runs", [])
    if item.get("status") == "completed"
}
missing_scenarios = sorted(scenario_ids - completed)
synthetic = collection.get("synthetic_ingress") or {}
print("Manifest check:", {
    "quality": manifest.get("quality"),
    "review_status": manifest.get("review_status"),
    "risk_category": collection.get("risk_category"),
    "training_partition": collection.get("training_partition"),
    "label_matches_phase": collection.get("risk_category") == expected,
    "missing_scenarios": missing_scenarios,
    "synthetic_events_sent": synthetic.get("events_sent"),
    "synthetic_events_failed": synthetic.get("events_failed"),
})
if collection.get("risk_category") != expected:
    raise SystemExit("Dataset label is missing or does not match this pilot phase.")
if missing_scenarios:
    raise SystemExit(f"Pilot phase did not execute every declared scenario: {missing_scenarios}")
if not synthetic.get("enabled") or not synthetic.get("events_sent") or synthetic.get("events_failed"):
    raise SystemExit("Synthetic USEF events are missing or incomplete.")
PY
  cat "$generator_summary"
}

run_segment "acceptable" "background" 21600 20261205
run_segment "low_suspicion" "low_suspicion" 7200 20261206
run_segment "medium_suspicion" "medium_suspicion" 7200 20261207
run_segment "high_suspicion" "high_suspicion" 7200 20261208

echo
echo "12-hour labelled generator pilot completed."
echo "Review all four Sentinel manifests before any training or model calibration."
