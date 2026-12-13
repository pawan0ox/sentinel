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

# Override these values for shorter validation runs; defaults preserve the 12-hour pilot.
ACCEPTABLE_SECONDS="${TPAD_ACCEPTABLE_SECONDS:-21600}"
LOW_SECONDS="${TPAD_LOW_SECONDS:-7200}"
MEDIUM_SECONDS="${TPAD_MEDIUM_SECONDS:-7200}"
HIGH_SECONDS="${TPAD_HIGH_SECONDS:-7200}"

validate_duration() {
  local name="$1" value="$2"
  if [[ ! "$value" =~ ^[1-9][0-9]*$ ]]; then
    echo "$name must be a positive whole number of seconds (received: $value)" >&2
    exit 2
  fi
}

validate_duration TPAD_ACCEPTABLE_SECONDS "$ACCEPTABLE_SECONDS"
validate_duration TPAD_LOW_SECONDS "$LOW_SECONDS"
validate_duration TPAD_MEDIUM_SECONDS "$MEDIUM_SECONDS"
validate_duration TPAD_HIGH_SECONDS "$HIGH_SECONDS"
TOTAL_GENERATOR_SECONDS=$((ACCEPTABLE_SECONDS + LOW_SECONDS + MEDIUM_SECONDS + HIGH_SECONDS))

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
  local before_sessions
  before_sessions="$(find "$DATA_ROOT" -mindepth 1 -maxdepth 1 -type d -print 2>/dev/null | sort || true)"

  echo
  echo "=== Starting $label phase ($duration seconds) ==="
  python3 -m sentinel --config "$CONFIG" run --duration "$((duration + 60))" --no-api \
    >"$sentinel_log" 2>&1 &
  SENTINEL_PID=$!

  # Select only a directory that did not exist before this Sentinel process started.
  for _ in $(seq 1 120); do
    local -a new_sessions=()
    while IFS= read -r candidate; do
      [[ -z "$candidate" ]] && continue
      if ! grep -Fqx -- "$candidate" <<<"$before_sessions"; then
        new_sessions+=("$candidate")
      fi
    done < <(find "$DATA_ROOT" -mindepth 1 -maxdepth 1 -type d -print 2>/dev/null | sort)

    if (( ${#new_sessions[@]} > 1 )); then
      echo "More than one new dataset directory appeared; refusing ambiguous session selection:" >&2
      printf '  %s\n' "${new_sessions[@]}" >&2
      return 1
    fi
    if (( ${#new_sessions[@]} == 1 )) && [[ -f "${new_sessions[0]}/events.jsonl" ]]; then
      session_dir="${new_sessions[0]}"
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
    echo "Timed out waiting for a newly created Sentinel dataset session. Log: $sentinel_log" >&2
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
    --synthetic-socket "$SYNTHETIC_SOCKET" \
    --seed "$seed" >"$generator_summary"

  local generator_run_id
  generator_run_id="$(python3 - "$generator_summary" <<'PY'
import json
import sys
from pathlib import Path

summary = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
sent = summary.get("synthetic_events_sent", 0)
failed = summary.get("synthetic_events_failed", 0)
run_id = summary.get("run_id")
print("Synthetic USEF delivery:", {"run_id": run_id, "sent": sent, "failed": failed}, file=sys.stderr)
if not isinstance(run_id, str) or len(run_id) != 10:
    raise SystemExit("Generator summary has no valid run_id.")
if sent <= 0 or failed:
    raise SystemExit("Synthetic USEF delivery was incomplete; do not accept this pilot phase.")
print(run_id)
PY
)"
  echo "Generator run ID: $generator_run_id"

  echo "Generator finished. Waiting for Sentinel to finalize the labelled manifest..."
  wait "$SENTINEL_PID"
  SENTINEL_PID=""
  echo "Phase complete: $label"
  echo "Dataset: $session_dir"
  echo "Generator summary: $generator_summary"
  echo "Sentinel log: $sentinel_log"

  python3 - "$session_dir/manifest.json" "$label" "$generator_run_id" <<'PY'
import json
import sys
from pathlib import Path

manifest_path = Path(sys.argv[1])
expected = sys.argv[2]
expected_run_id = sys.argv[3]
manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
collection = manifest.get("collection") or {}
scenario_ids = set(collection.get("scenario_ids") or [])
completed = {
    item.get("scenario_id") for item in collection.get("scenario_runs", [])
    if item.get("status") == "completed"
}
missing_scenarios = sorted(scenario_ids - completed)
synthetic = collection.get("synthetic_ingress") or {}
checks = {
    "quality": manifest.get("quality"),
    "review_status": manifest.get("review_status"),
    "collection_run_id": collection.get("run_id"),
    "expected_run_id": expected_run_id,
    "run_id_matches": collection.get("run_id") == expected_run_id,
    "risk_category": collection.get("risk_category"),
    "training_partition": collection.get("training_partition"),
    "label_matches_phase": collection.get("risk_category") == expected,
    "missing_scenarios": missing_scenarios,
    "synthetic_events_sent": synthetic.get("events_sent"),
    "synthetic_events_failed": synthetic.get("events_failed"),
}
print("Manifest check:", checks)
if collection.get("run_id") != expected_run_id:
    raise SystemExit("Collection label run_id does not match this generator run.")
if collection.get("risk_category") != expected:
    raise SystemExit("Dataset label is missing or does not match this pilot phase.")
if missing_scenarios:
    raise SystemExit(f"Pilot phase did not execute every declared scenario: {missing_scenarios}")
if not synthetic.get("enabled") or not synthetic.get("events_sent") or synthetic.get("events_failed"):
    raise SystemExit("Synthetic USEF events are missing or incomplete.")
PY

  # Cleanup only after Sentinel has stopped and the manifest has passed validation.
  python3 -m sentinel.tpad.dataset.benign_activity \
    --workspace "$WORKSPACE" --cleanup-run-id "$generator_run_id"
  cat "$generator_summary"
}

echo "Configured generator time: $TOTAL_GENERATOR_SECONDS seconds; Sentinel adds a 60-second finalization window per phase."
run_segment "acceptable" "background" "$ACCEPTABLE_SECONDS" 20261205
run_segment "low_suspicion" "low_suspicion" "$LOW_SECONDS" 20261206
run_segment "medium_suspicion" "medium_suspicion" "$MEDIUM_SECONDS" 20261207
run_segment "high_suspicion" "high_suspicion" "$HIGH_SECONDS" 20261208

echo
echo "Labelled generator pilot completed."
echo "Review all four Sentinel manifests before any training or model calibration."
