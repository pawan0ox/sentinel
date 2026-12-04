#!/usr/bin/env bash
# The owner runs this from native Kali. A plan-only invocation only prints the schedule.
set -euo pipefail
umask 077
shared=${SENTINEL_SOURCE_SHARE:-/media/sf_Sentinel}
if [[ "${1:-}" == --plan-only ]]; then
  cd "$shared"
  exec python3 -B -m scripts.phase7.campaign --mode native --plan-only
fi
if [[ "${1:-}" != --run ]]; then
  echo "Use --plan-only or --run." >&2
  exit 2
fi
if [[ $(id -u) == 0 || $(uname -sr | tr '[:upper:]' '[:lower:]') != linux* ||
      $(uname -r | tr '[:upper:]' '[:lower:]') == *microsoft* ]]; then
  echo "This campaign requires ordinary-user native Linux." >&2
  exit 2
fi
py="${SENTINEL_VENV:-$HOME/.venvs/sentinel-phase7}/bin/python"
test -x "$py"
command -v rsync >/dev/null
session=$(mktemp -d "$HOME/sentinel-phase7-native-XXXXXX")
printf 'Private Phase 7 session %s\n' "$session"
test "$(findmnt -T "$session" -n -o FSTYPE)" = ext4
mkdir "$session/source"
manifest=scripts/native_validation/phase7_evaluation_candidate_20261203.sha256
seal=benchmark-results/phase7-development-20261203/CANDIDATE_SHA256SUMS
(
  cd "$shared"
  sha256sum -c "$seal"
  sha256sum -c "$manifest"
) > "$session/source-before.log"
(
  cd "$shared"
  awk '{print $2}' "$manifest"
  printf '%s\n' "$manifest" "$seal"
) > "$session/transfer-files.txt"
rsync -a --files-from="$session/transfer-files.txt" "$shared/" "$session/source/"
cd "$session/source"
sha256sum -c "$seal" > "$session/destination-seal.log"
sha256sum -c "$manifest" > "$session/destination-before.log"
expected=$(awk 'NR==1 {print $1}' "$seal")
{
  uname -sr
  nproc
  free -h
  "$py" --version
  "$py" -m pip check
  "$py" -m pip list --format=freeze
  cat /proc/self/timens_offsets
  findmnt -T "$session" -n -o FSTYPE
} > "$session/environment.log"
"$py" -B -c 'import pytest, httpx, sentinel'
set +e
"$py" -B -m scripts.phase7.campaign --mode native --out "$session/campaign" 2>&1 | tee "$session/progress.log"
statuses=( "${PIPESTATUS[@]}" )
set -e
printf 'orchestrator=%s\nlog=%s\n' "${statuses[0]}" "${statuses[1]}" > "$session/exit.txt"
post=()
if sha256sum -c "$seal" >> "$session/destination-seal.log" && sha256sum -c "$manifest" > "$session/destination-after.log"; then
  post+=(--source-verified)
fi
result=${statuses[0]}
if [[ "${statuses[1]}" != 0 && "$result" == 0 ]]; then
  result=2
fi
if "$py" -B -m scripts.phase7.native_review "$session" "$session/public-review" --candidate "$expected" --exit "$result" "${post[@]}"; then
  printf 'Mandatory native gates passed in this run. Review %s/public-review before export.\n' "$session"
else
  printf 'Native campaign incomplete or failed. Preserve %s and review its logs and summary.\n' "$session" >&2
  exit 2
fi
