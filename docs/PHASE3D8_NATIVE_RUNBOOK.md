# Owner-operated Phase 3 final Kali validation

Run one full campaign as an ordinary user in the existing Kali checkout. Keep the VM and host awake. Use Kali's local filesystem for execution and evidence, and read the Windows source share without writing to it. The recovered VM has four online CPUs and approximately 5.9 GiB RAM. The resource-limited attempt used two CPUs and 5.87 GiB, and an earlier reference used 4.79 GiB. Record the new environment and keep its performance results separate from those baselines.

A fresh N2 is mandatory. The passing native N2 from the two-CPU campaign belongs to the v2 source and cannot verify this runner revision or the four-CPU execution environment. The previous focused passes are part of the archived record. Use this single full execution for clean preflight, current regression and the 39 native and two controlled workloads.

## 1. Verify the source in WSL

Use the release digest in the [resource recovery report](PHASE3D8_RESOURCE_RECOVERY.md). Copy the same value to the Kali shell in §2.

```bash
cd /mnt/d/skills/Sentinel
export SENTINEL_MANIFEST=scripts/native_validation/phase3d8_resource_recovery_candidate_manifest.sha256
export SENTINEL_EXPECTED_MANIFEST='replace-with-the-release-digest'
test "${#SENTINEL_EXPECTED_MANIFEST}" -eq 64 &&
  printf '%s  %s\n' "$SENTINEL_EXPECTED_MANIFEST" "$SENTINEL_MANIFEST" | sha256sum -c - &&
  sha256sum --quiet -c "$SENTINEL_MANIFEST"
```

## 2. Prepare Kali, back up and transfer

Open an interactive Bash shell. Use the existing Sentinel Python environment. Set `SENTINEL_PYTHON` to its interpreter path if it differs from `python3`.

```bash
set -euo pipefail
umask 077
export SENTINEL_SRC=/media/sf_Sentinel
export SENTINEL_DST=/home/kali/Sentinel
export SENTINEL_EXPORT=/media/sf_SentinelEvidence
export SENTINEL_MANIFEST=scripts/native_validation/phase3d8_resource_recovery_candidate_manifest.sha256
export SENTINEL_EXPECTED_MANIFEST='replace-with-the-verified-release-digest'
export SENTINEL_PYTHON=${SENTINEL_PYTHON:-python3}

test "$(id -u)" -ne 0
test "${#SENTINEL_EXPECTED_MANIFEST}" -eq 64
mountpoint -q "$SENTINEL_SRC"
mountpoint -q "$SENTINEL_EXPORT"
test -w "$SENTINEL_DST"
mkdir -p "$HOME/sentinel-validation"
export SENTINEL_SESSION
SENTINEL_SESSION=$(mktemp -d "$HOME/sentinel-validation/phase3-final-resource-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
export SENTINEL_RUN="${SENTINEL_SESSION##*/}"
printf 'Local session %s\n' "$SENTINEL_SESSION"
mkdir "$SENTINEL_SESSION/kali-backup" "$SENTINEL_SESSION/results"
{
  date -u
  uname -a
  "$SENTINEL_PYTHON" --version
  printf 'Online CPUs: %s\n' "$(getconf _NPROCESSORS_ONLN)"
  free -h
  cat /proc/loadavg /proc/self/timens_offsets
  readlink /proc/self/ns/time
  awk '/^NSpid:/{print}' /proc/self/status
  findmnt -T "$SENTINEL_DST"
  findmnt -T "$SENTINEL_SRC"
  command -v cc || command -v gcc
  "$SENTINEL_PYTHON" -c 'import pytest, pydantic, yaml, fastapi, uvicorn, httpx'
} 2>&1 | tee "$SENTINEL_SESSION/environment.log"
test "$(getconf _NPROCESSORS_ONLN)" -eq 4
command -v cc >/dev/null || command -v gcc >/dev/null

printf '%s  %s\n' "$SENTINEL_EXPECTED_MANIFEST" "$SENTINEL_MANIFEST" > "$SENTINEL_SESSION/candidate.sha256"
(cd "$SENTINEL_SRC" && sha256sum -c "$SENTINEL_SESSION/candidate.sha256" &&
  sha256sum -c "$SENTINEL_MANIFEST") > "$SENTINEL_SESSION/source-verification.log" 2>&1
awk '{print $2}' "$SENTINEL_SRC/$SENTINEL_MANIFEST" > "$SENTINEL_SESSION/transfer.list"
printf '%s\n' "$SENTINEL_MANIFEST" >> "$SENTINEL_SESSION/transfer.list"

: > "$SENTINEL_SESSION/previously-absent.txt"
while IFS= read -r path; do
  if test -f "$SENTINEL_DST/$path"; then
    mkdir -p "$SENTINEL_SESSION/kali-backup/$(dirname "$path")"
    cp -p "$SENTINEL_DST/$path" "$SENTINEL_SESSION/kali-backup/$path"
    cmp "$SENTINEL_DST/$path" "$SENTINEL_SESSION/kali-backup/$path"
  else
    printf '%s\n' "$path" >> "$SENTINEL_SESSION/previously-absent.txt"
  fi
done < "$SENTINEL_SESSION/transfer.list"
(cd "$SENTINEL_SESSION/kali-backup" && find . -type f -print0 | sort -z | xargs -0r sha256sum) > "$SENTINEL_SESSION/kali-backup.sha256"
(cd "$SENTINEL_SESSION/kali-backup" && if test -s ../kali-backup.sha256; then sha256sum -c ../kali-backup.sha256; fi)

while IFS= read -r path; do
  mkdir -p "$SENTINEL_DST/$(dirname "$path")"
  cp -p "$SENTINEL_SRC/$path" "$SENTINEL_DST/$path"
done < "$SENTINEL_SESSION/transfer.list"
cd "$SENTINEL_DST"
{ sha256sum -c "$SENTINEL_SESSION/candidate.sha256"
  sha256sum -c "$SENTINEL_MANIFEST"
} > "$SENTINEL_SESSION/kali-source-verification.log" 2>&1
```

Confirm that `environment.log` identifies Kali, four CPUs, approximately 6 GB RAM, the expected Python and a local checkout filesystem. Stop on a dependency, integrity, backup or transfer failure and keep the session artifacts.

## 3. Verify the plan and execute once

```bash
cd "$SENTINEL_DST"
test ! -e "$SENTINEL_SESSION/plan-only.log"
"$SENTINEL_PYTHON" scripts/native_validation/phase3d8_native_runner.py --mode plan-only \
  --out-root "$SENTINEL_SESSION/results" | tee "$SENTINEL_SESSION/plan-only.log"
SENTINEL_PLAN_DIR=$("$SENTINEL_PYTHON" -c 'import json, sys; print(json.load(open(sys.argv[1]))["output"])' \
  "$SENTINEL_SESSION/plan-only.log")
(cd "$SENTINEL_PLAN_DIR" && sha256sum -c SHA256SUMS)
"$SENTINEL_PYTHON" - "$SENTINEL_PLAN_DIR/plan.json" "$SENTINEL_MANIFEST" <<'PY'
import json
import sys

with open(sys.argv[1]) as stream:
    p = json.load(stream)
assert p["manifest_path"] == sys.argv[2]
assert set(p["selected_families"]) == set(p["mandatory"]) == {f"N{i}" for i in range(1, 11)}
assert p["seed"] == 20261202 and len(p["native"]) == 39 and len(p["synthetic"]) == 2
assert p["scheduled_workload_creations"] == 3748 and p["estimated_peak_children"] == 100
assert p["full_campaign_regression"] == "fresh_same_campaign"
assert p["resource_policy"] == dict(max_children=100, minimum_mem_available_kib=524288,
    load_per_online_cpu=2, poll_interval_s=15, max_episode_s=180, max_cumulative_s=300)
assert p["max_duration_s"] == 3600 and p["preflight_regression_timeout_s"] == 900
print("Plan verified: N1–N10, 39 native workloads and two controlled campaigns")
PY
(set -o noclobber; printf '%s\n' "$SENTINEL_PLAN_DIR" > "$SENTINEL_SESSION/plan.verified")
```

After the plan checks pass, run the following block once. The start marker prevents duplicate execution in the same session. Keep this first terminal attached to the runner.

```bash
cd "$SENTINEL_DST"
test -s "$SENTINEL_SESSION/plan.verified"
(set -o noclobber; date -u > "$SENTINEL_SESSION/runner.started")
printf 'Progress log %s/runner.log\n' "$SENTINEL_SESSION"
if "$SENTINEL_PYTHON" scripts/native_validation/phase3d8_native_runner.py \
  --mode full --out-root "$SENTINEL_SESSION/results" > "$SENTINEL_SESSION/runner.log" 2>&1; then
  runner_status=0
else
  runner_status=$?
fi
printf '%s\n' "$runner_status" > "$SENTINEL_SESSION/runner.exit"
tail -n 25 "$SENTINEL_SESSION/runner.log"
find "$SENTINEL_SESSION/results" -name acceptance.json -print
```

Open a second terminal for read-only progress. Use the exact session printed in §2. During N2, the first progress line gives the invocation directory used by the optional log tail. N2 can be silent in the main progress log while its own pytest log continues to advance.

```bash
SENTINEL_SESSION='/home/kali/sentinel-validation/replace-with-the-exact-session-name'
tail -F "$SENTINEL_SESSION/runner.log"
# For the N2 output, use the exact invocation directory from the first progress line.
tail -F "$SENTINEL_SESSION/results/replace-with-the-exact-invocation-directory/logs/native_regression.log"
```

To stop execution, press Ctrl+C once in the first terminal and let the runner finish recording the interruption and cleaning up its own subprocess group. Ctrl+C in the monitoring terminal stops the monitor. If shutdown prevents finalization, preserve the partial session and note which files are absent. Avoid launching another campaign automatically.

Inspect `acceptance.json`, `native_regression.xml`, `plan.json`, `resource_recovery.json`, command logs and `SHA256SUMS` in the full invocation. Exit 0 requires passing independent acceptance. Exit 2 covers incomplete, failed or unobserved objectives, including sustained pressure. Exit 3 signals a precondition, integrity or N2 problem, and 130 records interruption when finalization succeeds. A valid resource journal can record a blocked campaign. Check all N1–N10 gates and both controlled campaigns. N6 requires actual ENOBUFS and a still-live independently matched anchor verified in the same epoch. Native PID reuse and a six-hour soak remain optional. Preserve and stop on any nonpass outcome.

## 4. Archive locally and export

Use this section after the runner has stopped writing, including after a failed or interrupted gate. To resume export in a new shell, set `SENTINEL_SESSION` to the existing local path and `SENTINEL_EXPORT=/media/sf_SentinelEvidence`.

```bash
set -euo pipefail
umask 077
export SENTINEL_RUN="${SENTINEL_SESSION##*/}"
export SENTINEL_EXPORT_RUN="$SENTINEL_EXPORT/$SENTINEL_RUN"
local_archive=$(mktemp -d "$(dirname "$SENTINEL_SESSION")/export-$SENTINEL_RUN-XXXXXX")
printf 'Local evidence archive %s\n' "$local_archive"
tar -czf "$local_archive/final-native-evidence.tar.gz" -C "$SENTINEL_SESSION" .
(cd "$local_archive" && sha256sum final-native-evidence.tar.gz > SHA256SUMS && sha256sum -c SHA256SUMS)
mkdir "$SENTINEL_EXPORT_RUN"
cp -p "$local_archive/final-native-evidence.tar.gz" "$local_archive/SHA256SUMS" "$SENTINEL_EXPORT_RUN/"
(cd "$SENTINEL_EXPORT_RUN" && sha256sum -c SHA256SUMS)
```

## 5. Verify and independently aggregate from WSL

```bash
set -euo pipefail
cd /mnt/d/skills/Sentinel
SENTINEL_RUN='replace-with-the-exact-session-name'
export_dir="/mnt/d/skills/Sentinel_evidence/$SENTINEL_RUN"
(cd "$export_dir" && sha256sum -c SHA256SUMS)
analysis=$(mktemp -d "/tmp/$SENTINEL_RUN-analysis-XXXXXX")
python3 - "$export_dir/final-native-evidence.tar.gz" "$analysis" <<'PY'
import sys
import tarfile

with tarfile.open(sys.argv[1]) as archive:
    archive.extractall(sys.argv[2], filter="data")
PY
while IFS= read -r -d '' inventory; do
  if test -s "$inventory"; then
    (cd "$(dirname "$inventory")" && sha256sum -c "$(basename "$inventory")")
  fi
done < <(find "$analysis/results" -name SHA256SUMS -print0)
sha256sum -c "$analysis/candidate.sha256"
(cd "$analysis/kali-backup" && if test -s ../kali-backup.sha256; then sha256sum -c ../kali-backup.sha256; fi)

full_invocation=$(python3 - "$analysis/results" <<'PY'
import json
from pathlib import Path
import sys

runs = [p.parent for p in Path(sys.argv[1]).glob("*/plan.json")
        if json.loads(p.read_text())["mode"] == "full"]
if len(runs) != 1:
    raise SystemExit("Expected one full invocation. Preserve the partial session for review.")
print(runs[0])
PY
)
manifest=scripts/native_validation/phase3d8_resource_recovery_candidate_manifest.sha256
if test -f "$full_invocation/${manifest##*/}"; then
  cmp "$manifest" "$full_invocation/${manifest##*/}"
fi
if python3 -B scripts/native_validation/phase3d8_native_runner.py --mode aggregate \
  --experiment-dir "$full_invocation" --report "$analysis/independent-acceptance.json"; then
  aggregate_status=0
else
  aggregate_status=$?
fi
printf 'Aggregation exit %s. Review %s/independent-acceptance.json\n' "$aggregate_status" "$analysis"
```

Review the aggregate against the runner's report. Keep the source and archive hashes, the complete N2 result, all N6 evidence, the controlled cases and any unmet or unobserved conditions. The owner records an acceptance addendum and reviews the candidate before committing or releasing. If the campaign is incomplete, keep it as a separate evidence set and resume from the exact blocking objective.
