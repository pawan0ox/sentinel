#!/usr/bin/env bash
# Owner-operated correction. It never reruns the historical Phase 3 matrix.
set -euo pipefail
umask 077
src=/media/sf_Sentinel
dst=/home/kali/Sentinel
export_base=/media/sf_SentinelEvidence
manifest=scripts/native_validation/phase4_native_smoke_corrective_candidate_20261203.sha256
expected=0a13d3cb49a321ff3f04815d0bb8140656c9bba02c49d68a6a1d4664c71c78b1
py=${SENTINEL_PYTHON:-python3}
test "$(uname -s)" = Linux
test "$(id -u)" -ne 0
case "$(uname -r)" in *[Mm]icrosoft*|*WSL*) echo 'Run on native Kali'; exit 3;; esac
mountpoint -q "$src"
mountpoint -q "$export_base"
test -d "$dst" && test -w "$dst"
test "$(findmnt -n -o FSTYPE -T "$dst")" = ext4
mkdir -p "$HOME/sentinel-validation"
session=$(mktemp -d "$HOME/sentinel-validation/phase4-corrected-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
printf 'Native session %s\n' "$session"
mkdir "$session/backup"
{
  date -u
  uname -a
  nproc
  free -h
  findmnt -T "$dst"
  cat /proc/self/timens_offsets
  command -v cc
  "$py" --version
  "$py" -c 'import fastapi, pydantic, yaml, uvicorn'
} > "$session/environment.log" 2>&1
printf '%s  %s\n' "$expected" "$manifest" > "$session/candidate.sha256"
(cd "$src" && sha256sum -c "$session/candidate.sha256" && sha256sum -c "$manifest") > "$session/source-share.log"
awk '{print $2}' "$src/$manifest" > "$session/transfer.list"
test "$(wc -l < "$session/transfer.list")" -eq 173
printf '%s\n' "$manifest" >> "$session/transfer.list"
: > "$session/previously-absent.txt"
while IFS= read -r file; do
  if test -f "$dst/$file"; then
    mkdir -p "$session/backup/$(dirname "$file")"
    cp -p "$dst/$file" "$session/backup/$file"
    cmp "$dst/$file" "$session/backup/$file"
  else
    printf '%s\n' "$file" >> "$session/previously-absent.txt"
  fi
done < "$session/transfer.list"
(cd "$session/backup" && find . -type f -print0 | sort -z | xargs -0r sha256sum) > "$session/backup.sha256"
if test -s "$session/backup.sha256"; then
  (cd "$session/backup" && sha256sum -c ../backup.sha256) > "$session/backup-verification.log"
fi
while IFS= read -r file; do
  mkdir -p "$dst/$(dirname "$file")"
  cp -p "$src/$file" "$dst/$file"
done < "$session/transfer.list"
cd "$dst"
{ sha256sum -c "$session/candidate.sha256" && sha256sum -c "$manifest"; } > "$session/source-before.log"
(set -o noclobber; date -u > "$session/smoke.started")
if timeout --signal=INT --kill-after=5s 60s "$py" -B scripts/phase4/native_smoke.py \
    --out "$session/native" --manifest-sha256 "$expected" > "$session/native.log" 2>&1; then
  native_exit=0
else
  native_exit=$?
fi
printf '%s\n' "$native_exit" > "$session/native.exit"
if { sha256sum -c "$session/candidate.sha256" && sha256sum -c "$manifest"; } > "$session/source-after.log" 2>&1; then
  after_exit=0
else
  after_exit=$?
fi
printf '%s\n' "$after_exit" > "$session/source-after.exit"
cat "$session/native.log"
if "$py" - "$session/native/smoke.json" "$native_exit" "$after_exit" > "$session/gate-review.log" 2>&1 <<'PY'
import json
from pathlib import Path
import sys

report_path, native, source = sys.argv[1:]
with Path(report_path).open() as stream:
    report = json.load(stream)
for key, passed in report["gates"].items():
    print(f"{'PASS' if passed is True else 'FAIL'} {key}")
print(f"Persisted loopback matches {report['loopback_observations']}")
assert report["schema"] == "sentinel-phase4-native-smoke-v2"
assert len(report["gates"]) == 14 and all(v is True for v in report["gates"].values())
assert report["pass"] is True and native == source == "0"
PY
then review_exit=0
else review_exit=$?
fi
printf '%s\n' "$review_exit" > "$session/gate-review.exit"
cat "$session/gate-review.log"

local_export=$(mktemp -d "$HOME/sentinel-validation/export-${session##*/}-XXXXXX")
archive=phase4-native-smoke.tar.gz
tar -czf "$local_export/$archive" -C "$session" .
(cd "$local_export" && sha256sum "$archive" > SHA256SUMS && sha256sum -c SHA256SUMS)
export_dir="$export_base/${session##*/}"
mkdir "$export_dir"
cp -p "$local_export/$archive" "$local_export/SHA256SUMS" "$export_dir/"
(cd "$export_dir" && sha256sum -c SHA256SUMS)
printf 'Verified export %s\n' "$export_dir"
if test "$native_exit" -eq 0 && test "$after_exit" -eq 0 && test "$review_exit" -eq 0; then
  printf 'Native smoke gates passed. Preserve and independently review the export.\n'
else
  printf 'Native smoke incomplete or failed. Evidence preserved. Stop for review.\n' >&2
  exit 2
fi
