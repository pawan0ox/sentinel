# Phase 4 owner-operated native integration

The candidate requires one bounded smoke session on an ordinary-user Kali VM with a working CN_PROC namespace, Python 3.11+ and the existing dependencies. Full WSL regression exercises the default pipeline and the contextual profile. The Phase 4 changes touch opt-in Context and Detection, incident episode matching and a small adjacency cleanup. Collector internals, continuity generation, native thread ownership, raw normalization, USEF and SQLite schemas are unchanged. The staged smoke workload is the native gate for this batch. The full Phase 3 experimental matrix need not be repeated.

## Verify and transfer

Use the finalized Phase 4 manifest and digest from the development checkpoint. Verify the source share before touching the local checkout. Archive existing destination files within a fresh session and verify that inventory. Run on the local filesystem. Set the source mount as appropriate for the existing Kali VM.

```bash
set -euo pipefail
umask 077
src=/media/sf_Sentinel
dst=/home/kali/Sentinel
manifest=scripts/native_validation/phase4_context_candidate_20261203.sha256
expected='replace-with-the-digest-from-the-development-checkpoint'
test "${#expected}" -eq 64
test "$(id -u)" -ne 0
test -d "$dst"
(cd "$src" && printf '%s  %s\n' "$expected" "$manifest" | sha256sum -c - && sha256sum -c "$manifest")
mkdir -p "$HOME/sentinel-validation"
session=$(mktemp -d "$HOME/sentinel-validation/phase4-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
mkdir "$session/backup"
awk '{print $2}' "$src/$manifest" > "$session/transfer.list"
printf '%s\n' "$manifest" >> "$session/transfer.list"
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
  (cd "$session/backup" && sha256sum --quiet -c ../backup.sha256)
fi
while IFS= read -r file; do
  mkdir -p "$dst/$(dirname "$file")"
  cp -p "$src/$file" "$dst/$file"
done < "$session/transfer.list"
cd "$dst"
printf '%s  %s\n' "$expected" "$manifest" | sha256sum -c -
sha256sum -c "$manifest" > "$session/source-before.log"
printf 'Session %s\n' "$session"
```

## Run the smoke once

```bash
export SENTINEL_PYTHON=${SENTINEL_PYTHON:-python3}
{
  uname -a
  findmnt -T "$PWD"
  cat /proc/self/timens_offsets
  type cc
  "$SENTINEL_PYTHON" --version
  "$SENTINEL_PYTHON" -c 'import fastapi, pydantic, yaml, uvicorn'
} 2>&1 | tee "$session/environment.log"
(set -o noclobber; date -u > "$session/smoke.started")
if timeout --signal=INT 45 "$SENTINEL_PYTHON" -B scripts/phase4/native_smoke.py \
  --out "$session/native" > "$session/native.log" 2>&1; then
  smoke_exit=0
else
  smoke_exit=$?
fi
printf '%s\n' "$smoke_exit" > "$session/native.exit"
sha256sum -c "$manifest" > "$session/source-after.log"
cat "$session/native.log"
```

Review `native/smoke.json`. Verify connector self-test, exact service ancestry and persisted SEN-103 evidence, the loopback connection, absence of executed responses, and completed shutdown. The process experiment runs a test-owned executable and a harmless three-second timer. The loopback traffic stays local. Socket ownership without verified starttime is expected to remain unqualified for SEN-105. The optional physical USB test is a separate observation of harmless insertion/removal if VM passthrough is available. Recorded device observations or counts alone do not establish validated physical USB correlation. Preserve incomplete evidence if a gate fails.

## View persisted evidence and export

After the smoke, serve its database read-only on port 8765 with a temporary config. If the dashboard was built on this host, the API also serves it. Alternatively use Vite in a second terminal from a Linux dependency checkout and open `http://127.0.0.1:5173`.

```bash
"$SENTINEL_PYTHON" - "$session/native/smoke.db" "$session/read-only.yaml" <<'PY'
from pathlib import Path
import sys
import yaml

with Path(sys.argv[2]).open("x") as out:
    yaml.safe_dump({"storage": {"path": sys.argv[1]}}, out)
PY
env -u SENTINEL_API_TOKEN "$SENTINEL_PYTHON" -B -m sentinel --config "$session/read-only.yaml" api
```

Review the incident evidence, exact key, score and collector outcome. After stopping the API, export the new session from Kali local disk to the evidence mount. Check the archive on both sides and keep the original. Omit the backup directory from a team export if only the owner should hold the pre-transfer files.

```bash
export_dir="/media/sf_SentinelEvidence/${session##*/}"
local_export=$(mktemp -d "$HOME/sentinel-validation/phase4-export-XXXXXX")
tar -czf "$local_export/phase4-native-smoke.tar.gz" -C "$session" .
(cd "$local_export" && sha256sum phase4-native-smoke.tar.gz > SHA256SUMS && sha256sum -c SHA256SUMS)
mkdir "$export_dir"
cp -p "$local_export/"{phase4-native-smoke.tar.gz,SHA256SUMS} "$export_dir/"
(cd "$export_dir" && sha256sum -c SHA256SUMS)
```

On WSL, verify the new export with `(cd /mnt/d/skills/Sentinel_evidence/<exact-export-session> && sha256sum -c SHA256SUMS)`. Record the verified native results separately from fixture replay and the accepted Phase 3 campaign.
