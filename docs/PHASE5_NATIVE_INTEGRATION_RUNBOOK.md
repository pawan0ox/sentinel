# Phase 5 owner-operated Kali audit smoke

Phase 5 changes the policy listener, SQLite journal, API and dashboard. It introduces no native event collector, delivery change or OS executor. Rerunning the Phase 3 matrix or Phase 4 network smoke is outside the verification scope. This short ordinary-user smoke checks that real native process evidence reaches the evidence-aware policy, SQLite and clean shutdown. Authorization is exercised by deterministic WSL tests and mocks. The native run does not require setting either API token or authorizing any OS response.

On WSL, verify source and candidate manifest before transferring. Use the published [candidate seal](../benchmark-results/phase5-policy-20261203/CANDIDATE_SHA256SUMS) as the independent digest anchor.

```bash
cd /mnt/d/skills/Sentinel
seal=benchmark-results/phase5-policy-20261203/CANDIDATE_SHA256SUMS
sha256sum -c "$seal"
sha256sum -c scripts/native_validation/phase5_policy_candidate_20261203.sha256
```

On Kali, use a normal user and a local filesystem. The source share is read only for this workflow. Install dependencies in a normal-user Python environment beforehand, if missing, with `python3 -m venv "$HOME/.venvs/sentinel"` and `"$HOME/.venvs/sentinel/bin/python" -m pip install -r /media/sf_Sentinel/requirements-dev.txt`. The harmless service requires `cc` and `/bin/dash`. Disconnect any unrelated experimental workloads before starting.

```bash
(
  set -euo pipefail
  umask 077
  source_dir=/media/sf_Sentinel
  evidence_dir=/media/sf_SentinelEvidence
  py="${SENTINEL_VENV:-$HOME/.venvs/sentinel}/bin/python"
  manifest=scripts/native_validation/phase5_policy_candidate_20261203.sha256
  seal=benchmark-results/phase5-policy-20261203/CANDIDATE_SHA256SUMS
  test "$(id -u)" -gt 0
  test -x "$py"
  command -v cc
  test -x /bin/dash
  mkdir -p "$HOME/sentinel-validation"
  session=$(mktemp -d "$HOME/sentinel-validation/phase5-audit-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
  printf 'Evidence session %s\n' "$session"
  {
    uname -a
    id
    "$py" -V
    "$py" -m pip check
    findmnt -T "$session"
    cat /proc/self/timens_offsets
  } > "$session/environment.log"
  mkdir "$session/source"
  (
    cd "$source_dir"
    sha256sum -c "$seal" > "$session/source-manifest.log"
    sha256sum -c "$manifest" > "$session/source-verification.log"
    awk '{print $2}' "$manifest"
    printf '%s\n' "$manifest" "$seal"
  ) > "$session/transfer-files.txt"
  rsync -a --files-from="$session/transfer-files.txt" "$source_dir/" "$session/source/"
  cd "$session/source"
  sha256sum -c "$seal" >> "$session/source-manifest.log"
  sha256sum -c "$manifest" > "$session/destination-before.log"
  expected=$(awk 'NR==1 {print $1}' "$seal")
  set +e
  timeout --signal=INT --kill-after=15s 75s "$py" -B scripts/phase5/native_audit_smoke.py \
    --out "$session/smoke" --manifest-sha256 "$expected" 2>&1 | tee "$session/smoke.log"
  code=( "${PIPESTATUS[@]}" )
  set -e
  printf 'runner=%s\nlogging=%s\n' "${code[0]}" "${code[1]}" > "$session/exit-status.txt"
  if sha256sum -c "$manifest" > "$session/destination-after.log"; then
    printf 'source_after=0\n' >> "$session/exit-status.txt"
  else
    printf 'source_after=failed\n' >> "$session/exit-status.txt"
  fi
  cd "$session"
  name=${session##*/}
  archive=$name.tar.gz
  tar --exclude='./source' --exclude="./$archive" -czf "$archive" .
  sha256sum "$archive" > SHA256SUMS
  sha256sum -c SHA256SUMS
  mkdir "$evidence_dir/$name"
  cp "$archive" SHA256SUMS "$evidence_dir/$name/"
  (cd "$evidence_dir/$name" && sha256sum -c SHA256SUMS)
  printf 'Exported to %s\n' "$evidence_dir/$name"
)
```

This creates a fresh local source directory for each session, leaving existing Kali checkouts intact. Review both exit status records and every gate in `smoke/acceptance.json`. Require a verified CN_PROC self-test, exact owned SEN-103, an evidence-aware audit observation in SQLite, zero containment executions or workflow reservations, and empty pending counts after shutdown. Preserve incomplete or interrupted runs. If needed, use Ctrl+C and keep the printed local session directory even if export did not finish. Review SHA-256 on the Windows share from WSL and keep the archive outside the repository. Native smoke success would verify this audit path only. It would not establish that real containment or additional attribution capabilities are safe.
