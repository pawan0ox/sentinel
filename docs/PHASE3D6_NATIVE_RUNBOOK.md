# Phase 3D.6 Native Kali Runbook

**Purpose:** transfer the prepared candidate to the independent writable Kali checkout, run the bounded Phase 3D.6 native verification, and export checksummed evidence.  
**Native verification status at preparation:** not performed.  
**Windows source:** `D:\skills\Sentinel` (read-only VirtualBox share `/media/sf_Sentinel`).  
**Kali checkout:** `/home/kali/Sentinel`.  
**Evidence share:** `/media/sf_SentinelEvidence`, mapped on Windows to `D:\skills\Sentinel_evidence`.

This runbook never changes global kernel settings and never deletes unrelated files. The runner creates unique output directories and preserves failed runs. Execute commands from the Kali checkout unless stated otherwise.

## 1. Start and verify the Kali session

Start the owner's existing Kali VM from VirtualBox. Do not change PID limits, receive buffer sysctls, swap, or other global settings. In Kali:

```bash
set -euo pipefail
uname -a
python3 --version
mountpoint -q /media/sf_Sentinel && echo 'source share mounted'
mountpoint -q /media/sf_SentinelEvidence && echo 'evidence share mounted'
findmnt -T /media/sf_Sentinel
findmnt -T /media/sf_SentinelEvidence
test -d /media/sf_Sentinel/.git && echo 'source checkout visible'
test -d /home/kali/Sentinel && echo 'writable checkout exists'
test -w /home/kali/Sentinel && echo 'writable checkout confirmed'
```

If either share is not mounted or the checkout is not writable, stop before copying. Keep the source share read-only and retain the existing Kali checkout as the experiment destination.

## 2. Verify source and back up affected Kali files

Set explicit paths and a unique UTC evidence/run label:

```bash
export SENTINEL_SRC=/media/sf_Sentinel
export SENTINEL_DST=/home/kali/Sentinel
export SENTINEL_EVIDENCE=/media/sf_SentinelEvidence
export SENTINEL_RUN="phase3d6-$(date -u +%Y%m%dT%H%M%SZ)"
export SENTINEL_BACKUP="$HOME/Sentinel_backups/$SENTINEL_RUN"
mkdir -p "$SENTINEL_BACKUP" "$SENTINEL_EVIDENCE/$SENTINEL_RUN"
cd "$SENTINEL_SRC"
sha256sum -c scripts/native_validation/phase3d6_native_candidate_manifest.sha256 \
  | tee "$SENTINEL_EVIDENCE/$SENTINEL_RUN/source-manifest-verification.txt"
```

The expected result is every listed source entry `OK`. Preserve this output in the evidence directory. Do not use the Phase 3D.5 or Batch 1/2 manifests for the current candidate; they are historical and must remain unchanged.

Back up the existing manifest and any existing files it lists before transferring the candidate.

```bash
cd "$SENTINEL_SRC"
manifest_rel=scripts/native_validation/phase3d6_native_candidate_manifest.sha256
if [ -f "$SENTINEL_DST/$manifest_rel" ]; then
  mkdir -p "$SENTINEL_BACKUP/scripts/native_validation"
  cp -p -- "$SENTINEL_DST/$manifest_rel" "$SENTINEL_BACKUP/$manifest_rel"
fi
while read -r hash rel; do
  [ -n "$hash" ] || continue
  if [ -f "$SENTINEL_DST/$rel" ]; then
    mkdir -p "$SENTINEL_BACKUP/$(dirname "$rel")"
    cp -p -- "$SENTINEL_DST/$rel" "$SENTINEL_BACKUP/$rel"
  fi
done < "$manifest_rel"
```

Record the backup inventory and checksums:

```bash
(cd "$SENTINEL_BACKUP" && find . -type f -print0 | sort -z | xargs -0 -r sha256sum) \
  > "$SENTINEL_EVIDENCE/$SENTINEL_RUN/kali-backup.sha256"
cp -a -- "$SENTINEL_BACKUP" "$SENTINEL_EVIDENCE/$SENTINEL_RUN/kali-backup"
(cd "$SENTINEL_EVIDENCE/$SENTINEL_RUN/kali-backup" && sha256sum -c ../kali-backup.sha256)
```

## 3. Transfer the manifest and candidate files

Copy the candidate manifest and each file it lists from the source share into the independent checkout.

```bash
cd "$SENTINEL_SRC"
while read -r hash rel; do
  [ -n "$hash" ] || continue
  mkdir -p "$SENTINEL_DST/$(dirname "$rel")"
  cp -p -- "$SENTINEL_SRC/$rel" "$SENTINEL_DST/$rel"
done < "$manifest_rel"
cp -p -- "$SENTINEL_SRC/$manifest_rel" "$SENTINEL_DST/$manifest_rel"
cmp -- "$SENTINEL_SRC/$manifest_rel" "$SENTINEL_DST/$manifest_rel"
```

Verify the transferred candidate and preserve the result:

```bash
cd "$SENTINEL_DST"
sha256sum -c scripts/native_validation/phase3d6_native_candidate_manifest.sha256 \
  | tee "$SENTINEL_EVIDENCE/$SENTINEL_RUN/source-transfer-verification.txt"
cp -p -- scripts/native_validation/phase3d6_native_candidate_manifest.sha256 \
  "$SENTINEL_EVIDENCE/$SENTINEL_RUN/phase3d6_native_candidate_manifest.sha256"
```

If any row fails, do not execute the candidate. Re-copy only the affected manifest-listed file and verify again. Do not overwrite or remove historical benchmark directories. The runner uses a new timestamped `benchmark-results/phase3d6-native-*` directory.

## 4. Prepare a run configuration and verify the plan

The default plan uses seed `20261130`, five repetitions per comparative cell, at most 100 live child processes, and a 3,600-second campaign duration ceiling. Each child has an explicit timeout. Plan-only writes a randomized, fully recorded order but executes no experiment and is not native acceptance.

```bash
cd "$SENTINEL_DST"
python3 scripts/native_validation/phase3d6_native_runner.py \
  --mode plan-only --seed 20261130 --repetitions 5 --max-children 100 \
  --max-duration 3600 --command-timeout 900 \
  --out-root benchmark-results | tee "$SENTINEL_EVIDENCE/$SENTINEL_RUN/plan-only.json"
```

Review the generated plan and confirm the selected environment and load are appropriate. The plan shuffles native and synthetic blocks separately with a recorded seed; synthetic pressure is kept out of native timing blocks. The current all-experiment plan contains 33 native invocations, 19 synthetic campaigns, two preflight commands, and one regression command: 55 planned commands and an estimated 7,785 native process creations. Peak planned concurrency is capped at 100. The workload is bounded; a run may still be invalidated by resource limits, missing artifacts, source drift, or failed preflight. Invalid results remain in the evidence.

## 5. Run the complete native gate and planned campaign

The recommended one-session command is `full`. It verifies the candidate manifest, performs native preflight, runs native regression, executes all selected native and deterministic synthetic cells, and writes per-run aggregate/acceptance artifacts. Preflight and regression happen before the campaign. Plan-only above is a required planning artifact for this runbook but does not count as native verification.

```bash
cd "$SENTINEL_DST"
set -o pipefail
RUN_LOG="$SENTINEL_EVIDENCE/$SENTINEL_RUN/full-runner.json"
set +e
bash scripts/native_validation/phase3d6_native_validation.sh \
  --mode full --seed 20261130 --repetitions 5 --max-children 100 \
  --max-duration 3600 --command-timeout 900 \
  --out-root benchmark-results \
  | tee "$RUN_LOG"
RUNNER_EXIT="${PIPESTATUS[0]}"
set -e
RUN_DIR="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["output"])' "$RUN_LOG")"
printf 'Native run directory: %s\n' "$RUN_DIR"
printf '%s\n' "$RUNNER_EXIT" > "$SENTINEL_EVIDENCE/$SENTINEL_RUN/full-runner.exit"
```

The preflight records distro, kernel, Python, CPU, available memory, swap, load, PID namespace shape, CN_PROC support, native FORK/EXIT self-test, receive-buffer settings, socket identity data, `/proc/net/netlink` availability and header, and production instrumentation defaults plus explicit on/off construction. Reference: Kali Rolling, kernel `6.16.8+kali-amd64`, Python `3.14.7`, 2 vCPUs, approximately 4.79 GiB. Differences are reported with comparability impact; they are not silently accepted as identical. Sequence discontinuities remain advisory. A nonzero gap on an otherwise low-pressure preflight must be investigated, not automatically classified as collector failure or proven transport loss.

The runner stops before experiments if native Linux/PID namespace/CN_PROC/FORK-EXIT checks fail, source integrity fails, or the resource gate rejects the host. Preserve that failed output. Do not change global PID limits or kernel buffers to force a pass. The runner reports its unique `RUN_DIR`; this is the exact directory to export below.

## 6. Campaign contents and native research cells

The full plan includes the mandatory deterministic correctness campaign. It runs E4/E5 and synthetic portions of E6/E7: queue pressure at isolated capacities, the missing-lifecycle matrix under known and silent loss, deterministic PID reuse in both orderings, continuity-boundary race checks, resource bounds at 100/400/1,000 plus the 5,000/10,000 ceiling probe, and repeated 10,000-indication loss runs. These do not require real kernel loss and must not be represented as native loss. Each result labels injection separately from observed transport loss. Missing lifetimes never justify fabricating observations.

The full plan's native cells are E1, E2, E3, E6, E7, and E8. E1 is low-pressure lifecycle capture. E2 measures burst/concurrency and processing pressure. E3 varies requested receive buffers (4,096 / 65,536 / 262,144 bytes) and records effective values, loss indications, advisory sequence behavior, drops, and lifecycle ground truth. E6 observes native PID reuse but never forces global PID limits; if no actual reuse occurs, it is `unobserved`, not passed. E7 is bounded churn. E8 compares instrumentation off/on. The seeded plan shuffles the native block and synthetic block separately; synthetic E4/E5/E6/E7 work does not run during native timing blocks. `full` runs these six native families and all mandatory deterministic families without extra experiment invocations.

The E2/E3 campaign is not evidence that every missing process appears in socket drop counters, nor that one ENOBUFS equals one notification. E5 injected loss is explicitly test-only and is not a production runtime control. No individual process is counted as an independent architecture-level repetition.

## 7. Aggregate and inspect acceptance

At the end of a full run, the runner automatically invokes the aggregator and writes `aggregate.json`, `acceptance.json`, and `AGGREGATE.md` inside `RUN_DIR`. The standalone command is `python3 scripts/native_validation/phase3d6_native_aggregate.py --exp "$RUN_DIR"`; do not run it over a completed directory because the runner has already written those files. Do not omit failed, invalid, skipped, or unsupported runs from the aggregate. Missing measurements remain null/unavailable. Reconciliation completion is not historical completeness. Aggregation reports evidence and does not decide whether a dedicated ingestion worker is required.

## 8. Preserve all evidence and export it to Windows

Copy the unique completed or failed run directory into the matching evidence folder. This retains the original Kali benchmark directory and creates no overwrite:

```bash
mkdir -p "$SENTINEL_EVIDENCE/$SENTINEL_RUN/runs"
cp -a -- "$RUN_DIR" "$SENTINEL_EVIDENCE/$SENTINEL_RUN/runs/"
cd "$SENTINEL_EVIDENCE/$SENTINEL_RUN"
tar -czf phase3d6-native-results.tar.gz \
  runs full-runner.json full-runner.exit plan-only.json \
  source-manifest-verification.txt source-transfer-verification.txt \
  kali-backup.sha256 kali-backup phase3d6_native_candidate_manifest.sha256
test -s phase3d6-native-results.tar.gz
sha256sum phase3d6-native-results.tar.gz > SHA256SUMS
sha256sum -c SHA256SUMS
```

The archive includes the candidate manifest, transfer verification, run plan, preflight, regression logs, all native and synthetic raw results, aggregator output, invalid-run/timeout logs, Kali backup files and checksums, and runner status. Preserve the original `benchmark-results` tree on Kali and all historical directories. Check that the archive exists and is non-empty before continuing.

On Windows, independently verify the exported archive and inspect the retained aggregate inside it after extraction:

```powershell
$evidencePath = 'D:\skills\Sentinel_evidence\<exact-SENTINEL_RUN>'
Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $evidencePath 'phase3d6-native-results.tar.gz')
Get-Content -LiteralPath (Join-Path $evidencePath 'SHA256SUMS')
$expectedHash = ((Get-Content -LiteralPath (Join-Path $evidencePath 'SHA256SUMS')) -split '\s+')[0]
$actualHash = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $evidencePath 'phase3d6-native-results.tar.gz')).Hash.ToLowerInvariant()
if ($actualHash -ne $expectedHash.ToLowerInvariant()) { throw 'Native evidence archive checksum mismatch' }
$unpacked = Join-Path $evidencePath 'unpacked'
New-Item -ItemType Directory -Path $unpacked -Force | Out-Null
tar -xzf (Join-Path $evidencePath 'phase3d6-native-results.tar.gz') -C $unpacked
Get-ChildItem -LiteralPath (Join-Path $unpacked 'runs') -Filter 'aggregate.json' -File -Recurse
```

Retain the verified hash with the owner report. Replace `<exact-SENTINEL_RUN>` with the literal folder name printed by Kali using `printf '%s\n' "$SENTINEL_RUN"`; no other path needs invention.

## 10. Experiment validity and safety rules

- At least five repetitions per comparative cell; exact seed and execution sequence retained.
- A run is valid only when preflight passes, manifest matches before and after, exit code is zero, required raw artifacts exist, and no resource/time limit is exceeded.
- Failed and invalid runs remain retained and included in the aggregate.
- The runner is bounded to at most 100 live children by default, per-child timeouts, a 3,600-second maximum campaign duration, and a resource gate. Lower limits can be chosen; do not raise them casually.
- Cleanup targets only experiment-owned process groups. Do not terminate unrelated processes.
- No global PID limit or kernel setting changes; no unrestricted fork bomb; no deletion of unrelated data.
- Preserve unsupported socket statistics as unavailable, not zero.
- A sequence gap is advisory. Correlate it with ground truth, ENOBUFS, socket drops, queue evidence, and workload before classifying it.
- Synthetic orchestration dry-runs and plan-only output never count as native acceptance.
