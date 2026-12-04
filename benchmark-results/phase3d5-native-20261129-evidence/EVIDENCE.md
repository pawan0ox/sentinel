# Phase 3D.5 native evidence reference (compact)

This directory is a compact, repository-relative reference to the Phase 3D.5 native comparison. The full native evidence
(about 395 MB on the Kali host; 65 MB compressed export) is **not** in the repository. It is preserved on the Kali host
under `/home/kali/Sentinel/benchmark-results/` and as an owner-verified export:

| File (outside the repository) | SHA-256 |
|---|---|
| `Sentinel_evidence/Sentinel-native-evidence-20261130T061526Z-4798/Sentinel-native-evidence-20261130T061526Z-4798.tar.gz` (66,017,034 bytes) | `4c493b09945491b85684a9176cae3e7aa42037ee101616183cbd883218bcf869` |
| `.../archive-contents.txt` (11,045 entries) | `b4950ca32ddbd64cacfd30a939dcd610fd46f2b4e6dffb1e444f4db0cd9c7abe` |

Both hashes were recomputed independently on 2026-11-30 and match the export's `SHA256SUMS`. The archive was read
without modification; selected files were extracted to a temporary directory outside the repository (source trees
and backups excluded).

## Contents

- `archived/`: **byte-identical copies** of small files from the successful experiment
  `phase3d5-native-comparison-20261129T181930Z`: `acceptance.json`, `plan.json`, `environment.json`,
  `AGGREGATE.md`, `sequence.txt`, `runs.tsv`, `source_manifest.sha256`, `logs/s4_targeted.log` and
  `logs/preflight.log`. `pytest.tail.txt` holds the last 12 lines of `logs/pytest.log`; it is an excerpt, not a copy.
- `recomputed.json`: **newly calculated** on 2026-11-30 by `scripts/native_validation/phase3d5_native_recompute.py`
  from the per-run artifacts (`summary.json`, `diagnostics.json`, `raw_runs.json`, `config.json`). It does not read
  the aggregator's `aggregate.json`. Spot checks against `aggregate.json` agree.
- `ARCHIVED_SHA256.txt`: SHA-256 of key files inside the archived experiment directory, including files not copied
  here, such as `aggregate.json` (545 KB) and the historical hash lists.
- `SHA256SUMS`: integrity of this directory.

## Experiments in the archive

- `phase3d5-native-comparison-20261129T181930Z`: **successful**. Experiment status `complete`, 12/12 runs valid,
  no blockers. The source manifest SHA-256 is `641917ad9d2f338884b661d40357458016953af63da3e898362b7c93303ca814`,
  the S4-recovery 16-file manifest. 5,029 historical files were hashed before and after the runs and are identical.
- `phase3d5-native-comparison-20261129T174438Z`: **failed** at the regression gate (595 passed, 1 failed,
  1 skipped, 346.27 s; failure in the original S4 test). No benchmark ran. It contains `recovery-20261129T175244Z-5481/`
  (targeted re-run logs; `targeted-1.log` is empty) and `s4-direct-20261129T175934Z-2059/s4.log` (direct S4:
  completed, 35.277 s, with the 15 s stack dump). The exit code 124 and the 53.34 load average are **owner-reported**:
  neither value appears in the archived logs. The archived `resources.log` shows load average 4.08 / 10.98 / 6.10 at
  12:52:44.

Reproduce `recomputed.json` (output must not already exist):

    python scripts/native_validation/phase3d5_native_recompute.py \
        --exp <extracted>/Sentinel/benchmark-results/phase3d5-native-comparison-20261129T181930Z --out recomputed.json
