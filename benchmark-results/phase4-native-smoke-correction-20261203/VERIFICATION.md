# Phase 4 corrective smoke verification

| Identity | Record |
|---|---|
| Failed original native session | `phase4-20261203T051844Z-V2poUs`, exit 2, archived unchanged |
| Original archive SHA-256 | `61f5c1bfc6f6db792ccc6ea3e324a4ea8c8619e9b148ebf65fdb28d147dcaa68` |
| Original Phase 4 manifest | 166 entries, `512d2546f114988ef69569084358c6a8fb2f6fa6c03b5d166501a9e1ad396699` |
| Backup | `/mnt/d/skills/Sentinel_backups/Phase4_NativeSmokeCorrection_PreChange_20261203T052804227470Z`, 167 entries |
| Verified backup inventory SHA-256 | `4aa59b10899d2b53ccb81dddbd4cffaba6920314e481b75fba16c6181c98f610` |
| Corrective manifest | `scripts/native_validation/phase4_native_smoke_corrective_candidate_20261203.sha256`, 173 entries |
| Corrective manifest SHA-256 | `0a13d3cb49a321ff3f04815d0bb8140656c9bba02c49d68a6a1d4664c71c78b1` |
| Kali wrapper SHA-256 | `4b5a8c42556b3acc798f4e0573379014c0206b081e44ac01cf9896fef95c442b` |

The archive and every archived Kali backup checksum passed. Independent readback confirmed the archived database integrity, SEN-103 exact parent/child evidence, one successful audit LOG, zero network rows and successful shutdown. [Original archive analysis](original-native-audit.json)

The original 166-entry manifest verifies against the 167-file backup. All 35 production files listed in that manifest match the active tree. All checksummed artifacts in the earlier Phase 4 evidence package verified under inventory SHA-256 `c70aa30a545033fd29feb538b78c3c6f47de47683437ed8abf4524b1a9862326`. The generator and evaluator are unchanged. The controlled study retains 72 development and 210 held-out cases, with 30 ambiguous. Precision, recall and F1 remain 55.42%, 90.20% and 68.66% for Phase 3, and 100%, 76.47% and 86.67% for the Phase 4 profile on those fixtures. No evaluation was regenerated or tuned.

## WSL reproduction and focused regression

The pre-change witness uses the real original network collector and owned IPv4 loopback sockets, with an asynchronous barrier before the first snapshot. From the repository root, run:

```bash
"$HOME/.venvs/sentinel/bin/python" -B benchmark-results/phase4-native-smoke-correction-20261203/pre-change-reproduction.py
```

Both kernel endpoints were visible in each case. Before-baseline workload yielded zero new records in three polls. After-baseline workload yielded two on the first subsequent poll. In the asynchronous reproduction one poll had been attempted and zero full runtime loops had completed when sockets were created. No matching event persisted. The original Kali archive does not measure the socket-creation instant relative to the first snapshot. [Pre-change witness](pre-change-reproduction.json)

The focused suite returned 0 with 100 passed, zero failed or skipped and one existing Starlette TestClient httpx deprecation warning in 9.63 seconds. Ten isolated corrected asynchronous runs each persisted both owned TCP endpoints beyond the initial snapshot. Timeout, unhealthy state, wrong port or inode, stale and baseline filtering, missing SQLite evidence, audit LOG versus BLOCK and exact SEN-103 readback were exercised.

```bash
bash scripts/wsl-test.sh -q -rs tests/test_phase4_native_smoke.py tests/test_phase4_behaviour.py tests/test_collectors.py tests/test_pipeline.py tests/test_phase3d7_delivery.py
```

[Focused log](focused.log) · [Correction report](../../docs/PHASE4_NATIVE_SMOKE_CORRECTION.md) · [Owner Kali runbook](../../docs/PHASE4_NATIVE_SMOKE_CORRECTIVE_RUNBOOK.md)

## Final WSL2 regression and integrity

The approved `bash scripts/wsl-test.sh -q -rs` command completed with 864 collected, 863 passed, zero failed, one expected CN_PROC PID namespace skip and one existing Starlette TestClient httpx warning in 169.72 seconds. Exit 0. All 173 listed source hashes were checked after the suite. The owner wrapper passed Bash syntax validation. No corrective native run was executed in this batch.

[Full WSL log](full-wsl.log) · [Path inventory](file-inventory.json) · [Release allowlist](release-paths.txt) · [Verified owner wrapper](kali-owner.sh)
