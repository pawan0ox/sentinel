# Resource recovery candidate verification

Candidate manifest `scripts/native_validation/phase3d8_resource_recovery_candidate_manifest.sha256`

Candidate manifest SHA-256 `10605d2bfe2bdf2d0dbd9d4f9c2ca9ffc97436490b14ca7895a3174cd3c159ea`

Manifest entries 147. The candidate contains all 142 v2 inventory paths, the v2 manifest itself, the historical development checkpoint and three new operational/test/report files. Its own SHA-256 is supplied separately. The pre-change inventory confirmed exactly 12 existing files changed, all included in the recoverable backup. Production and benchmark source matched their v2 checksums.

The prior candidate manifest retains SHA-256 `1c1b9547c4dfe75e5f9d361826072478c530a9685c7e2512929e42bb1bb818cd`. The 144-file pre-change backup at `/mnt/d/skills/Sentinel_backups/Phase3D8_ResourceRecovery_PreChange_20261202T115435341687Z` still reconstructs v2. Its inventory SHA-256 is `46349fed021c722c7ff257618ea5f5327fd1180484d94ffd513b4a8d94a1b912`.

The [correction report](../../docs/PHASE3D8_RESOURCE_RECOVERY.md) covers the archive, implementation, tests and file inventory. The recovery environment log directly records four CPUs, memory and load. The owner separately reported that no active validation workloads remained.

## Targeted and related results

The focused command was `bash scripts/wsl-test.sh -q -rs tests/test_phase3d8_native_contracts.py tests/test_phase3d8_resource_recovery.py`. It returned 0, with 37 passed in 1.61 seconds. Fifteen tests exercise simulated cooldown, pressure exhaustion, interruption, integrity and admission evidence. The mocked healthy run recorded a completed orchestration but lacked benchmark artifacts and therefore remained incomplete. See [focused-01.log](focused-01.log).

The related command was:

```bash
bash scripts/wsl-test.sh -q -rs tests/test_phase3d8_native_contracts.py tests/test_phase3d8_resource_recovery.py tests/test_phase3d6_native_contracts.py tests/test_phase3d6_loss_detection.py tests/test_phase3d6_evidence_v2.py tests/test_phase3d6_reconciliation.py tests/test_phase3d7_delivery.py
```

The sandboxed execution returned 1 with 169 passed and two local UNIX socket failures in 7.23 seconds (7.86 seconds total wall time). Rerunning with approved local socket access returned 0 with 171 passed in 10.30 seconds. Both logs are retained. See [related.log](related.log) and [related-socket-enabled.log](related-socket-enabled.log).

## Native archive replay and plan-only

The checksummed original run records N1 and N2 passing, no workload attempts, 39 native and two controlled rows blocked by resource pressure. The independent aggregate returned 2 and classified the campaign as incomplete. The two earlier completed N2 failures independently retained their failed classification and unexecuted rows. No archived result was modified. See [archive verification](native-archive-check.log), [resource sample audit](native-v2-resource-audit.json), [legacy reaggregation](reaggregated-native-v2.json) and [earlier reaggregations](reaggregation-earlier.log).

The plan-only command was `python3 -B scripts/native_validation/phase3d8_native_runner.py --mode plan-only --out-root benchmark-results/phase3d8-resource-recovery-20261202-sXDVo9/plan-only`. It returned 0 and the resulting plan checksum passed. All N1–N10 families, seed 20261202, native and controlled commands, indices, workloads and timeouts agree with the archived order. Native peak 100, 3,748 process creations, 2,820 seconds of total configured workload command timeouts, 300 seconds of maximum cumulative recovery, and 3,600 seconds of campaign budget. All seven Bash code blocks in the owner runbook passed `bash -n`. See [plan verification](plan-verification.log) and [Kali runbook](../../docs/PHASE3D8_NATIVE_RUNBOOK.md).

## Final full WSL2 regression

The exact command `bash scripts/wsl-test.sh -q -rs` returned 0 on kernel `6.6.87.2-microsoft-standard-WSL2` with Python 3.14.4. It collected 800 tests. The result was 799 passed, zero failed, one skipped and one warning in 172.62 seconds. The connector test skipped because kernel-reported PIDs belonged to a different namespace. The warning was the existing Starlette TestClient httpx deprecation. All 147 candidate entries verified before and after the run. See [full output](full-wsl.log), [exit code](full-wsl.exit) and [post-regression verification](candidate-check-after.log).

The final candidate remains untested on native Kali. Native N2 on the successor, all 39 native workloads and the two campaign-level controls are pending. This batch ran no Git commands.
