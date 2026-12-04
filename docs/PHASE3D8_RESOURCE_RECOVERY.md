# Phase 3D.8 native resource recovery

The v2 candidate passed the full native regression. Every native workload and both controlled campaigns were blocked by post-regression load admission. This batch changes native validation only. The owner still needs one fresh, full Kali campaign on the four-CPU VM. See the [candidate integrity and verification record](../benchmark-results/phase3d8-resource-recovery-20261202-sXDVo9/VERIFICATION.md) for the exact release digest and test logs and the [Kali runbook](PHASE3D8_NATIVE_RUNBOOK.md) for execution.

## Verified archive and failure mechanism

| Item | Verified value |
|---|---|
| Export on WSL | `/mnt/d/skills/Sentinel_evidence/phase3-final-corrective-resource-limit-20261202T114223Z` |
| Archive SHA-256 | `7b3ef137c7472f793c8b4c06506d87a5416132db2c970ad1cef75868cbbe2943` |
| Recovery environment log SHA-256 | `e95ab11806c7fc903a5f8713ad6c70bd860cca0314ca33c8fa1024e765345fa4` |
| Read-only analysis copy | `/tmp/sentinel-native-resource-analysis.vTCTa9` |
| Native invocation | `phase3d8-20261202T111905Z-s837k0_7` |
| Original v2 manifest | `scripts/native_validation/phase3d8_regression_reliability_v2_candidate_manifest.sha256` |
| Original v2 manifest SHA-256 | `1c1b9547c4dfe75e5f9d361826072478c530a9685c7e2512929e42bb1bb818cd` (142 entries) |

Both exported files and every entry in the four archived internal inventories verified. These inventories covered 142 backup files, 21 files from the full campaign, the plan-only record and candidate manifest identity. The source before and after the campaign matched v2. The independent aggregate retained valid N1 and N2, environment, clocks, dependency provenance and matrix integrity. It classified the campaign as incomplete, with 41 skipped rows and none attempted. Its exit status was 2. The original native acceptance and earlier attempts remain preserved.

The campaign used Kali Rolling, kernel `6.16.8+kali-amd64`, Python 3.14.7, two online CPUs, approximately 5.87 GiB RAM and no swap usage at preparation. Preflight recorded a one-minute load of 0.22. N2 ran for 601.0009 seconds, exited zero, and recorded 785 tests with 784 passed and one skipped because the historical harness backup was absent.

The old runner sampled the resource gate on each row in succession immediately after N2. All 39 native rows and both controlled rows recorded the same load averages of 18.94, 12.99 and 6.00. With two CPUs, the gate limited one-minute load to 4. Available memory across native checks was 5,172,996 to 5,174,236 KiB. The synthetic checks recorded 5,173,100 KiB. Every recorded rejection agrees with the existing gate, and no row waited for another sample. None of N3–N10 was evaluated.

The VM became unresponsive later. These records establish the gate's decision and provide no cause for the freeze. The recovery log records four online CPUs, about 5.9 GiB RAM, approximately 5.0 GiB available, zero swap in use, load of 0.50/0.25/0.09 and no validation workloads at recovery. The owner separately reported a one-minute load of 0.41. The next campaign has different scheduling capacity and must identify its results as a four-CPU run. Earlier two-CPU timing and transport-pressure evidence remains separately labeled.

## Recovery and acceptance

The gate retains a planned peak of at most 100, at least 512 MiB available RAM and a one-minute load no greater than twice the online CPU count. Missing or malformed CPU, load, or memory measurements and invalid workload peaks are precondition failures. Low available memory and elevated load are transient pressure. The runner samples them every 15 seconds for at most 180 seconds in one episode and 300 seconds of wall time across the campaign. A one-minute load metric remains elevated after active work ends. This cadence allows a few decay intervals while keeping the wait bounded. The same policy applies before the first workload and between workloads. A workload with a healthy first sample starts without sleeping.

Recovery shares the 3,600-second default campaign deadline established after preflight and N2. The CLI's existing deadline limit is 7,200 seconds. Configured maximum native and controlled command timeouts total 2,820 seconds. Adding the 300-second recovery ceiling gives 3,120 seconds before operational overhead within the 3,600-second default. Per-command timeout is clipped to remaining time before launch. Process-group cleanup and final evidence writes finish separately. If the budget or a precondition prevents admission, a single campaign stop labels the whole unexecuted suffix and retains all completed rows. Candidate source is checked before workloads, during recovery, after workloads and at finalization. Ctrl+C during admission writes an interruption record and exits 130. Protected admission never changes system configuration or signals unrelated processes.

Flushed progress identifies preflight, N2 and its elapsed time, recovery samples and outcomes, native and controlled row counts, aggregation and checksums. The atomic journal records samples, classifications, elapsed and requested wait time and launch order relative to the deadline. The v3 aggregate recomputes gate decisions and requires admission evidence for each attempted row. It interprets earlier reports under their historical policy and distinguishes an unexecuted objective from an actual workload failure.

N2 must run fresh in the same campaign. The archived JUnit, successful command record, checked archive and candidate lineage verify the two-CPU v2 regression. They cannot attest to this validation revision or the four-CPU environment. Focused sessions missing N2 cannot satisfy full acceptance. No regression reuse or cross-campaign evidence merge is provided.

The native matrix and seed `20261202` are unchanged. N6 requires actual ENOBUFS and a still-live anchor independently matched by PID and starttime and verified within the loss epoch. Controlled omissions cannot replace this evidence. Reconciliation measures current state and cannot establish historical reconstruction. Native PID reuse and a six-hour soak are optional. No deployment, production changes or Phase 4 implementation occurred.

## Recoverable checkpoint and file inventory

The pre-change backup is `/mnt/d/skills/Sentinel_backups/Phase3D8_ResourceRecovery_PreChange_20261202T115435341687Z`. Its verified `BACKUP_SHA256SUMS.txt` covers 144 files and has SHA-256 `46349fed021c722c7ff257618ea5f5327fd1180484d94ffd513b4a8d94a1b912`. The backup includes all 142 v2 manifest entries, the v2 manifest itself and the preceding development checkpoint. It reproduces the previous candidate independently of the active tree.

| Files | Reason |
|---|---|
| `scripts/native_validation/phase3d8_native_runner.py` | Bounded admission, progress, coherent stopping and retained prior rows |
| `scripts/native_validation/phase3d8_native_plan.py` | New candidate identity and fixed recovery policy beside the unchanged matrix |
| `scripts/native_validation/phase3d8_native_aggregate.py` | Independent journal verification, historical compatibility and controlled execution classification |
| `scripts/native_validation/phase3d8_resources.py` (new) | Gate classification and recovery state |
| `tests/test_phase3d8_native_contracts.py` | Inject a healthy resource sample in the existing mocked runner contract |
| `tests/test_phase3d8_resource_recovery.py` (new) | Deterministic recovery, stopping, progress and evidence cases |
| `docs/PHASE3D8_NATIVE_RUNBOOK.md`, `docs/PHASE3D8_FINAL_EXPERIMENT_PLAN.md`, `docs/PHASE3D8_DEVELOPMENT_CHECKPOINT.md` | Four-CPU operating sequence, methodology and evidence lineage |
| `docs/SENTINEL_TEAM_HANDOVER.md`, `docs/SENTINEL_HANDOVER_CHECKLIST.md`, `docs/IMPLEMENTATION_ROADMAP.md`, `IMPLEMENTATION_STATUS.md`, `CHANGELOG.md` | Status and handover sequencing |
| `docs/PHASE3D8_RESOURCE_RECOVERY.md` (new) | This correction report |
| `scripts/native_validation/phase3d8_resource_recovery_candidate_manifest.sha256` (new) | Current candidate inventory with v2 lineage |

The [development evidence](../benchmark-results/phase3d8-resource-recovery-20261202-sXDVo9/VERIFICATION.md) contains the test results, legacy reaggregation and WSL plan-only record. The new manifest covers operational and test source, validation tooling and documentation. The development verification record stays outside the source inventory so it can attest to the manifest itself.

Teammates can begin architecture familiarization, local testing and independent planning. Formal Phase 3 acceptance and the owner release decision remain pending.
