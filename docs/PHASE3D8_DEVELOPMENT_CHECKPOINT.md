# Phase 3 final development checkpoint

This checkpoint preserves the development and corrective history. The owner later completed the final native run, and independent review verified it. [Phase 3 acceptance](PHASE3_FINAL_ACCEPTANCE_REPORT.md)

## Evidence and backup inventory

| Verified backup | File count | SHA-256 of inventory |
|---|---:|---|
| `Sentinel_backups/Phase3D6_NativeTested_20261202T071732860197Z` | 116 | `a6d876afc625d47b86a1158c0438d6a3ebce23ff48e4f3c263fada491ace1e1b` |
| `Sentinel_backups/Phase3D7_PreChange_20261202T073319553803Z` | 123 | `2875e3beb3084ffa789955e5b40e5b9b06391ac7f410f3225a7cd2ab7a8f4f52` |
| `Sentinel_backups/Phase3D8_PreChange_20261202T075018586012Z` | 127 | `ea8f4490f8076d33a32840960019839c4a522342084a18439995492371445115` |

The original source snapshot contains the 106 verified native files, original native manifest and benchmark helpers, including all seven scripts checked by the owner. The separately extracted archive and recomputed aggregate are in `Sentinel_evidence/phase3d6-independent-analysis-20261202T071738478319Z`. The v2 evidence inventory SHA-256 is `908fb8e552213efa5f89b107a502fac964e1248ad42e4e07c4aab6ef7c45b641`. The [3D.6 report](PHASE3D6_NATIVE_EVIDENCE_ANALYSIS.md) preserves the original failed acceptance, explains missing measurements and includes the 15 E3 rows.

## Manifests

| Manifest | Verification location | SHA-256 |
|---|---|---|
| `phase3d6_native_candidate_manifest.sha256` | Native-tested source snapshot, 106 entries | `129b6354cafbbf9cf74164400ef15a14a6382832e83c8017b424417b21e6c2c9` |
| `phase3d6_corrective_candidate_manifest.sha256` | Phase 3D.7 pre-change backup, 118 entries | `dd45b3029890d9906fb060d999b762dd81f75ac85b4cdec3d278782c913d1c65` |
| `phase3d7_development_checkpoint_manifest.sha256` | Phase 3D.8 pre-change backup, 121 entries | `b5d2a7073c295dbfcbde0bd99cbf419edebebe08cddb71dbcb02f33f9478d517` |
| `phase3d8_final_candidate_manifest.sha256` | Previous native-tested source, 140 entries | `02a6f3eaadae4ef1f97ea5e7acd56e1e5960eec33b452bc8abaac7827ab1063c` |

The manifests live under `scripts/native_validation/`. Run `sha256sum -c scripts/native_validation/phase3d8_final_candidate_manifest.sha256` from the preserved previous source checkpoint. Historical manifests intentionally identify earlier content. Their bytes and the original archive remain preserved. This checkpoint report records the final manifest and therefore lives outside its own file list.

## File inventory

Existing files changed:

- Architecture and status — `ARCHITECTURE.md`, `CHANGELOG.md`, `IMPLEMENTATION_STATUS.md`, `README.md`, `TESTING.md`, `docs/IMPLEMENTATION_ROADMAP.md`.
- Harness and evidence — `scripts/native_validation/phase3d2_harness.py`, `scripts/native_validation/phase3d6_native_aggregate.py`, `scripts/native_validation/phase3d6_native_runner.py`.
- Production — `sentinel/collectors/base.py`, `sentinel/collectors/process.py`, `sentinel/collectors/process_events.py`, `sentinel/collectors/process_identity.py`, `sentinel/context/engine.py`, `sentinel/context/graph.py`, `sentinel/detection/engine.py`, `sentinel/detection/rules.py`, `sentinel/fabric.py`, `sentinel/incidents.py`, `sentinel/normalize.py`, `sentinel/policy.py`, `sentinel/runtime.py`, `sentinel/storage.py`.
- Existing tests updated to assert identity and delivery semantics — `tests/test_context.py`, `tests/test_incidents.py`, `tests/test_policy.py`, `tests/test_process_metadata_diagnostics.py`.

New source files under `scripts/native_validation/` include `phase3d6_artifacts.py`, `downstream_eval.py`, `phase3d8_native_plan.py`, `phase3d8_native_runner.py` and `phase3d8_native_aggregate.py` plus the three new manifests in the table. New test files are `tests/test_phase3d6_evidence_v2.py`, `tests/test_phase3d7_delivery.py` and `tests/test_phase3d8_native_contracts.py`.

New documentation is the [3D.6 analysis](PHASE3D6_NATIVE_EVIDENCE_ANALYSIS.md), [3D.7 contract and implementation report](PHASE3D7_DOWNSTREAM_RELIABILITY.md), [final matrix](PHASE3D8_FINAL_EXPERIMENT_PLAN.md), [native runbook](PHASE3D8_NATIVE_RUNBOOK.md), [team handover](SENTINEL_TEAM_HANDOVER.md), [checklist](SENTINEL_HANDOVER_CHECKLIST.md) and this checkpoint. New controlled development artifacts are under `benchmark-results/phase3d8-wsl2-development-20261202T080512Z/`. The separately published Phase 3D.6 evidence analysis contains its own checksums.

## Development results

- The first full integration run exposed three older fixtures that used unbound IDs or the former observation key set. The updated tests explicitly bind evidence event IDs and parent/availability fields. The policy guard test verifies the target-owned pidfd and intercepts the signal. Subsequent full WSL2 checks passed.
- The independent Phase 3D.6 evaluator recomputed 7,785 children across 33 native invocations and checked all 19 controlled campaign artifacts containing 127 cases. This validates recorded evidence. E3 CPU, RSS, raw kernel counts and exact workload recovery timing remain unavailable in the archive.
- The WSL2 controlled collector campaign produced 50 passing scenarios and no failures. It includes known and silent omissions, controlled PID reuse, queue pressure and resource probes. Its recorded collector source hashes match the final source. These results do not measure real transport loss.
- Focused controls exercised claim abandonment, capacity and expiry, pre/post-dequeue failure, partial fan-out, SQLite retry and committed readback, Context/cache identity and parent reuse, SEN-003 event linkage, blocked shutdown and final orchestration. A plan-only run succeeded. The native runner refused WSL2.
- Native timing, final native downstream runs, long-duration soak and native PID reuse for this candidate have not been measured. Those measurements cannot be inferred from the WSL2 or synthetic checks.

**Final WSL2 gate, 2026-12-02.** The required Bash command collected 759 tests. 758 passed, 0 failed, 1 skipped, and 1 warning in 166.74 seconds. The skip was the expected CN_PROC PID namespace mismatch. The warning was the Starlette TestClient httpx deprecation. Ubuntu WSL2 used kernel 6.6.87.2-microsoft-standard-WSL2 and Python 3.14.4. The final regression log and candidate manifest copy are checksummed in the development evidence directory.

The archive cross-check also compared 127 scenario sidecars and 90 ground-truth sidecars against their corresponding source records.


## Corrective regression checkpoint

Two completed native runs failed N2 on the prior candidate and launched none of the 39 workload invocations. An
earlier interrupted attempt had partial evidence. See the [regression reliability report](PHASE3D8_REGRESSION_RELIABILITY.md)
for corrective provenance, preserved evidence, both full WSL2 runs and the remaining owner-operated Kali gate.

## Native resource recovery checkpoint

The v2 candidate passed native N1 and N2 on two CPUs with 784 passed and one allowed skip. All 39 native workloads and both synthetic controls were unexecuted after the immediate resource gate rejected an unchanged one-minute load reading of 18.94. The [resource recovery report](PHASE3D8_RESOURCE_RECOVERY.md) records that archive and successor candidate.

## Final acceptance addendum

The resource-recovery candidate passed the fresh native N2 with 799 passed and one historical-harness skip. Native stabilization took 75.08 seconds, after which all 39 native workloads and both controlled campaigns completed. Independent acceptance reproduced all N1–N10 checks. The historical 147-entry manifest remains unchanged. [Acceptance report](PHASE3_FINAL_ACCEPTANCE_REPORT.md) · [Release review](PHASE3_FINAL_RELEASE_REVIEW.md)
