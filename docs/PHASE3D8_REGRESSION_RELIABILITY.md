# Phase 3D.8 regression reliability correction

## Decision and evidence

The prior final candidate reached native N1 twice and failed N2 twice. The 39 N3–N10 workload invocations never started. The prior preparation/plan-only output and a separate interrupted attempt were retained. The interrupted attempt has preflight and partial pytest output and lacks a terminal regression command, complete JUnit and acceptance record.

| Completed Kali attempt | Recorded result | Failing check |
|---|---|---|
| `phase3d8-20261202T092330Z-026d27q8` | 757 passed, 1 failed, 1 skipped, 242.903 s for the regression command, runner exit 3 | `test_live_window_identical_across_approaches` |
| `phase3d8-20261202T094045Z-pw7v7xy0` | 757 passed, 1 failed, 1 skipped, 129.743 s for the regression command, runner exit 3 | `test_s4_paced_stress_isolated`, test time 0.152 s |

Kali ran kernel `6.16.8+kali-amd64`, Python 3.14.7, two CPUs, native PID and time namespace checks, with verified source and dependency provenance. The VM had about 5.87 GiB RAM and no swap in use at preparation. The earlier reference was about 4.79 GiB. The evidence does not attribute either failure to this memory difference.

The archive SHA-256 is `c0e62034d101d2c0dafdecd53c3b66dbbbffabffc65300514722bb67d8f7a5c6`. It was extracted separately into `/tmp/sentinel-regression-analysis.j92J3O`. The two completed invocations verified 21 inventory entries each, the plan-only inventory verified one entry, and the saved Kali backup verified 124. Both completed attempts verified the same 140-entry prior manifest before and after N2. The digest is `02a6f3eaadae4ef1f97ea5e7acd56e1e5960eec33b452bc8abaac7827ab1063c`.

The pre-change snapshot [Phase3D8_RegressionReliability_PreChange_20261202T095936620681Z](/mnt/d/skills/Sentinel_backups/Phase3D8_RegressionReliability_PreChange_20261202T095936620681Z) contains 143 entries and inventory SHA-256 `a32164568af77557a478f694bfc5131d231bd57188046a94605637c8a7e71989`. The additional entries are the prior manifest, the checkpoint report and the historical methodology document. Verify the previous candidate using its preserved source tree. The previous candidate manifest and historical archive remain byte-for-byte intact.

## Benchmark timing

The three original Kali durations were 3.453425195, 3.213149005 and 3.265198299 seconds. The spread was 240.276 ms. Every run satisfied validity, cycle and drain assertions. The 70 ms spread assertion treated a property of the host scheduler as a deterministic invariant. The scheduler uses absolute targets until a miss, then rebases the next cycle to the current time. A delayed wake or late iteration can therefore change the elapsed window with the same number of cycles. A processing overrun measures elapsed work interval, including possible preemption. The aggregate monitor CPU accounting uses process resource usage separately. The archive contains neither per-cycle wake timing nor actual per-run overrun counts for this failure. Its specific delay source remains unknown.

The five unchanged native single-test repetitions passed in 10.68, 10.61, 10.63, 10.62 and 10.61 seconds. In WSL2, three unforced original-code repetitions passed the original spread check, including two pinned to CPUs 0 and 1. The baseline driver omitted warmup in those diagnostic measurements and retained the fixed window schedule. An injected 240 ms first wake delay on one approach yielded durations of 3.40548, 3.20314 and 3.20454 seconds. All three still had 65 completed cycles, zero work-interval overruns and valid workloads. This demonstrates the failure mechanism independently. It does not identify the precise delay on Kali.

The corrective test asserts the exact schedule-derived planned and executed cycles, ground truth, successful generator exit, drain cycles, actual window boundaries and timing evidence. A deliberately delayed sample is classified as unsuitable for equal-wall exposure when it is at least one full poll slot longer than the nominal minimum. This is a separate diagnostic classification and does not replace original fixed-work benchmark rules. The original overrun and saturation threshold remains. Deterministic tests cover on-time schedules, delayed wake, measured work overruns, incorrect counts and invalid boundaries. Existing tests retain the failed-generator and insufficient-drain checks. Scheduling and historical methodology remain comparable by source and configuration, with minor timing instrumentation overhead and a new additive timing payload. Do not pool elapsed-time results without checking exposure and environment. Historical performance results are unchanged.

## S4 paced stress

The archived JUnit and logs preserve the test time and only a truncated result. The archived outcome and errors are unknown. The 120-second timeout was not approached. All five unchanged native direct probes passed in 0.015, 0.010, 0.012, 0.017 and 0.021 seconds, delivering 600 of 600 observations without duplicates, ordering violations, worker errors or unfinished threads.

The original harness started feeding before other worker readiness and stopped cooperative workers immediately on feeder completion. A controlled delayed-start interleaving on the exact prior source reproduced `no_overlap_with_feeder` with all 120 observations delivered, no duplicates and consistent queue accounting. Six unforced original-code S4 repetitions, including three two-CPU runs, passed. The reproduced startup race is a test-harness defect. Missing overlap is a plausible explanation of the Kali failure, and the truncated Kali record cannot establish it or exclude another worker error.

The revised stress probe has an explicit rendezvous and a single checkpoint with a real notification still pending. Each of the poller and two readers must complete work during the feed interval before it can finish. Workers run freely on either side. Deadlines remain enforced. Fault tests exercise delayed ready and operation stages, startup and worker failures, mid-feed deadline, hard subprocess timeout, cleanup, duplicate and ordering failures, and inconsistent accounting. Failure messages include complete JSON, worker progress, readiness, the outcome, subprocess status/stdout/stderr and stacks when available. The reporter avoids collector locks when workers are unfinished. Child-owned work is reaped before the parent removes its temporary fixture.

## Related audit and runner

The benchmark generator announces readiness before warmup and GO, and the measurement bounds completion with a fixed cycle window and drain requirements. This audit did not reproduce a production lifecycle, attribution or queue defect. The pinned live contention test intentionally measures environmental response; it remains separate from schedule correctness. Existing lockstep S4 tests exercise deterministic synchronization and were retained. The timed join and deliberately blocked worker checks are failure bounds, rather than evidence of throughput. The paced stress fixture now uses a unique parent-owned directory per child. No collector, runtime, queue capacity or production settings changed.

The final runner keeps N2 mandatory and requires coherent JUnit even if pytest returns zero. It records cooperative foreground interruption separately and terminates the owned child group. Acceptance v2 distinguishes unexecuted rows, incomplete execution, missing or invalid evidence, source drift, measured failure and unobserved objectives. Reprocessing the archived data into new files classified both completed attempts as N2 failures and every workload row as unexecuted. The interrupted archive was incomplete with no terminal source proof. Both measured transport loss and independently matched recovery remain mandatory for N6. The native matrix and production candidate behavior are unchanged.

## Source and owner handover

The [Kali runbook](PHASE3D8_NATIVE_RUNBOOK.md) is the restart point. Run both focused tests and one full N1–N10 campaign if the focused checks pass. Stop and export on any focused failure, infrastructure failure or N2 regression. If N6 is unobserved or the report is incomplete, preserve the evidence and investigate the unmet objective. The report must pass before the owner reviews release.

The corrective manifest path is `scripts/native_validation/phase3d8_regression_reliability_v2_candidate_manifest.sha256`. The previous manifest remains available in the in-tree history and its exact source snapshot.

The final corrective manifest verifies **142 entries**. Its SHA-256 is
`1c1b9547c4dfe75e5f9d361826072478c530a9685c7e2512929e42bb1bb818cd`.
It includes the unchanged 140-entry earlier manifest as lineage. An earlier corrective manifest with SHA-256
`b9d0e1c96bd3ab34ead494d9ae49e5cdbd6db14a18480fec39295eae861d9982` remains an interim checkpoint.
The earlier corrective gate was interrupted while auditing shared runner cancellation. Only the final v2 candidate is for transfer.

## WSL2 verification campaign

The deterministic test suite passed 104 tests. The targeted campaign ran 10 independent live benchmark tests and
20 independent S4 subprocesses. Each workload used the available 16-CPU affinity for half its repetitions and
CPUs 0–1 for the other half. All 30 passed. The live benchmark recorded 30 approach windows between 3.20311 and
3.20772 seconds. No window rebased or was marked unsuitable for equal-wall exposure in this set. The deterministic
delay and overrun cases separately exercised those branches. The 20 S4 probes delivered 2,400 of 2,400 observations.
Every worker role progressed during feeding in each repetition, and no probe reported duplicates, ordering violations,
or accounting errors. These are WSL2 measurements, not native performance results.

## File inventory

| Changed source or test file | Purpose |
|---|---|
| `scripts/bench_collection_paired.py` | Preserve timing policy and expose per-cycle monotonic evidence and wall comparability. |
| `scripts/native_validation/phase3d5_synthetic_probes.py` | Synchronize the stress harness, verify accounting and preserve complete child diagnostics. |
| `scripts/native_validation/phase3d6_native_runner.py` | Record interruption, clean up the owned group, and stop the shared runner's caller on interruption. |
| `scripts/native_validation/phase3d8_native_aggregate.py` | Classify early stop and evidence states, keep support for archived candidates, and share the N2 evidence predicate. |
| `scripts/native_validation/phase3d8_native_plan.py` | Identify the corrective candidate and retain the prior manifest identity. |
| `scripts/native_validation/phase3d8_native_runner.py` | Enforce the N2 gate before workload launch, preserve interruption evidence and record candidate provenance. |
| `tests/test_bench_collection_paired.py` | Assert fixed workload, generator/drain and real measurement boundaries, with deterministic timing faults. |
| `tests/test_process_events_perf.py` | Verify per-worker S4 progress and deliberate failure paths, with complete assertion diagnostics. |
| `tests/test_phase3d8_native_contracts.py` | Cover N2 failures, malformed evidence, distinctions from drift, archived compatibility and interruption. |

Changed documentation consists of `CHANGELOG.md`, `IMPLEMENTATION_STATUS.md`, `docs/IMPLEMENTATION_ROADMAP.md`,
`docs/PHASE3D8_DEVELOPMENT_CHECKPOINT.md`, `docs/PHASE3D8_NATIVE_RUNBOOK.md`, `docs/SENTINEL_HANDOVER_CHECKLIST.md`,
`docs/SENTINEL_TEAM_HANDOVER.md` and `docs/USEF_COLLECTION_PERFORMANCE_EVALUATION.md`.

Created repository files are this report and the two uniquely named corrective manifests. The separate development
evidence directory includes the baseline and repeat drivers, every repetition's JSON, test gate logs and exits,
archive reanalysis, final plan and a checksum inventory.

## Final regression gates

| Gate | Collected | Passed | Failed | Skipped | Warnings | Elapsed | Exit |
|---|---:|---:|---:|---:|---:|---:|---:|
| final-related | 509 | 508 | 0 | 1 | 0 | 156.75 s | 0 |
| final-full-1 | 785 | 784 | 0 | 1 | 1 | 177.27 s | 0 |
| final-full-2 | 785 | 784 | 0 | 1 | 1 | 307.36 s | 0 |

Both full runs used `bash scripts/wsl-test.sh -q -rs` directly in Ubuntu WSL2 with kernel `6.6.87.2-microsoft-standard-WSL2` and Python 3.14.4. Source verification passed before and after each gate. The skip was the expected CN_PROC PID namespace mismatch. Both full runs recorded the Starlette TestClient httpx deprecation warning.

Evidence directory `benchmark-results/phase3d8-regression-reliability-20261202-uPNhPU` has 79 checksummed files. Its inventory SHA-256 is `f9c100c107550b07ac1159d050e4d09053e8b753b233bce977c15903aa5a9286`.

**Native Kali verification for the corrective candidate is pending. Owner commit readiness is NO. Phase 3 final acceptance is pending owner native verification.**
