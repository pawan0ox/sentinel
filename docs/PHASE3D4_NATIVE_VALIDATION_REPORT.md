# Phase 3D.4 Native Validation Report

Status: **production verification passed within the tested scope; final benchmark-reporting correction (methodology
3d4f.3) pending native offline verification** (the final native batch in §22 has not yet been executed).

Native measurements below were obtained by the project owner on the Kali guest and supplied as extracted artifact
summaries. They were not reproduced while writing this report. WSL2 results were produced directly.

---

## 1. Executive summary

- Phase 3D.4A–3D.4F changes (metadata diagnostics, identity-safe enrichment, historical metadata, FORK and parent
  lookup optimisation, benchmark methodology correction) passed the native regression suite (541 passed, 1 skipped)
  and native CN_PROC preflight on Kali (kernel 6.16.8).
- Native lifetime workload (8400 generated processes, events-only and hybrid): every process had an attributed
  creation and exit, 8398 creations matched by exact (pid, starttime) identity, 8386 met the benchmark's full
  metadata predicate, and no duplicate creations or exits were observed.
- Native concurrent workload (800 processes per mode): creation and exit attribution was 800/800 for events and
  hybrid, but exact identity (356 / 341) and full metadata (253 / 238) remained low for short-lived bursts. Compared
  with earlier phases, concurrent metadata is **not consistently improved**.
- Re-evaluating the historical Phase 3D.3 lifetime data recovered five creations that the original pre-poll
  timestamp rule had scored as missing (2 hybrid, 3 polling). These are differences in evaluation of recorded data,
  not new production events.
- One reporting defect remained: historical concurrent artifacts contain no raw kernel notification records, and
  the rescorer reported zero kernel capture for them. Methodology 3d4f.3 now reports such capture as unavailable.
- The VM memory configuration changed between historical and fresh runs. Cross-phase differences therefore cannot
  be attributed to Sentinel changes alone.

## 2. Research objective

Determine whether the Phase 3D.4 changes preserve identity safety and lifecycle correctness on a native Linux
kernel, and whether the benchmark measures what it claims. The benchmark claims to measure: lifecycle capture,
identity attribution, metadata availability versus correctness, kernel notification capture and drain behaviour.

## 3. Phase 3D.4A–3D.4F implementation summary

| Phase | Change |
|---|---|
| 3D.4A | Per-field enrichment outcomes; `enrichment_attempts`, `enrichment_fields`, `emitted_observations` diagnostics |
| 3D.4B | Descriptor-bound procfs reads with starttime verification; EXEC identity mismatch withheld as attribution ambiguity |
| 3D.4C | Historical metadata kept separate from current metadata: `previous_image`, `fork_parent_pid`, `loss_during_lifetime`, `image_known`; lifecycle counters |
| 3D.4D | FORK inspection stops after stat for rejected FORKs (`fork:rejected`) |
| 3D.4E | Parent name taken from a descriptor-bound, stat-only read of the current parent; stale tracked-parent name removed; `parent_lookup` counters |
| 3D.4F | Benchmark methodology: receipt timestamps, identity-first matching (exact versus conditional), availability versus correctness, independent ground truth, kernel-event single attribution, legacy-equivalent metrics, drain records, run status, offline rescoring |
| 3D.4 completion | Methodology 3d4f.3 / schema 4: kernel capture computed only from recorded notifications (§17) |

## 4. Native environment and revision

- Kali GNU/Linux Rolling, kernel 6.16.8+kali-amd64, Python 3.14.7, 2 CPU cores. This is a native Linux **guest
  VM, not bare metal**.
- Revision: `ee67636` (Phase 3D.4F), as supplied by the owner. Benchmark methodology 3d4f.2, schema 3 at execution
  time.
- The CN_PROC preflight reported compatibility, unlike WSL2, where a PID-namespace mismatch blocks it.

## 5. File transfer and integrity verification

- 19 changed files were transferred and verified by SHA-256.
- Two unchanged Phase 3D.3 identity files were verified by byte comparison.
- The final correction files are listed in the completion manifest (§22).

## 6. Regression test results

| Environment | Result |
|---|---|
| Kali (native), revision ee67636 | 541 passed, 1 skipped in 110.97 s. Skip: the original harness backup (legacy-equivalence fixture) is not present on Kali |
| WSL2, after the 3d4f.3 correction | 552 passed, 1 skipped. Skip: the native-only CN_PROC live test (PID-namespace mismatch) |
| R2 synthetic probe (WSL2) | 10 intercepted reads, about 507 ms poll blocking (synthetic) |

## 7. Experimental methodology

- **Ground truth.** Recorded at spawn time for each generated child: pid, starttime and ppid from a harness
  `/proc` read, plus spawn-request, spawn-completion and reap times (CLOCK_MONOTONIC).
- **Observation receipt time.** The moment the harness received the collector's poll batch. This is **not** the
  collector's internal detection time.
- **Matching** (methodology 3d4f.2+):
  - *exact*: (pid, starttime) equal to ground truth;
  - *pid_conditional*: unique same-pid child that is temporally compatible, used when an identity is unknown;
  - *pid_only_untimed*: historical artifacts without receipt time;
  - *ambiguous*, *known_mismatch*, *outside_window*, *timing_contradiction*: not attributed.
  - Each observation is attributed to at most one child.
- **Full metadata** is the benchmark's defined predicate: name == workload comm AND exe == sleeper path AND ppid ==
  harness pid AND starttime == ground truth. It is **not** proof that every process field was acquired.
- **Kernel capture.** Kernel notifications are attributed by pid plus harness receipt time. Kernel events carry no
  procfs starttime, so attribution is never identity-verified. Kernel timestamps are recorded but not compared with
  userspace clocks.
- **Lifetime workload:** target lifetimes of 1, 5, 10, 50, 100, 500 and 2000 ms; 200 processes per lifetime per
  repetition; 3 repetitions; 500 ms polling interval.
- **Concurrent workload:** batch sizes 10, 50 and 100; 5 batches per size; 5 ms target lifetime.

## 8. Lifetime results (Phase 3D.4G, fresh)

| Metric | Events-only | Hybrid |
|---|---:|---:|
| Generated processes | 4200 | 4200 |
| Attributed creations | 4200 | 4200 |
| Exact identity creations | 4199 | 4199 |
| Conditional creations | 1 | 1 |
| Attributed exits | 4200 | 4200 |
| Exact identity exits | 4199 | 4199 |
| Duplicate creations / exits | 0 / 0 | 0 / 0 |
| Full metadata (predicate) | 4193 | 4193 |
| Incorrect eligible metadata values | 0 | 0 |
| Kernel FORK / EXEC / EXIT capture | 4200 / 4200 / 4200 | 4200 / 4200 / 4200 |
| Legacy creation capture | 4200 | 4195 |
| Legacy full metadata | 4193 | 4188 |

- Combined: 8400 generated, 8400 attributed creations and exits, 8398 exact-identity creations, 8386 full metadata.
- The two conditional creations are attributions **without** independent identity verification.
- Only events-only and hybrid modes were executed. The recorded `config.json` nevertheless lists all three modes,
  because the harness records its mode list rather than the modes executed. **No fresh polling lifetime experiment
  was executed.**

## 9. Concurrent results (Phase 3D.4G, fresh)

| Metric | Polling | Events | Hybrid |
|---|---:|---:|---:|
| Generated | 800 | 800 | 800 |
| Attributed creations | 0 | 800 | 800 |
| Exact identity creations | 0 | 356 | 341 |
| Conditional creations | 0 | 444 | 459 |
| Attributed exits | 0 | 800 | 800 |
| Exact identity exits | 0 | 356 | 340 |
| Full metadata (predicate) | 0 | 253 | 238 |
| Duplicate creations / exits | 0 / 0 | 0 / 0 | 0 / 0 |
| Kernel FORK / EXEC / EXIT capture | not applicable | 800 / 800 / 800 | 800 / 800 / 800 |

- The 5 ms concurrent processes were not observed by the 500 ms poller, which is expected for polling.
- The kernel values above come from the live evaluation. The schema-3 concurrent raw records did not store kernel
  notifications (§17), so offline rescoring reports them as unavailable and preserves the original values
  separately.

## 10. Historical observation rescoring

Historical Phase 3D.3 lifetime experiment `phase3d2-native-lifetimes-20261128T070131Z-13690`:

| Mode | Legacy creations | Corrected creations |
|---|---:|---:|
| Polling | 1329 | 1332 |
| Events | 4200 | 4200 |
| Hybrid | 4198 | 4200 |
| Total | 9727 | 9732 |

- The two recovered hybrid creations (repetition 0, at target lifetimes of 100 ms and 500 ms) are exact identity
  matches. They had been rejected because the original harness stamped observations with the poll **start** time.
- The fresh hybrid run shows the same legacy/corrected gap (4195 versus 4200). Its five cases have not been
  individually traced.
- Historical receipt latency cannot be reconstructed: historical artifacts store only poll-start times.
- Historical full metadata cannot be rescored. The expected executable path was not recorded in historical
  artifacts, and inferring it from the observations would be circular, so those metrics are reported unavailable.

## 11. Exact versus conditional identity capture

Lifetime capture is almost entirely exact (8398/8400). Concurrent capture is mostly conditional (events 444/800,
hybrid 459/800). Many short-lived concurrent processes were attributed by pid and time but without a starttime
from the collector. This is consistent with the processes vanishing before enrichment (§13). Conditional
attribution must not be read as verified identity.

## 12. Metadata availability versus correctness

- Availability (field present) and correctness (present and equal to independent ground truth) are reported
  separately, each with a numerator and denominator.
- No incorrect eligible metadata values were observed in the fresh lifetime runs.
- An empty command line (`""`) is classified as uncertain: production uses the same value for an empty argv and for
  some failed reads, and observations carry no per-field provenance.
- RGID and EGID were not recorded by the relevant benchmark artifact schema (schemas 1–2). Unavailable ground truth
  is reported as unavailable, not as incorrect.

## 13. Enrichment diagnostics (concurrent; collector-wide)

| EXEC enrichment outcome | Events | Hybrid |
|---|---:|---:|
| Total attempts | 902 | 908 |
| Complete | 336 | 311 |
| Partial | 60 | 61 |
| Unavailable — vanished | 506 | 536 |

| Failure type | Events | Hybrid |
|---|---:|---:|
| FORK vanished failures | 478 | 504 |
| EXIT vanished failures | 454 | 477 |

These counters include background processes and are **not** benchmark-target-only counts. They support process
disappearance before or during enrichment as a major observed cause of missing metadata. They do not establish
that lock contention is the sole cause.

## 14. Deduplication and loss indicators

- **Reliability counters.** Zero connector loss indications, queue drops and listener errors. Zero EXEC-mismatch
  ambiguity, FORK parent mismatch and EXIT non-zombie counters.
- **Registry suppression.** Concurrent hybrid: 26. Lifetime hybrid: 988, 989 and 1001 per repetition (2978 total).
- **Duplicates.** No benchmark-target duplicate creations or exits were observed.
- **Loss.** Zero loss indications do **not** prove zero kernel notification loss, and a loss indication count is
  not a count of lost notifications.

## 15. Parent lookup functionality

| Mode | Attempts | Parent name available |
|---|---:|---:|
| Events concurrent | 428 | 423 |
| Hybrid concurrent | 406 | 404 |

This demonstrates functional availability only. It verifies neither parent-name correctness nor native lookup
speed.

## 16. Drain methodology

- Nine mode runs: nine terminated after consecutive empty polls, none at the maximum poll limit, no failures or
  interruptions.
- Every run records completeness as **uncertain**. An empty drain does not prove that all notifications were
  delivered or collected, and observations still queued when the collectors stop are not collected.

## 17. Historical missing kernel-data issue (resolved in 3d4f.3, pending native verification)

- **Root cause.** The original harness wrote concurrent raw runs as {mode, children, observations, harness_cpu_s,
  maxrss_kb_after}, with no kernel notification records. Lifetime raw runs include `kernel_events_for_children`.
  Both were verified against the backed-up original writer. The 3d4f.2 rescorer passed the missing field as
  `None`, and the evaluator then reported zero FORK/EXEC/EXIT capture. Schema-3 concurrent raw runs had the same
  omission.
- **Correction.** Kernel capture is computed only from recorded notification lists. Missing records give
  `unavailable`, polling gives `not_applicable`, and an unknown mode gives `unknown`; in each case the numerator and
  value are null and the generated-process denominator is kept. Original reported kernel aggregates are preserved
  separately, labelled `original_reported_not_recomputed`. The harness now records kernel notifications for
  concurrent runs too.
- **Tuple order.** Verified from the original writer as (type, pid, parent, kernel_ts, harness_receipt_ns,
  is_thread). Only harness_receipt_ns is used for attribution.

## 18. Comparison across phases

Concurrent full metadata (Phase 3D.2 and 3D.3 values are the original reported results):

| Mode | Batch | 3D.2 | 3D.3 | 3D.4G |
|---|---:|---:|---:|---:|
| Events | 10 | 78% | 98% | 100% |
| Events | 50 | 46.8% | 51.6% | 42% |
| Events | 100 | 20.8% | 23% | 19.6% |
| Hybrid | 10 | 72% | 100% | 90% |
| Hybrid | 50 | 26.4% | 27.6% | 29.2% |
| Hybrid | 100 | 20.6% | 21.4% | 24% |

Concurrent exact-identity creations (historical values from offline rescoring):

| Phase | Events | Hybrid |
|---|---:|---:|
| 3D.2 | 340/800 | 303/800 |
| 3D.3 | 348/800 | 290/800 |
| 3D.4G | 356/800 | 341/800 |

- Historical artifacts have no receipt times: their unknown-starttime matches are `pid_only_untimed`, whereas fresh
  ones are `pid_conditional`.
- The fresh concurrent legacy and corrected full-metadata counts agree.
- There is no consistent concurrent metadata improvement. The VM memory change (§19) confounds every cross-phase
  difference.

## 19. Reproducibility limitations

- **Memory changed.** Before the fresh runs: about 1.9 GiB RAM, 480 MiB available, 360 MiB swap used. During them:
  about 4.8 GiB RAM, 2.6–2.8 GiB available, no swap. CPU count stayed at 2.
- **Environment.** A guest VM, not bare metal. Each configuration was run once (3 repetitions for lifetimes).
- **Configuration record.** `config.json` lists modes that were not executed (§8).
- **Historical artifacts** lack receipt times, kernel records for concurrent runs, executable ground truth, and
  `rgid`/`egid`.

## 20. Research conclusions

1. **Lifecycle capture.** Within the tested scope, the event-driven collector captured every generated process's
   creation and exit natively. Identity was verified in 99.98% of lifetime-workload creations, with no observed
   duplicates or incorrect eligible metadata.
2. **Short-lived concurrent processes.** Identity verification and metadata acquisition remain the principal
   limitation. Process disappearance before enrichment is a major observed contributor. Its relationship to
   collector lock hold time is unmeasured natively.
3. **Earlier benchmark results.** Part of the historical "missing" results was a scoring artifact (pre-poll
   timestamps). The corrected methodology separates exact from conditional attribution, availability from
   correctness, and unavailable evidence from zero.
4. **No causal performance claim** across phases is supported.

## 21. Phase 3D.5 handover: motivation and measurable objectives

**Motivation.**

- *Native evidence:* concurrent exact identity is only 42–45%, full metadata about 30–32%, and collector-wide
  vanished enrichment outcomes number about 500 per run.
- *Synthetic evidence (not a native causal measurement):* the R2 probe shows that slow procfs retrieval delays
  poll progress while the collector lock is held (about 507 ms for 10 intercepted reads).

**Investigate and instrument:**

- socket receive latency;
- ingestion lock contention and hold time;
- time spent waiting for enrichment;
- procfs retrieval duration;
- queue residence time, queue depth and high-water marks;
- notification processing throughput;
- separating socket ingestion from enrichment;
- ordering and lifecycle invariants;
- metadata availability under concurrent short-lived workloads.

**Measurable objectives:**

- native per-notification timing distributions (n, median, p95, p99);
- lock-hold histograms;
- vanished-before-enrichment rate for benchmark targets specifically;
- exact-identity and full-metadata rates by batch size under a fixed VM configuration, compared with this
  baseline.

**Constraints:** preserve the 3D.3/3D.4B identity safeguards, the 3D.4C historical/current separation and the
diagnostic invariants. Loss stress and downstream validation remain later-phase work.

## 22. Final acceptance status

| Item | Status |
|---|---|
| Production verification (3D.4A–3D.4E collectors) | **Passed within the tested scope** (native regression and workloads) |
| Benchmark methodology 3d4f.2 (live native runs) | Executed |
| Benchmark reporting correction 3d4f.3 | Implemented and WSL2-validated; **pending native offline verification** (final batch not yet run) |
| Loss stress, downstream pipeline validation | Not performed (later phases) |

Phase 3D.4G is not finalised until the final native offline verification has been executed and reviewed.


## Final native acceptance - 2026-11-28

This section supersedes earlier pending-verification statements.

Status: PASS within the documented experimental scope.

Methodology: 3d4f.3
Output schema: 4

Final native environment:
- Kali Linux guest
- Kernel 6.16.8+kali-amd64
- Python 3.14.7
- Two CPU cores
- Approximately 4.8 GiB RAM
- Zero swap usage at verification

Source integrity:
- Eight final correction files verified against expected SHA-256 hashes.
- Native import paths verified.

Regression verification:
- Initial suite: 551 passed, 1 failed, 1 skipped.
- Existing timing-sensitive test:
  test_live_window_identical_across_approaches.
- Initial wall-clock spread: approximately 206.72 ms.
- Expected spread: less than 70 ms.
- Three targeted reruns passed without code changes.
- Final suite: 552 passed, 1 skipped in 111.24 seconds.
- Expected skip: original harness backup unavailable on Kali.
- The cause of the initial timing failure remains unproven.
- Original failure evidence was preserved.

Offline verification:
- Six datasets rescored successfully.
- All six original datasets remained unchanged.
- K1/K2 kernel evidence: 147/147.
- K3 fresh observation metrics: 51/51.
- K4 recorded kernel metrics: 126/126.
- K4 original kernel aggregates: 18/18.
- K5 historical recovery: 1/1.
- Total: 343/343 checks passed.

Historical recovery:
- Legacy creation count: 9727.
- Corrected creation count: 9732.
- Two hybrid and three polling observations recovered.
- Historical concurrent kernel evidence: unavailable.
- Polling-only kernel evidence: not applicable.

Native evidence directory:
/home/kali/Sentinel/benchmark-results/phase3d4g-20261128T123155Z-5601/final-3d4f3-20261128T175228Z-3176/resume-20261128T175521Z-5213

Original regression failure log:
/home/kali/Sentinel/benchmark-results/phase3d4g-20261128T123155Z-5601/final-3d4f3-20261128T175228Z-3176/pytest.log

Evidence provenance:
These results were transcribed from the project owner's native
terminal output. Original machine-generated artifacts remain on Kali.

Final limitations:
- Historical concurrent kernel capture cannot be recomputed.
- Historical receipt latency is not reconstructable.
- Historical full metadata ground truth is incomplete.
- Conditional association is not exact identity verification.
- Zero reported loss indications do not establish zero loss.
- VM memory changed between earlier and fresh experiments.
- Fresh polling-only lifetime experiments were not executed.
- Concurrent metadata improvement was not consistently demonstrated.

Phase 3D.4 native verification is accepted within this scope.
Phase 3D.5 may proceed.
