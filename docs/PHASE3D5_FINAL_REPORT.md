# Phase 3D.5 Final Report: Event-Collector Concurrency, Instrumentation and Native Comparison

Status: finalization, 2026-11-30. Phase 3D.5 builds on committed revision `de11962` (end of Phase 3D.4).

This report consolidates the Phase 3D.5 work and does not replace the working documents:
- `PHASE3D5_ARCHITECTURE_AND_INSTRUMENTATION.md` (Batch 1 design, synthetic results);
- `PHASE3D5_CONCURRENCY_AND_NATIVE_EXPERIMENT_PLAN.md` (Batch 2 audit, experiment plan, acceptance gate,
  S4 recovery).

Their earlier observations are kept as written.

**Evidence labels used throughout:**
- **[synthetic]**: WSL2 or fake-`/proc` results.
- **[native]**: Kali results taken from the archived experiment.
- **[recomputed]**: values newly calculated on 2026-11-30 from the archived per-run artifacts.

**Conclusion strength:** each conclusion is labelled **demonstrated**, **supported (uncertain)** or **unresolved**.

## 1. Research objective

Determine whether the CN_PROC event collector's single state lock lets slow `/proc` enrichment delay polling,
queued-observation delivery and diagnostics. Determine whether a revised lock layout removes that coupling without
losing lifecycle or identity correctness. Measure the effect natively with enough instrumentation to locate
processing costs.

## 2. Original architecture and limitations

**Original layout** (`3d4-single-lock`):
- One listener thread receives each datagram and handles every notification under one lock (`_lock`), including
  the synchronous `/proc` enrichment reads.
- `poll()` takes the same lock to run the fork-grace scan and drain the output queue.
- `diagnostics()` takes it as well.

**Demonstrated [synthetic] (S1/S3):** while enrichment was blocked inside `/proc`, `poll()` could not deliver
already-queued observations and diagnostics could not return.

**Pre-existing lifecycle defects found during Phase 3D.5 (Batch 2):**
- restart after a timed-out stop started a second listener;
- the socket was closed under a live listener;
- tracks and observations of a stopped session leaked into the next session;
- status writes raced `stop()`.

## 3. Revised architecture (`3d5-split-queue-lock`)

- **State lock `_lock`:** held per notification. Every notification of a datagram is handled under its own
  acquisition.
- **Queue lock `_qlock`:** guards only the bounded output queue, the pending loss record and the queue counters. It
  is held for an append or a swap, never across I/O.
- **Drain:** `poll()` drains under `_qlock` alone.
- **Fork-grace scan:** `poll()` attempts `_lock` non-blocking. It blocks only after `GRACE_MAX_DEFERRALS`
  consecutive skipped scans.
- **Diagnostics counters:** guarded by a separate `_diag_lock`.
- **Status:** transitions are serialized by a leaf `_status_lock`.
- **Sessions:** each session has its own stop event. Restart is refused while the previous listener is alive.
  Stale-session observations and tracks are discarded and counted.
- **Identity registry:** the `(pid, starttime)` claim registry is unchanged.
- **Queue capacity:** 50,000, unchanged.
- **Detailed instrumentation (optional):** fixed-size log2 histograms, written lock-free with a seqlock (single
  writer).

## 4. Synchronization and lock ownership

**Acquisition order (never reversed):** `_lock → _qlock` and `_lock → _diag_lock`.
- `_qlock` and `_diag_lock` are never held together.
- Nothing takes `_lock` while holding either of them.
- `_status_lock` and the registry lock are leaves: `registry.claim()` runs in `_deliver` with no collector lock held.
- `perf_snapshot()` reads histograms lock-free and takes `_qlock` alone.

**Demonstrated [synthetic]:** lock-order tests, forced-race status tests, and the S4 correctness and stress probes.

**Demonstrated [native]:** the full regression suite (602 passed) and the targeted S4 tests (7 passed).

**Unresolved:** `threading.Lock` is not FIFO, so waiting time depends on scheduling. Intermittent starvation under
workloads other than those tested is not ruled out.

## 5. Lifecycle and restart correctness

**Demonstrated [synthetic and native regression]:**
- no fork-only observation is fabricated between FORK and EXEC of one datagram;
- no second listener after a timed-out stop;
- the socket stays owned by a live listener;
- stale-session observations and tracks are discarded and counted;
- STOPPED is never overwritten.

## 6. Synthetic experimental findings [synthetic]

These are from Batch 1 and Batch 2 (see the working documents). They were not repeated in this batch.
- **Blocking behaviour:** with the split layout, `poll()` delivers queued observations and `diagnostics()` returns
  while enrichment is blocked (S1/S3). The original layout blocks.
- **Ordering:** S2/S6–S12 show no ordering violations, duplicates or queue-accounting errors.
- **Timing:** synthetic timings are machine-dependent and are not native performance evidence.

## 7. Native experimental methodology [native]

**Environment:**
- Kali GNU/Linux Rolling, kernel `6.16.8+kali-amd64`.
- Python 3.14.7 at `/usr/bin/python3`.
- 2 vCPUs, 4.79 GiB guest-visible RAM, swap 0 before every run.
- WSL false, PID-namespace levels 1, CN_PROC preflight passed.

**Configurations** (each runs in its own isolated source tree):

| Config | Layout | Detailed instrumentation |
|---|---|---|
| A | original single-lock (instrumentation snapshot v2) | on |
| B | revised split-lock | on |
| C | revised split-lock | off |
| D | original single-lock (snapshot v2) | off |

**Sequence:** `A:1 B:1 D:1 C:1 / B:2 D:2 C:2 A:2 / D:3 C:3 A:3 B:3`.
- This rotates configuration order but is **not fully counterbalanced**.
- D immediately precedes C in every block, and each configuration appears once per position only partially.
- Order effects therefore cannot be excluded.

**Workload** (verified in every archived `config.json`):
- `concurrent --batches 5 --life 0.005 --interval 0.5 --gap 1.0 --modes events hybrid --seed 20261125`.
- Burst sizes 10, 50 and 100, five batches each, so 800 processes per mode execution.
- Effective receive buffer: kernel default. Diagnostics report `rcvbuf: null`. The harness's unused CLI default
  `rcvbuf: 4096` appears in `config.json` but is not applied by the concurrent command.

**Totals:** 12 runs × 2 modes = 24 mode executions, 19,200 generated processes.

**Unit of replication:** the whole run (n = 3 per configuration × mode). Processes are not independent repetitions.
Statistics are medians with min–max ranges over the three runs, and overlapping ranges mean no established
difference.

**Acceptance (archived `acceptance.json`):**
- `complete`, 12/12 runs valid, source hashes consistent, no blockers.
- 16-file source manifest verified, SHA-256 `641917ad…ca814`.
- 5,029 historical files unchanged.
- Targeted S4: 7 passed in 9.93 s.
- Full regression: 602 passed, 1 skipped in 124.66 s. The native skip is
  `test_benchmark_methodology_audit.py:190` ("original harness backup not present on this host"). The WSL2 skip is
  the native-only PID-namespace test `test_process_events.py:658`. They are different tests.

## 8. S4 failure and recovery history

**First native attempt** (`phase3d5-native-comparison-20261129T174438Z`):
- The regression gate failed: 595 passed, 1 failed, 1 skipped in 346.27 s. The failure was the original S4 stress
  test. No benchmark ran.
- Targeted re-run: exit code 124 at an external 120 s deadline, with load average up to 53.34. Both values are
  **owner-reported**; the archived `resources.log` records only 4.08 / 10.98 / 6.10.
- Direct S4 run: completed in 35.277 s, 120/120 observations, no errors, duplicates or ordering violations, queue
  counters consistent. The 15 s stack dump showed no thread waiting on a lock while holding another.

**Confirmed probe defects (fixed):**
- deadline expiry was labelled as deadlock;
- the poller and diagnostic threads were unpaced busy-spin loops;
- a second concurrent `poll()` could run during cleanup;
- the timeout report took collector locks;
- there was no progress or stack reporting.

**Recovery:**
- a barrier-coordinated correctness probe and a paced stress probe;
- explicit completion criteria and stall-vs-progress classification;
- subprocess isolation with faulthandler stacks;
- no production change.

**Results:**
- [synthetic] 70/70 isolated runs, 35/35 repeated 2-CPU test runs, full WSL2 602/1.
- [native] targeted 7 passed, full 602 passed and 1 skipped, then 12/12 valid runs.

**Cause: unresolved.** Busy-spin and GIL contention on an overloaded 2-vCPU guest is the leading hypothesis
(supported, uncertain).

## 9. Native lifecycle correctness [recomputed]

Totals over all 24 mode executions:

| Metric | Total |
|---|---:|
| Generated processes | 19,200 |
| Attributed creation captured | 19,200 |
| Attributed exit captured | 19,200 |
| Exact identity matches | 8,943 |
| Conditional identity matches | 10,257 |
| Full metadata | 6,906 |
| Duplicate creations / exits | 0 / 0 |
| Missing creations / exits | 0 / 0 |
| Collector loss events | 0 |
| Observation queue drops | 0 |

**Demonstrated for this workload:** complete attributed lifecycle capture with no duplicates.

**Limits:**
- Zero reported loss events does not prove every kernel notification arrived.
- Zero duplicates applies only to the tested workload.
- Attributed capture is not independently verified identity for every process (see §10).
- No universal reliability claim is made.

## 10. Exact versus conditional identity

- **Exact match:** the observation's `(pid, starttime)` was confirmed against ground truth.
- **Conditional match:** attributed to the process by pid and lifecycle without confirmed starttime. Usually the
  process had already exited before enrichment could read `/proc`.

Conditional identity is **not** equivalent to exact identity. 53.4% of creations (10,257 of 19,200) were matched
only conditionally.

## 11. Metadata coverage [recomputed]

Whole-run percentage of generated processes, median [min–max], n = 3:

| Config | Events exact identity | Events full metadata | Hybrid exact identity | Hybrid full metadata |
|---|---|---|---|---|
| A | 40.625 [37.375–44.375] | 32.125 [27.625–37.25] | 47.125 [31.375–47.125] | 31.875 [21.125–34.125] |
| B | 50.375 [39.625–51.875] | 41.375 [30.25–42.625] | 47.0 [33.5–51.75] | 33.0 [22.75–44.125] |
| C | 47.75 [39.75–48.25] | 37.625 [29.625–40.75] | 47.0 [46.625–57.0] | 34.875 [34.625–41.375] |
| D | 53.625 [53.375–58.25] | 43.125 [40.5–51.375] | 51.625 [36.25–56.25] | 42.125 [22.125–46.875] |

**B − A (medians):**
- events: exact +9.75 pp, full metadata +9.25 pp;
- hybrid: exact −0.125 pp, full metadata +1.125 pp.

All A/B ranges overlap, so no difference is established. Events-only medians are encouraging; hybrid results are
mixed.

**Configuration D has the highest median coverage in every column.**
- C vs D is the same comparison with instrumentation off in both, except that D's snapshot still takes timestamps.
- Events-only exact identity ranges do **not** overlap: C 39.75–48.25 vs D 53.375–58.25.
- The ordering confound (D always ran immediately before C) and n = 3 prevent attributing this to the lock layout.
- This is **unresolved** and is a Phase 3D.6 entry question (§17). It is not concealed.

**Per burst size, exact identity %** (median [range]; full tables in `recomputed.json`):

| Config / mode | burst 10 | burst 50 | burst 100 |
|---|---|---|---|
| A events | 100 [98–100] | 44.0 [34.4–57.6] | 37.8 [21.2–39.0] |
| B events | 100 [98–100] | 51.2 [44.4–60.0] | 40.6 [31.2–47.6] |
| C events | 100 [100–100] | 51.2 [43.6–55.2] | 40.8 [26.0–45.4] |
| D events | 100 [100–100] | 50.4 [48.8–60.0] | 50.6 [45.4–58.8] |
| A hybrid | 94 [90–100] | 38.8 [37.2–54.8] | 38.6 [21.6–47.0] |
| B hybrid | 100 [96–100] | 49.2 [21.6–58.8] | 40.6 [32.8–43.8] |
| C hybrid | 100 [92–100] | 58.0 [56.4–68.0] | 36.4 [31.2–53.0] |
| D hybrid | 100 [100–100] | 38.0 [36.0–55.2] | 52.4 [29.0–54.6] |

**Why metadata falls with burst size while lifecycle capture stays complete:**
- **Observed:**
  - creation and exit attribution stay at 100%, so the notifications are received;
  - exact identity and full metadata fall from about 100% at burst 10 to about 37–53% at burst 100;
  - `procfs_child` mean time grows modestly with burst (B events per-epoch medians: 113 → 148 → 169 µs);
  - `receipt_to_processing_start` p95 does not grow (32.77 µs bucket);
  - enrichment `unavailable` counts are large (for example B events, median 436 of 937 FORK attempts).
- **Supported hypothesis (uncertain):**
  - each burst of 100 processes yields about 300+ lifecycle notifications handled serially by one listener;
  - at roughly 5,000–6,000 notifications per busy second, the tail of a burst is enriched tens of milliseconds
    after its FORK, longer than the 5 ms process lifetime;
  - so `/proc/<pid>` has disappeared before the read (short lifetime × `/proc` availability window × serial
    synchronous enrichment).
- **Not established:**
  - how much scheduling contention on 2 vCPUs contributes;
  - how much instrumentation overhead contributes.

## 12. Processing and polling performance [recomputed]

A versus B, median [min–max]. Percentiles are approximate log2-bucket upper bounds.

| Metric | A events | B events | A hybrid | B hybrid |
|---|---|---|---|---|
| poll p95 (ms) | 8.389 [8.389–10.58] | 9.475 [8.389–11.09] | 9.635 [8.389–11.00] | 9.368 [8.389–10.10] |
| receipt→processing p95 (µs) | 32.77 [32.77–32.77] | 32.77 | 32.77 | 32.77 |
| child procfs mean (µs) | 161.1 [145.5–171.4] | 157.2 [156.7–172.6] | 168.3 [165.2–205.4] | 183.3 [167.1–184.7] |
| parent lookup mean (µs) | 140.2 [75.4–148.9] | 118.1 [104.2–126.5] | 170.9 [72.0–179.5] | 173.0 [80.9–177.3] |
| EXEC handling mean (µs) | 203.7 [186.7–232.5] | 207.7 [199.0–255.7] | 240.9 [210.0–254.1] | 276.0 [245.0–292.2] |
| queue residence p95 (ms) | 501.2 [501.0–505.0] | 501.0 [500.1–504.2] | 536.9 [536.9–581.3] | 585.5 [536.9–595.6] |
| notifications / busy s | 5,859 [5,751–6,165] | 5,976 [5,735–6,064] | 5,470 [5,063–5,520] | 5,089 [5,081–6,010] |
| notifications / span s | 163.2 [163.1–163.3] | 162.3 [162.0–164.0] | 161.4 [161.4–162.0] | 162.0 [161.3–162.1] |
| queue high-water | 216 | 216 [200–216] | 216 [193–216] | 215 [195–216] |
| grace deferrals | 0 | 0 | 0 | 8 [3–9] |
| forced grace acquisitions | n/a (A) | 0 | n/a (A) | 0 |

**Harness CPU (s):**
- A: events 0.510 [0.510–0.516], hybrid 0.804 [0.775–0.827].
- B: events 0.503 [0.501–0.515], hybrid 0.832 [0.804–0.865].

**Maximum RSS:** about 46 MB (events) and about 51 MB (hybrid) in every configuration, with overlapping ranges.

**Enrichment attempts (complete / partial / unavailable):** per configuration in `recomputed.json`. EXIT
enrichment is "unavailable" by design (the process is gone).

**Findings:**
- **No consistent polling-latency or throughput improvement is demonstrated:** every A/B range overlaps, and B's
  median is worse for events poll p95 and hybrid queue residence.
- **Queue residence (~0.5 s)** is dominated by the 0.5 s polling interval. It is not a lock-contention measure.
- **Receipt-to-processing** is a userspace interval (receipt to start of handling), not kernel-to-userspace latency.
- **Throughput:**
  - "per busy second" is notifications divided by handling time. It is not a demonstrated maximum sustainable
    socket throughput.
  - "per span second" is bounded by the workload's spawn rate.
  - Counts include filtered thread notifications (B: 6–17 per run).
  - Collector-wide metrics include host activity outside the generated workload.
- **Lock metrics:** wait and hold times measure different critical sections in the two layouts and are excluded
  from A/B comparison.
- **Scope of A vs B:** it compares complete architectures (baseline vs revised), not an isolated lock-splitting
  change.

## 13. Instrumentation overhead (B vs C, revised layout) [recomputed]

Harness CPU time:

| Mode | B (on) | C (off) | Relative difference of medians |
|---|---|---|---|
| events | 0.503483 [0.500515–0.514658] s | 0.475714 [0.473335–0.485633] s | +5.8% |
| hybrid | 0.831457 [0.804364–0.864902] s | 0.778353 [0.775393–0.820672] s | +6.8% |

- **Events:** the ranges do not overlap, so the difference is supported (uncertain, n = 3).
- **Hybrid:** the ranges overlap.
- **Scope:** these are descriptive harness CPU-time differences, not universal instrumentation overhead or
  system CPU use.
- **Metadata:** B vs C metadata ranges overlap.
- **A vs D** is not a clean overhead measure, because the D snapshot still takes timestamps with instrumentation
  off.
- **Missing values:** timing values are null for C and D (unavailable), never zero.

## 14. Limitations and threats to validity

- n = 3 runs per cell. Ranges, not inferential statistics.
- Sequence rotation is not full counterbalancing; D→C adjacency in every block.
- One host, one 2-vCPU VM, one synthetic workload. 5 ms lifetimes are deliberately adversarial.
- Approximate percentiles (log2 buckets, at most 2× resolution). Many p95 values sit on bucket bounds (for example
  8.389 ms, 32.77 µs).
- Collector-wide counters include unrelated host processes.
- The original-layout snapshot (A/D) is a reconstruction with instrumentation added (baseline snapshot v2), not the
  unmodified pre-3D.5 file.
- Zero loss and zero drops do not prove lossless reception; kernel-side loss detection is a Phase 3D.6 question.
- The cause of the first S4 native failure is unresolved.

## 15. Architectural decision (owner decision, not produced by the aggregator)

Evaluation against the decision framework (plan §19), applied to the archived ranges:

| Branch | Condition | Native result | Implication |
|---|---|---|---|
| A | poll latency better, metadata unchanged | not established (overlap) | no latency claim |
| B | socket pressure (loss, receipt→processing grows) | not observed (0 loss; 32.77 µs flat) | no ingestion worker |
| C | procfs enrichment dominates and grows with burst | partly: procfs ≈ 90% of handling time in B (`procfs_ns_inside_state_lock` / busy); mild growth | procfs reduction is a valid future direction; deferred (§17) |
| D | instrumentation overhead material | events CPU ranges separate (+5.8%) | **make instrumentation default-off** (done, §16) |
| E | neither delivery nor processing improves natively | applies to native performance | split-lock retained on correctness grounds (below) |
| F | B vs A correctness regression | none: B ≥ A medians, 0 duplicates | accepted. C vs D events identity separation is unresolved (§11) |

**Discrepancies reported to the owner:**
- Branch E says to *reconsider* the split-lock complexity. It has been reconsidered and retained.
- Branch C's procfs direction is deferred rather than acted on.
- Neither requires an architecture change in this batch.
- The C vs D observation falls outside branch F's B-vs-A definition and is recorded as unresolved, not dismissed.

**Retain:**
- the split state / queue locks with per-notification state locking and independent queue synchronization;
- diagnostics and status synchronization;
- fork-grace deferral;
- shutdown and restart protections;
- identity-registry safeguards;
- the bounded queue (capacity unchanged);
- configurable detailed instrumentation (now default-off in the runtime);
- the native experiment infrastructure.

Rationale:
- The retained items carry demonstrated synthetic latency-isolation and lifecycle-correctness benefits, and
  regression-tested defect fixes.
- Natively the layout neither improved nor established a regression versus A.

**Defer:**
- a dedicated socket-reception or ingestion worker;
- an asynchronous enrichment worker;
- a new intermediate event queue;
- a queue-capacity increase;
- further procfs optimization;
- Rust and eBPF.

Rationale:
- Zero reported loss and zero queue drops give no evidence for another worker in this workload.
- An extra queue could delay enrichment further and reduce metadata for short-lived processes.
- Re-evaluate in Phase 3D.6 when loss, backlog or recovery measurements support it.

## 16. Instrumentation configuration (closure change)

- **Production runtime:** `collectors.process_events.performance_instrumentation`, default **false**.
  `sentinel/runtime.py` `build_collectors` passes it to the collector as `instrument=`.
- **Constructor default:** `ProcessEventCollector(instrument=True)` is unchanged, for API compatibility and for
  callers that construct the collector directly (tests, benchmark harness, probes).
- **Precedence:**
  - The runtime config value applies to every runtime-built collector.
  - Direct constructor callers get exactly what they pass, or the constructor default if they pass nothing.
- **Benchmarks and probes stay explicit:** the native harness always sets `instrument` from
  `--collector-instrumentation`, and the comparison script passes it per configuration. Synthetic probes now pass
  `instrument=True` or `False` explicitly.
- **With instrumentation off:**
  - `diagnostics()["perf"]` is `{"enabled": false, "status": "unavailable"}`;
  - loss, queue-drop, lifecycle, identity, enrichment, shutdown and health diagnostics are unchanged.
- **Tests:** `tests/test_phase3d5_instrumentation_default.py`.
- **Native verification scope:**
  - Native C and D exercised explicit instrumentation-off collectors. They did **not** exercise this new runtime
    configuration boundary, which is verified by WSL2 tests only.
  - The change selects an already-tested constructor setting (`instrument=False`, measured natively as C). It does
    not alter collector behaviour.

## 17. Deferred research questions

- Why did D exceed C on events exact identity, with non-overlapping ranges? Distinguish an order effect, the
  residual timing in snapshot v2, and a layout effect. Use a fully counterbalanced design with more runs.
- How much of the burst-size metadata loss is serial synchronous enrichment versus `/proc` lifetime? Which
  non-essential procfs reads can be removed while keeping the identity-validation reads (framework C)?
- What caused the original S4 native failure?

## 18. Phase 3D.6 entry criteria

Phase 3D.6 is "Event Loss, Stale Tracks and Reconciliation Reliability"; the planning handoff is in the plan doc §24.
Entry requires all of:
- the Phase 3D.5 commit is in place;
- this report has been reviewed by the owner;
- the native evidence archive checksums are recorded (`benchmark-results/phase3d5-native-20261129-evidence/`);
- the WSL2 suite is green.

## Evidence provenance

- **Successful experiment:** `phase3d5-native-comparison-20261129T181930Z`.
- **Failed first attempt:** `phase3d5-native-comparison-20261129T174438Z`, with its recovery and direct-S4
  diagnostics.
- **Export:** `Sentinel-native-evidence-20261130T061526Z-4798.tar.gz`, SHA-256
  `4c493b09945491b85684a9176cae3e7aa42037ee101616183cbd883218bcf869`.
- **Contents list:** SHA-256 `b4950ca32ddbd64cacfd30a939dcd610fd46f2b4e6dffb1e444f4db0cd9c7abe`.
- **In-repository record:** `benchmark-results/phase3d5-native-20261129-evidence/` (`EVIDENCE.md`, archived small
  files, `recomputed.json`, checksums).
- **Native-tested source manifest:** `641917ad…ca814`, kept as `archived/source_manifest.sha256`. Post-native
  finalization sources are listed in plan §24.
