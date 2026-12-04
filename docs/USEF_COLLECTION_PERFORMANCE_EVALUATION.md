# USEF Collection-Inclusive Performance Evaluation (Phase 2, final)

**Status:** complete and independently verified (2026-11-24).
**Results directory:** `benchmark-results/reference-2026-11-24-collection-paired/full-20261124T0648Z/`
**Verification:** `verification.json` in that directory: **17/17 checks passed**.
**Harness:** `scripts/bench_collection_paired.py` (Phase 2F, crash-safe). **Verifier:** `scripts/verify_collection_paired.py`.

> Phase 1 ([USEF_PERFORMANCE_EVALUATION.md](USEF_PERFORMANCE_EVALUATION.md)) measured only the event-processing
> layer. This report adds **real telemetry collection** (procfs, inotify, socket tables). In that setting, a design
> where every consumer runs its own collectors is compared against sharing one set of collectors.

---

## 1. Research question and objectives

**Question.** Real collectors (procfs, inotify, sysfs/socket tables) produce the events. Several consumers (detection,
context graph, incidents, etc.) need the same events. What is the monitoring cost, latency and fidelity of:

* (A) giving every consumer its **own collectors**,
* (B) sharing one set of collectors through **USEF**, or
* (C) sharing one set of collectors with **direct calls** (no fabric)?

The comparison is run as the number of consumers k grows.

**Objectives.**
1. Measure monitor-process CPU per run, per poll cycle and per useful event for k = 1, 2, 4, 8, 16.
2. Compare the approaches **paired within blocks**, so that environmental drift cancels.
3. Measure collection and processing latency, memory (secondary), recall, delivery equivalence and duplicates.
4. Detect and report environmental interference instead of hiding it.
5. Separate what A vs B gains from **sharing collectors** from what it gains from **USEF itself**. The B vs C
   comparison isolates USEF.

## 2. Experimental design

| Item | Value |
|---|---|
| Approaches | 3: independent (A), USEF (B), single-direct (C) |
| Consumer counts k | 1, 2, 4, 8, 16 |
| Repetitions per k | 10 |
| Blocks | 50 measured blocks (one per repetition × k); each block runs all 3 approaches back-to-back |
| Approach order | Seeded, **balanced**: each of the 6 permutations is used equally often per k (checked by `check_plan_balance`) |
| Measured runs | 150 |
| Warm-up | 2 unmeasured blocks (k=1, k=16) = 6 runs, excluded from all analysis |
| **Total runs** | **156** |
| Seed | 20261116 (plan); bootstrap seed 20261117 |
| Isolation | Every run is a fresh subprocess; every calibration is a fresh subprocess |
| Analysis unit | Paired ratio and paired difference of monitor CPU within a block |

Runs are subprocess-isolated, so there is no shared heap or JIT state between approaches. The block design means each
comparison is made between runs about 13 s apart, under the same machine conditions.

## 3. The three approaches

* **A: Independent collectors.** Each of the k consumers owns a full pipeline: ProcessCollector, FileCollector and
  NetworkCollector, a Normalizer and the consumer. Total collector work is k × one set. This is how k independent
  tools would run on one host.
* **B: Shared via USEF.** One set of collectors and one Normalizer publish into the production `EventFabric`. The k
  consumers subscribe, and USEF fans each event out to all k (per-priority buckets, batch/stage dispatch, causal
  consumers).
* **C: Shared, direct calls.** One set of collectors and one Normalizer. Each normalized event is passed to the k
  consumers in a plain loop. This is the minimal sharing baseline: it shares collection like B, with no fabric.

All three use the unmodified production collectors and normalizer. No production code was changed for this evaluation.

## 4. Workload and environment

**Workload.** The original `bench_collection.py --generator` is reused unmodified, so the schedule is byte-identical
across every run.

* **Actions.** 160 actions, one every 50 ms, cycling through four kinds:
  * long-lived processes (lifetime 0.6 s);
  * short-lived processes (lifetime 0, exiting immediately);
  * file create, then modify, then delete;
  * TCP loopback connections.
* **Ground truth.** 8 classes, each with 40 expected events. `ground_truth == schedule` was checked for every run.
* **Polling.** Interval 250 ms. Fixed measurement window of **46 poll cycles**, identical for all approaches. The
  window is derived only from the schedule: actions × dt + 2 × lifetime + 1.5 s margin, plus 3 drain cycles.

**Environment.**

| | |
|---|---|
| Host | Windows 11 + WSL2, kernel 6.6.87.2-microsoft-standard-WSL2, systemd enabled |
| CPU | 13th Gen Intel Core i5-13450HX, 16 logical CPUs |
| OS / Python | Ubuntu 26.04, Python 3.14.4 |
| Run time | 2026-11-24 06:47:52 → 07:27:47 UTC (40 min), detached (`setsid`) process |
| PSI | available (recorded, diagnostic only) |

## 5. Calibration and measurement methodology

* **Monitor CPU.** `getrusage(RUSAGE_SELF)` user + sys of the monitor process over the fixed window. This includes
  collection, normalization, distribution and consumers. `getrusage` is used because `os.times` has 10 ms granularity.
* **Activity CPU.** CPU of the generator and its children, i.e. the kernel fan-out side. Reported so that cost is not
  silently shifted outside the monitor.
* **Per-cycle and per-event costs.**
  * CPU per cycle = monitor CPU / 46.
  * CPU per useful event = monitor CPU / 240. The 240 ground-truth events are the observable ones; short-lived
    processes are excluded.
* **Collection latency.** Time from the generator action to the poll cycle that observed it (cycle-indexed, no per-event
  map). The **primary** pipeline is the one that delivers to consumer 0. For A, "other pipelines" are the other k−1
  collector sets.
* **Processing latency.** Time from the hand-off (after normalization) to the consumer. This separates distribution cost
  from waiting for other collectors in the same cycle (the intra-cycle wait).
* **Calibration.** Before and after every block, a fresh subprocess runs a fixed workload: 10,000 CRC32 iterations over
  256 KiB plus 20 ProcessCollector snapshots, about 0.41 s. **Predeclared flag rules:**
  * calibration CPU > 1.5 × the experiment median;
  * calibration wall > 1.5 × median;
  * pre/post CPU disagreement > 1.5×.
  Flags never adjust measurements. Flagged blocks stay in the primary analysis, and a sensitivity analysis excludes them.
* **Validity.** A run is valid only if the generator finished with at least 3 drain cycles remaining, delivery
  invariants hold, and shared consumers received identical content. Invalid runs would exclude their whole block from
  paired analysis. None occurred.
* **Statistics.**
  * Medians and IQRs per (approach, k).
  * Paired ratios and differences per block, with sign counts.
  * A percentile bootstrap (10,000 resamples) of the median paired ratio, reported only when n ≥ 8. Here n = 10 per k.

## 6. Benchmark reliability and verification

**Crash safety (Phase 2F).** The previous full attempt (`reference-2026-11-18-collection-paired/`) was killed after
115/150 measured runs. Its results existed only in memory, so they were lost. That directory is preserved untouched as
an audit record. Phase 2F added:

* **Append-only journal** (`journal.jsonl`): every calibration and every run is fsync'd with a per-record SHA-256 the
  moment it completes. A torn final line is recoverable; any other damage is rejected.
* **Atomic writes** (temp file, fsync, rename) for every output file.
* **`--resume`**: validates the configuration fingerprint (plan, seed, parameters, thresholds, window, calibration) and
  the harness hash, then skips completed blocks.
  * An incomplete block is **re-run in full** as a new attempt, because paired comparison needs all three runs under
    the same calibrations.
  * Partial runs are kept in `abandoned_runs.json` and excluded from analysis.
  * Every resume is recorded in `metadata.json`.
* **`--detach`** (new session leader, stdin from `/dev/null`, persistent `stdout.log`) and **`--status`**: process
  liveness is checked by pid plus `/proc` start time (pid-reuse safe), together with a journal replay.

**Tests.** 28 new tests (`tests/test_bench_collection_paired_recovery.py`) cover crashes:
* before, during and after a run, and during persistence (torn write);
* between approaches, during pre- and post-calibration, and during aggregation;
* across multiple successive interruptions.

They also cover duplicate and out-of-order rejection, plan, seed, parameter and code mismatch, the status probe,
detachment, and verifier compatibility on a full 50-block design with a mid-block interruption.

**Full suite: 249 passed.**

**Live interruption pilot.** `reference-2026-11-24-collection-paired/pilot-20261124T064214Z/`:
* The pilot ran detached and was **killed with SIGKILL** after 2 of the 3 runs of block `r00-k16`.
* `--status` reported it as interrupted.
* `--resume` re-ran `r00-k16` in full (attempt 1) and kept the 2 earlier runs as abandoned. It completed 18/18 runs
  with 0 invalid and 0 flagged.
* The verifier passed all checks: 37 journal records, 2 abandoned runs, 1 resume.

**Detached survival.** A `setsid` process launched from a WSL session kept running after that session exited and
through idle periods with no WSL client attached. The full experiment ran detached for 40 minutes, monitored only
through its on-disk log.

**Full experiment verification (`verification.json`, all PASS):**

| Check | Result |
|---|---|
| All planned runs present | 150/150 measured, 6 warm-up |
| Blocks complete and in planned order | yes (50/50) |
| No duplicate run identities | 156 unique |
| Required repetitions per (approach, k) | 15 cells × 10 |
| Journal integrity; raw_runs.json == journaled completed attempts | 263 records, 0 abandoned, 0 resumes |
| Invalid runs | 0 |
| Workload equivalence (ground truth == schedule) | all runs |
| Shared approaches: identical content to every consumer | all runs |
| Shared approaches: delivered == normalized × k | all runs |
| Delivery problems | none |
| Identical window cycles within block == planned (46) | yes |
| Generator completion margin ≥ 0 | min 5 cycles (all runs 5) |
| Calibration flags reproduce from thresholds | 0 flagged of 50 |
| Aggregates recompute from raw | 60 distributions |
| Invalid-block exclusion | none needed |
| Paired ratios / differences / signs (primary + sensitivity) | reproduce |
| Bootstrap counts, statuses, intervals | reproduce (n=10 ≥ 8, seed 20261117) |

The full experiment needed **no recovery**: it ran uninterrupted, with 0 resumes and 0 abandoned runs.

## 7. Comparative CPU analysis

**Monitor CPU per run (s), median [IQR], n = 10 per cell**

| k | Independent (A) | USEF (B) | Direct (C) |
|---|---|---|---|
| 1 | 0.368 [0.350–0.390] | 0.389 [0.343–0.399] | 0.373 [0.352–0.396] |
| 2 | 0.579 [0.544–0.628] | 0.374 [0.349–0.406] | 0.345 [0.328–0.363] |
| 4 | 0.896 [0.869–0.925] | 0.357 [0.332–0.372] | 0.367 [0.323–0.381] |
| 8 | 1.468 [1.449–1.537] | 0.357 [0.334–0.379] | 0.358 [0.340–0.384] |
| 16 | 2.614 [2.587–2.645] | 0.371 [0.319–0.382] | 0.386 [0.352–0.401] |

User and system CPU split the same way: at k=16, A has 1.370 s user and 1.269 s system; B and C are each about 0.19 s
user and 0.17 s system. **A grows almost linearly with k**: about 0.15 s per extra consumer, mostly procfs, socket
table reads and inotify work duplicated in every collector set. **B and C stay flat at about 0.36–0.39 s** across k.
Fan-out of 243 normalized events to up to 16 consumers is negligible next to collection.

**CPU per poll cycle (ms):**

| k | A | B | C |
|---|---|---|---|
| 1 | 8.01 | 8.46 | 8.10 |
| 2 | 12.58 | 8.14 | 7.50 |
| 4 | 19.48 | 7.77 | 7.99 |
| 8 | 31.91 | 7.76 | 7.77 |
| 16 | 56.83 | 8.06 | 8.40 |

**CPU per useful event (ms):**

| k | A | B | C |
|---|---|---|---|
| 1 | 1.53 | 1.62 | 1.55 |
| 2 | 2.41 | 1.56 | 1.44 |
| 4 | 3.73 | 1.49 | 1.53 |
| 8 | 6.12 | 1.49 | 1.49 |
| 16 | 10.89 | 1.55 | 1.61 |

**Activity-side CPU** (generator plus kernel work on the activity side) is about 0.73–0.87 s in every cell, with no
systematic difference between approaches. Monitor savings are not cost moved to the activity side. A's activity CPU at
k=16 is slightly lower (0.73 s); this is descriptive only.

**Saturation and overruns.** 0 overruns in all 150 runs, and no run saturated. Even A at k=16 used about 57 ms of a
250 ms cycle. At this event rate none of the approaches is near a capacity limit, so throughput is fixed by the
schedule and is **not** evidence of superiority.

## 8. Latency analysis

**Collection latency p95** (action to the observing poll) is about 207–215 ms for all approaches and all k. It is
dominated by the 250 ms polling interval, not by the approach. C at k=1 has a wider IQR (208.7–249.0 ms); this is
descriptive and not consistent across k.

* **A's other pipelines.** Their p95 grows with k: 212, 217, 226 and 239 ms at k = 2, 4, 8 and 16. The k collector sets
  poll sequentially in one cycle, so later sets see events later.
* **Consequence.** In A, consumers other than consumer 0 receive data later as k grows; in B and C every consumer gets
  the same, single observation.

**Processing latency p95 (hand-off → consumer, ms):**

| k | A | B (USEF) | C (direct) |
|---|---|---|---|
| 1 | 0.059 | 0.171 | 0.059 |
| 2 | 0.056 | 0.195 | 0.096 |
| 4 | 0.043 | 0.245 | 0.153 |
| 8 | 0.037 | 0.366 | 0.219 |
| 16 | 0.031 | 0.471 | 0.404 |

USEF adds measurable distribution latency: about +0.11 ms at k=1 and about +0.07 ms at k=16 over direct calls. This
comes from batching, buckets and stage dispatch. Both B and C grow with k, because consumer 0 waits for the fan-out
order; A delivers per pipeline, so its processing latency stays tiny.

These are **sub-millisecond** effects, three orders of magnitude below the polling-dominated collection latency.

The intra-cycle wait p95 is about 6.5–7 ms for B and C at all k. For A it falls from 6.7 to 3.2 ms as k grows, because
the primary pipeline polls first.

## 9. Memory analysis (secondary, caveated)

Peak RSS growth during the run (KB, median):

| k | A | B | C |
|---|---|---|---|
| 1 | 128 | 128 | 192 |
| 2 | 384 | 256 | 256 |
| 4 | 512 | 384 | 384 |
| 8 | 1024 | 768 | 768 |
| 16 | 1664 | 1280 | 1280 |

A grows more steeply, with about 1.3× the shared approaches at k=16. B and C are indistinguishable. **Caveats:**
* RSS is coarse (page and allocator granularity, 128 KB steps here).
* It is process-level, and the baseline is sampled from `/proc/self/status`.
* Consumers here are lightweight recorders; real consumers would dominate memory.

Treat this as directional only.

## 10. Event recall and equivalence

* **Recall at consumer 0** is identical for all approaches and every k, with median and minimum the same across all
  150 runs:

  | Event class | Recall |
  |---|---|
  | Long-lived processes (exec and exit) | 1.000 |
  | Files (create, modify, delete) | 1.000 |
  | Network connections | 1.000 |
  | **Short-lived processes** | **0.000** |

  The short-lived processes exit immediately (lifetime 0) and are invisible to 250 ms procfs polling. This is the known
  polling blind spot (eBPF is the planned fix). It is **identical across approaches**, so it does not bias the
  comparison, but it is a real fidelity limitation of every procfs design.
* **Equivalence.**
  * Ground truth equals the schedule in every run.
  * In B and C, every consumer received byte-identical content (digest equality) in every run, and
    delivered = normalized × k.
  * 0 delivery problems.
  * Median normalized events per run: 243 for B and C. For A the median is 969, because each of its k collector sets
    normalizes the same activity again.
* **Duplicates and spurious events.**
  * Collector-level duplicates are about 0–2 per collector set per run in all approaches.
  * For B and C, consumer-delivered duplicates scale with k: one collector duplicate is fanned out to k consumers. That
    is expected and identical to how a real event is fanned out.
  * The ProcessCollector duplicate classification (totals across 50 runs per approach) is below.

  | Approach | Spurious unreadable-exe | Zombie confirmed | Unclassified |
  |---|---|---|---|
  | A | 64 | 56 | 0 |
  | B | 54 | 41 | 0 |
  | C | 63 | 56 | 0 |

  The spurious unreadable-exe events are the known zombie defect: an unreadable `/proc/<pid>/exe` produces a
  spurious exec-transition `process.created`. The defect is a production ProcessCollector bug, **not fixed by design
  of this evaluation**, and it occurs at similar rates per run in all approaches. In A it is spread across k collector
  sets, so the per-set rate is lower.

## 11. Paired statistical analysis (primary; flagged-block sensitivity is identical because 0 blocks were flagged)

Paired monitor-CPU ratio per block. Bootstrap 95% CIs are for the median ratio; n = 10 blocks per k.

| k | Pair | Median ratio | Range | Median diff (s) | Ratio > 1 | Bootstrap 95% CI |
|---|---|---|---|---|---|---|
| 1 | A ÷ B | 1.017 | 0.816–1.156 | +0.007 | 5/10 | 0.922–1.087 |
| 1 | A ÷ C | 1.045 | 0.775–1.111 | +0.017 | 6/10 | 0.950–1.095 |
| 1 | B ÷ C | 1.016 | 0.823–1.138 | +0.005 | 6/10 | 0.960–1.080 |
| 2 | A ÷ B | **1.573** | 1.373–1.763 | +0.204 | 10/10 | 1.476–1.598 |
| 2 | A ÷ C | **1.680** | 1.367–2.067 | +0.236 | 10/10 | 1.485–1.894 |
| 2 | B ÷ C | 1.079 | 0.917–1.376 | +0.027 | 8/10 | 0.984–1.173 |
| 4 | A ÷ B | **2.568** | 2.225–2.995 | +0.551 | 10/10 | 2.326–2.775 |
| 4 | A ÷ C | **2.506** | 2.126–3.145 | +0.551 | 10/10 | 2.397–2.694 |
| 4 | B ÷ C | 0.973 | 0.820–1.177 | −0.011 | 4/10 | 0.939–1.092 |
| 8 | A ÷ B | **4.109** | 3.529–5.405 | +1.100 | 10/10 | 3.722–4.450 |
| 8 | A ÷ C | **4.029** | 3.632–4.663 | +1.121 | 10/10 | 3.837–4.457 |
| 8 | B ÷ C | 1.016 | 0.825–1.128 | +0.006 | 6/10 | 0.915–1.092 |
| 16 | A ÷ B | **6.919** | 6.167–11.693 | +2.252 | 10/10 | 6.653–8.968 |
| 16 | A ÷ C | **6.714** | 5.770–8.604 | +2.219 | 10/10 | 6.369–7.474 |
| 16 | B ÷ C | 0.940 | 0.621–1.248 | −0.025 | 3/10 | 0.717–1.041 |

**Order effects.** The median relative CPU by position is 0.96–1.03 for every approach, so no material
first, second or third position effect was detected. The balanced design neutralises any residual effect.

**Run-to-run variability.** The coefficient of variation of monitor CPU is 2–9% for A and 8–19% for B and C. The
largest is B at k=16, 18.5%, which includes one block whose A ÷ B ratio was 11.7. Shared-approach runs are short in
absolute CPU (about 0.37 s), so scheduler noise is a larger fraction of them.

## 12. Charts and tables

Rendered from the verified `aggregated.json` / `paired.json` (`scripts/bench_collection_paired_charts.py`) into
`benchmark-results/reference-2026-11-24-collection-paired/full-20261124T0648Z/charts/`:

| Chart | File |
|---|---|
| Monitor CPU per run | `monitor_cpu_by_k.svg` |
| CPU per poll cycle | `cpu_per_cycle_by_k.svg` |
| CPU per useful event | `cpu_per_useful_event_by_k.svg` |
| Activity-side CPU | `activity_cpu_by_k.svg` |
| Processing latency p95 | `processing_latency_p95_by_k.svg` |
| Collection latency p95 | `collection_latency_p95_by_k.svg` |
| Peak RSS growth | `rss_growth_by_k.svg` |
| Paired CPU ratios (log₂, parity line) | `paired_cpu_ratio_by_k.svg` |

The raw tables are in the same directory: `aggregated.csv` and `paired.csv`, plus the full per-run `raw_runs.json`.
`scripts/summarize_collection_paired.py <dir>` prints every table in this report from those files.

## 13. Environmental anomalies and limitations

* **Environment during the final run was quiet.**
  * All 100 calibrations succeeded: CPU median 0.411 s, range 0.395–0.482 s, max/median 1.17, below the 1.5 threshold.
  * **0 of 50 blocks were flagged**, and no extension was recommended.
  * The sensitivity analysis is therefore identical to the primary analysis.
* **The earlier interrupted attempt did meet interference.** In `reference-2026-11-18-collection-paired/`, calibration
  CPU rose to 0.58–0.89 s from about 10:24 UTC, and benchmark CPU rose 2–3× for every approach. Those blocks would have
  been flagged. That attempt's data was lost in the crash (only `run.log` summaries remain) and is not used in any
  result here. It does show that the calibration detects real slowdowns.
* **Single host, virtualised.** One WSL2 VM on a laptop CPU with hybrid P- and E-cores. Absolute numbers will differ
  elsewhere; the ratios are the transferable result.
* **Polling collectors only.** All approaches share the 250 ms procfs, inotify and socket-table design. Short-lived
  processes are missed by all of them, and collection latency is bounded by the interval. An event-driven (eBPF) source
  would change the absolute costs.
* **Lightweight consumers.** Consumers record events and digests. Real detection and graph consumers would add
  per-event cost, which **raises** B's and C's fan-out cost relative to collection.
* **One workload intensity.** About 4.8 actions/s, unsaturated. Results at much higher event rates, where USEF's
  batching or load shedding could matter, are not measured.
* **Single process.** In A, the k pipelines share one process. k separate agent processes would add per-process
  overhead (interpreter, memory) not measured here, so A's cost is a **lower bound**.
* **RSS is coarse** (section 9).
* **Known production defect.** The ProcessCollector zombie defect (section 10) is present in all approaches and left
  unfixed by instruction.

## 14. Conclusions

**Supported by the experiment** (all 10/10 blocks agree, and bootstrap CIs exclude 1):

1. **Sharing one set of collectors cuts monitor CPU, and the saving grows with consumer count.** Independent collectors
   used 1.57× (k=2), 2.57× (k=4), 4.11× (k=8) and 6.92× (k=16) the CPU of USEF. The ratios against direct calls are
   similar. In absolute terms, A costs about 0.15 s more per added consumer per 11.5 s window; the shared approaches
   stay flat at about 0.37 s.
2. **Sharing improves timeliness consistency.** In A, the other pipelines' collection latency grows with k (p95 up to
   239 ms at k=16). In B and C, all consumers receive one identical observation.

**No measurable difference (inconclusive):**

3. **At k = 1 the three approaches are indistinguishable** (ratios about 1.02–1.05, CIs include 1). With one consumer
   there is nothing to share.
4. **USEF vs direct calls (B ÷ C): no measurable CPU difference at any k.** The medians are 0.94–1.08 and every CI
   includes 1. The CPU benefit in this setting comes from **sharing collection**, not from USEF specifically. USEF did
   not add measurable CPU overhead either.

**Descriptive observations (not significance-tested):**

5. **USEF adds sub-millisecond distribution latency.** Processing p95 was 0.17–0.47 ms against 0.06–0.40 ms for direct
   calls, at every k. This is negligible next to the polling-dominated ~210 ms collection latency, but it is a real cost.
6. **Recall, equivalence and delivery reliability are identical** across approaches, with 0 delivery problems.
   Short-lived process recall is 0 in all approaches, a polling limitation.
7. **Memory growth is lower with sharing** (about 1.3× less at k=16). This is coarse and directional.

**Overall.** This setting is polling collectors at a modest, unsaturated event rate. Sharing collectors is clearly
preferable once there are **two or more consumers**, and matters more as k grows. USEF delivers that sharing with no
measurable CPU penalty against a hand-written fan-out, at a sub-millisecond latency cost. Its added value over direct
calls lies in properties this benchmark does not reward: priorities, load shedding, error isolation, causal ordering
and accounting. This experiment shows **neither a CPU advantage nor a CPU disadvantage for USEF over direct calls**, and
USEF is **not** universally superior. With one consumer it brings no benefit.

## 15. Reproducibility

Run inside WSL (Linux required):

```bash
cd /mnt/d/skills/Sentinel
PY=~/.venvs/sentinel/bin/python
bash scripts/wsl-test.sh -q                                    # full test suite (249 passed)
$PY scripts/bench_collection_paired.py --pilot --detach --out benchmark-results/<new-dir>   # pilot, detached
$PY scripts/bench_collection_paired.py --detach --out benchmark-results/<new-dir>/full-<ts> # full experiment
$PY scripts/bench_collection_paired.py --status <dir>          # running / interrupted / completed + counts
$PY scripts/bench_collection_paired.py --resume --detach --out <dir>   # after an interruption
$PY scripts/verify_collection_paired.py <dir>                  # writes verification.json (never overwrites)
$PY scripts/bench_collection_paired_charts.py <dir>            # writes <dir>/charts/*.svg (never overwrites)
$PY scripts/summarize_collection_paired.py <dir>               # prints the report tables
```

Defaults reproduce this design:
* k = 1 2 4 8 16, 10 repetitions, seed 20261116;
* 160 actions at 50 ms, lifetime 0.6 s, interval 250 ms, 46-cycle window, 3 drain cycles, 1.5 s margin;
* warm-up blocks at k = 1 and k = 16.

Output directories are never overwritten. Use `--resume` only on an interrupted experiment; it refuses any
configuration or code mismatch.

**Preserved prior results (untouched):**
* `reference-2026-11-16-*` (Phase 1 / Phase 2 / Phase 2C pilot);
* `reference-2026-11-18-collection-paired/` (two pilots plus the interrupted 115/150 attempt).

## Phase 3D.8 corrective timing addendum

The Phase 2 paired procedure executes a fixed number of cycles. It sleeps toward the next absolute target, rebases
that target when it is missed, and finishes immediately after the final cycle and generator check. Kernel scheduling
can delay the wake or extend a measured work interval. Equal numbers of cycles do not guarantee equal wall duration.

The current harness records `fixed-cycle-timing-v1` as additive evidence. It includes the nominal minimum elapsed
time, actual elapsed time, target, start and finish offsets for each cycle, deadline rebases and maximum start
lateness. An invalid timeline invalidates the measurement. A valid timeline at least one full slot longer than the
nominal minimum is tagged `not_comparable_as_fixed_wall`. The flag is for equal-wall exposure claims. The fixed-work
CPU comparison still applies its original workload, drain, calibration and saturation rules. Cycle overruns record
elapsed work-interval time, which may include OS preemption. They do not identify CPU service time.

The schedule, generator workload, stop boundary and saturation threshold are retained. New timestamp bookkeeping
has a small execution cost. Keep historical and new raw records tied to their executable source, and avoid pooling
elapsed-time samples across source or environments without checking comparability. Earlier results are unchanged.
See the [regression reliability report](PHASE3D8_REGRESSION_RELIABILITY.md).
