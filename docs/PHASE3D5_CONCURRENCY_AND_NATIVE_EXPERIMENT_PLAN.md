# Phase 3D.5 Batch 2: Concurrency Audit, Shutdown Contract and Controlled Native Experiment Plan

**Status:** implemented and validated in WSL2 with synthetic probes. **No native experiment has been run.** The
earlier report `docs/PHASE3D5_ARCHITECTURE_AND_INSTRUMENTATION.md` (Batch 1) is preserved; this document supersedes
it only where stated. Methodology `3d4f.3`, output schema `4` (all serialized changes additive).

## 1. Batch 1 architecture review

Batch 1 split the observation queue lock (`_qlock`) from the state lock (`_lock`), took `_lock` per notification
instead of per datagram, and made poll's fork-grace scan a non-blocking acquisition (≤ 4 consecutive deferrals). The
audit traced every acquisition (§4) and every method that previously relied on the datagram-wide lock. All `/proc`
I/O is still inside `_lock`, so no enrichment result is applied to state other than the state it was read against.

## 2. Confirmed defects (all corrected)

| ID | Defect | Origin | Evidence | Fix |
|---|---|---|---|---|
| D1 | A poll between FORK and EXEC of **one datagram** (grace period elapsed, slow listener) reported a **fork-only creation** (parent's image) + an exec transition instead of one exec creation | **New in Batch 1** (per-notification lock) | Deterministic barrier test failed on Batch 1 code (`test_grace_scan_between_fork_and_exec_of_one_datagram_does_not_fabricate_fork_only`) | Tracks record the datagram sequence that created them; the grace scan skips tracks of the in-flight datagram (`_Track.dgram`, `_inflight_dgram`) |
| D2 | Restart after a timed-out stop cleared the **shared** stop event: the old listener resumed → **two listeners** | Pre-existing (3C) | S11: original / instrumentation-only builds report `two_listeners_concurrently: true` | Per-session stop event; restart refused while the old listener is alive |
| D3 | `stop()` closed the socket under a live listener; the listener's `OSError` path then recorded a **spurious loss** and touched `_sock` | Pre-existing | Code inspection; covered by `test_timed_out_stop_...` (`loss_events == 0`) | Listener owns its socket (local reference), closes it on exit; errors after stop are not loss |
| D4 | Observations queued by a stopped session — including **late completions** after a timed-out stop — were delivered after restart | Pre-existing | S11: original builds publish 2 old-session observations after restart | `_Pending.session`; `_deliver` discards other-session observations (counted) |
| D4b | Lifecycle **tracks** from a stopped session (incl. late completions) produced fork-only observations in the next session | Pre-existing; found by S11 during this batch | S11 smoke run on the first Batch 2 build | New session drops earlier-session tracks (counted `previous_session_tracks_dropped`) |
| D5 | A poll racing `stop()` could overwrite STOPPED with DEGRADED | Pre-existing | Code inspection (runtime stops collectors after a 10 s join timeout) | Status changed only from RUNNING/DEGRADED |
| D6 | `instrument=False` still took timestamps on every path | Batch 1 | `test_disabled_instrumentation_takes_no_timestamps` | All timing guarded |
| D7 | `throughput.notifications_handled` included filtered thread notifications | Batch 1 (labelling) | Test | Kept (consumers), supplemented by `lifecycle_notifications_handled` / `filtered_notifications_handled` |

## 3. Verified concurrency guarantees

Checked items 1–10 of the brief:
1. No reverse acquisition order (§4); deadlock stress S4 completes in every build.
2. No `/proc` access under `_qlock` (append/swap only).
3. `_qlock` and `_diag_lock` are never nested.
4. Lifecycle state (`_tracks`, `_recent_exit`, `_inflight_dgram`) mutated only under `_lock`; session/shutdown fields
   are owned by the start/stop caller and the listener as documented in code.
5. Pending loss is set under `_lock → _qlock` and taken together with the drain under `_qlock`: never lost between
   them. Only the latest reason string is kept (pre-existing); the count is in `loss_events`.
6. Queue replacement (`self._out = deque()`) happens only under `_qlock`; appends only under `_qlock`.
7. Publication before mutation completes: an observation can be drained while its notification's remaining state
   updates are still running under `_lock`; delivery reads only the `_Pending` (claim, data), never tracks, so this
   is safe under the contract "delivery depends only on queued data".
8. Diagnostic increments: unchanged `_diag_lock` discipline; perf counters single-writer (§6).
9. Poll / ingest / stop / diagnostics together: S4 + shutdown tests, no deadlock; stop never takes `_lock`.
10. Hybrid registry: claims happen at delivery in queue order (unchanged); S9 signatures identical across all five
    builds; `test_registry_suppression_with_overlapping_poll_and_processing`.

**Supported caller contract (documented in `ingest()`):** one thread calls `ingest()` (the listener; replay/tests must
not call it concurrently) and one thread calls `poll()`. Concurrent callers keep state consistent (locks) but
interleave per notification, the grace-deferral counter is racy, and single-writer histograms may lose samples.

## 4. Lock ownership (Batch 2)

| Lock | Protected state | Acquisition sites | I/O under lock |
|---|---|---|---|
| `_lock` (state) | `_tracks`, `_recent_exit`, `_inflight_dgram`, lifecycle counters, `loss_events` | `ingest` (datagram counters; per notification; end-of-datagram clear), poll grace scan (try / forced), `_mark_loss`, `_start` (dropping previous-session tracks) | yes: one notification's child + parent reads; grace-scan parent reads |
| `_qlock` (queue) | `_out`, `_loss_pending`, queue gauge/counters | `_queue`, poll drain, `_mark_loss`, `perf_snapshot` | no |
| `_diag_lock` | metadata diagnostic counters | unchanged | no |
| registry lock | facts | unchanged | no |

Order: `_lock → _qlock`, `_lock → _diag_lock`. Never reversed, `_qlock`/`_diag_lock` never nested. `perf_snapshot()`
takes `_qlock` alone, after `diagnostics()` released `_diag_lock`.

## 5. Snapshot consistency contract

- **Histograms:** single writer; each record is bracketed by a sequence counter (seqlock). `snapshot()` retries up
  to 8 times and reports `consistent: true` only for a copy taken between equal, even sequence values — an exact,
  mutually consistent state (bucket sum == count; min/mean/max of one sample set). Otherwise `consistent: false`,
  skew ≤ one in-flight sample. S10: ~35–40 k concurrent snapshots per build, **0** validated violations, **0**
  unvalidated histograms observed.
- **Queue counters:** exact (read under `_qlock`): `inserted == removed + depth` always (S4/S10: 0 violations).
- **Not guaranteed:** consistency *between* histograms, between perf and the lifecycle counters, or between
  `notifications` counters and durations (no global lock by design). Labelled in `perf.consistency`.

## 6. Metric ownership

| Writer | Metrics |
|---|---|
| listener (`ingest` caller) | `recv_call`, `decode`, `ingest_lock_*`, `receipt_to_processing_start`, `handle_*`, `procfs_child`, `parent_lookup_listener`, `receipt_to_queued`, `filtered_handled`, first/last processing time |
| poll caller | `poll_lock_*`, `poll_queue_lock_*`, `parent_lookup_poll`, `queue_residence`, `poll_total`, `grace_scan`, `grace_deferral_span`, deferral/forced counters |
| under `_qlock` | queue depth/high-water/inserted/removed |
| start/stop caller | `shutdown` (except `late_completions_after_stop`: listener) |

Startup self-test runs before the listener exists and records nothing. After a restart, perf accumulates across
sessions (cumulative); `shutdown.session` distinguishes sessions.

**Histogram facts (tested):** bucket 0 = {0}; bucket i = [2^(i−1), 2^i − 1] ns; ≥ 2^62 ns saturates into bucket 63
(counted; min/max/sum exact). Percentile = inclusive upper bound of the bucket holding the nearest-rank sample, capped
at max (≤ 2× true value) — **never an exact sample value**. Empty → `count 0`, all statistics `null`. Memory: 64
ints + 6 scalars per histogram; 20 histograms.

**Metric definitions confirmed:** `recv_call` includes blocking idle time. `receipt_to_processing_start` starts when
userspace `recv()` returns — time spent in the kernel socket buffer before that is **not measured**. `queue_residence`
is the completed-observation queue. Throughput is listener processing throughput, not detection throughput.
Notifications ≠ observations (FORK yields none; EXEC/EXIT one each).

## 7. Ordering and lifecycle audit

All 14 required cases are covered deterministically (barrier lock wrapper `GateLock`, no sleeps), in
`tests/test_process_events_concurrency_3d5.py` plus existing suites: FORK+EXEC / FORK+EXIT / FORK+EXEC+EXIT with poll
interleaving (cases 1–3, 10), multiple EXECs (4), equal and missing timestamps (5, 6), delayed EXEC after EXIT
(existing R1/attribution tests, S9), PID reuse with non-empty queue (8, S9), delayed EXIT against a newer holder (9),
delivery while a later notification is handled (11), registry suppression with overlap (12), loss while lifecycle
incomplete (13), overflow between creation and exit (14). Already-queued observations keep their semantics: a later
transition never rewrites a queued observation (immutable `_Pending`). Documented ordering contract unchanged: one
listener, socket order, kernel-timestamp order within a datagram; no global cross-CPU order.

## 8. Fork-grace behaviour

Verified: the counter resets on every successful scan; the (N+1)-th poll after N=4 deferrals performs a blocking
acquisition and the scan; the fork-only observation is emitted once (no EXEC-derived duplicate; D1 fix prevents the
in-datagram case); the blocking fallback cannot deadlock (stop never takes `_lock`, the drain does not hold `_lock`).
A blocking acquisition bounds the number of skipped scans, **not wall-clock time**: progress depends on the listener
releasing `_lock` (after every notification) and on scheduling. New metrics `perf.grace`: `deferred`,
`forced_acquisitions`, `scan` (duration), `deferral_span` (first deferral → next scan), `parent_lookup`. The parent
lookup inside the grace scan is a stat read under `_lock` on the poll thread (rare path: fork-only children only).

## 9. Shutdown contract

`stop()` waits at most `stop_join_timeout_s` (default 2.0 s, unchanged; constructor option). It never kills threads
and does not drain queued observations. `diagnostics()["shutdown"]` reports: `stop_requests`, `last_stop`
{`elapsed_ns`, `join_timeout_s`, `listener_alive`, `in_flight` (listener inside `ingest`), `queued_observations`,
`socket` (`closed` / `closed_by_listener` / `close_deferred_to_listener` / `none`), `session`},
`late_completions_after_stop`, `restart_refused`, `stale_session_observations_discarded`,
`previous_session_tracks_dropped`, `listener_alive`, `session`. A timed-out stop sets `health.detail` to "shutdown
incomplete" and a warning. Notifications still in the kernel socket buffer are not counted (unmeasurable).

## 10. Restart safety

Restart (`start()` → `availability()` / `_start()`) is **refused** while the previous listener is alive (status
UNAVAILABLE, `restart_refused` counted; no socket opened). Each session has its own stop event and socket; a new
session discards earlier-session queued observations and tracks (counted). Repeated `stop()` is safe (re-joins a
still-alive listener). Tested: blocked enrichment, queued observations, listener error, repeated stop, restart after
clean and timed-out stop, late completion, blocked receive, no stale publication, diagnostics preserved.

## 11. Instrumentation overhead (synthetic, single thread, fake `/proc`, 3000 notifications, 5 reps)

Median [min–max], ns. "on"/"off" in the same build isolates instrumentation from architecture.

| Build | ingest / notification (on → off) | empty poll (on → off) | diagnostics() (on → off) |
|---|---|---|---|
| A original (no instrumentation) | 26 970 [26 230–27 880] | 717 | 3 851 |
| B/C instrumentation-only v2 | 32 240 → 28 530 | 1 550 → 866 | 48 780 → 3 649 |
| D/E revised (Batch 2) | 32 740 → 27 400 | 2 539 → 994 | 57 890 → 3 903 |

Instrumentation ≈ 4–5 µs per notification (~15% of a fake-`/proc` notification); the disabled revised build is
within the original's range (27.4 vs 27.0 µs, overlapping). The architecture itself adds ≈ 0.1–0.3 µs per empty poll
(second lock). `diagnostics()` with perf ≈ 50–60 µs (now exports buckets); not a hot path. Native relative cost
unmeasured (native procfs reads are slower, so the relative share is expected to be smaller — unverified).

## 12. Synthetic stress results (WSL2; correctness separate from timing)

Configurations: A original · B instrumentation-only v2 on · C v2 off · D revised on · E revised off. (C/E first run:
5 probes failed due to a probe-script bug treating a disabled snapshot as collected; fixed and C/E rerun completely —
both result files preserved.)

| Probe | Result |
|---|---|
| R2 | revised: not reproduced, 0.0 ms (Batch 1 baseline 505.0 ms) |
| S1 / S3 poll during blocked child read / parent lookup | returns only in D/E |
| S1/S3 ingestion during blocked enrichment | blocked in **all** builds (C2, structural) |
| S4 | no deadlock, 400/400 observations, 0 duplicates, queue counters consistent (all builds) |
| S5 | stop 2.0 s, listener alive (A–E); D reports it in diagnostics |
| S6 datagram interleaving | possible only in D/E; **no fork-only fabrication, single creation** in all builds |
| S7 bursts 100/500/1000 (+ thread clones) | all observations, 0 drops, 0 duplicates, 0 ordering violations; queue high-water ≈ 100–121 (poll every 5 ms) |
| S8 slow consumer (cap 200, 600 produced) | 200 delivered + 400 dropped = 600, queue never > 200, DEGRADED; identical in all builds |
| S9 reuse under backlog | observation signature **identical across all five builds** |
| S10 concurrent snapshots | 0 validated violations, 0 queue violations (B, D); C/E unavailable (correct) |
| S11 shutdown/restart | A/B/C: restart while alive succeeds → two listeners, 2 old-session observations published; D/E: refused, none published |
| S12 simulated socket pressure (AF_UNIX, rcvbuf 8 KiB, 4 000 dgram/s offered, 2 ms/read) | ≈ 279 sent / ≈ 121 sender EAGAIN (buffer full) in **every** build: the listener stalls during enrichment regardless of lock layout (C2). Not CN_PROC (no ENOBUFS semantics reproduced) |

## 13. Before-and-after measurements (S2: 60 processes, 2 ms child / 1 ms parent read, poll every 5 ms; 5 reps)

| Metric | A | B (instr, old layout) | C (old layout, off) | D (revised) | E (revised, off) |
|---|---|---|---|---|---|
| Throughput /s | 484 [468–502] | 477 [449–497] | 473 [465–496] | 494 [452–497] | 477 [469–486] |
| Poll median ms | 3.23 [1.75–3.33] | 1.66 [1.57–3.35] | 1.83 [1.56–3.44] | 0.044 [0.033–0.051] | 0.041 [0.037–0.050] |
| Poll p95 ms | 4.78 | 4.83 | 4.77 | 3.85 | 3.81 |
| State-lock hold max ms | n/a | 4.38 | n/a | 4.19 | n/a |
| Ingest lock wait max | n/a | 352 µs | n/a | 0.5 µs | n/a |
| Queue residence max ms | n/a | 8.86 | n/a | 6.54 | n/a |
| Queue high-water | n/a | 3 | n/a | 3 | n/a |
| Drops / duplicates / ordering violations | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 | 0/0/0 |

S7 throughput (notifications/s, no injected delay) overlaps across builds (≈ 26–34 k/s); no throughput difference is
claimed. **Defensible synthetic conclusion:** poll latency during enrichment is lower in the revised layout; ingestion
throughput and socket-drain behaviour are unchanged; correctness is unchanged.

## 14. Benchmark measurement definitions (harness additions)

- `--collector-instrumentation on|off` (default on) → `ProcessEventCollector(instrument=...)`; `config.json`
  `collector_perf_instrumentation` is the **selected** value; `execution.json` records per executed mode whether
  instrumentation was actually active.
- Provenance: `collector_lock_architecture`, `collector_module_file`, `collector_class`, `source_sha256` (all
  collector modules + harness + evaluator), `modes_available` (the historical `modes` key keeps its old meaning:
  available modes), `modes_requested`, executed modes in `execution.json`, environment in `env.json` (kernel, Python).
- Concurrent runs: `raw_runs.json[].perf_epochs` — collector-wide diagnostics at `before_batch10/50/100`,
  `after_last_batch`, `after_drain`. Interval distributions = **bucket-count differences** of consecutive epochs
  (`perf_stats.delta`); interval min/max unavailable; work is attributed to the epoch in which it was recorded (a
  notification crossing a boundary counts in the later epoch); background activity is included. Production state is
  never reset.
- Scoring unchanged (methodology `3d4f.3`); schema stays `4` (only additive keys/files; no existing field changed).

## 15. Native experimental configurations

| Config | Source tree | Lock layout (`collector_lock_architecture`) | Instrumentation |
|---|---|---|---|
| A | `trees/original_layout` (repo copy + comparison snapshot v2 as `process_events.py`) | `3d4-single-lock` | on |
| B | `trees/revised` (repo copy) | `3d5-split-queue-lock` | on |
| C | `trees/revised` | `3d5-split-queue-lock` | off |
| D | `trees/original_layout` | `3d4-single-lock` | off |

Primary: A vs B (architecture). Overhead: B vs C, A vs D. Differences of A/D vs the original 3D.4 collector: the
snapshot carries Batch 1 instrumentation (and v2's bucket export) and **not** the Batch 2 shutdown/D1 fixes (D1 cannot
occur under a datagram-wide lock; shutdown is outside the measured window). Disabled instrumentation in the snapshot
still takes a few timestamps (D6 was fixed only in the revised build), so A–D overhead slightly overstates zero cost.

Workload (verified CLI): `concurrent --batches 5 --life 0.005 --interval 0.5 --gap 1.0 --modes events hybrid --seed
20261125` (batch sizes 10/50/100 fixed in the harness), `RUNS=3` repetitions per configuration → 12 runs (24 mode
runs, 9 600 generated processes per configuration). No lifetime, loss, or downstream reruns; no receive-buffer change
(the default-buffer comparison only; socket-pressure experiments remain separate future work).

## 16. Experimental ordering

Latin-square rotation fixed before any run and written to `sequence.txt` (RUNS=3, D included): `A B D C`, `B D C A`,
`D C A B`. Before each run: load average, `MemAvailable`, swap used (in `runs.tsv` / `plan.json`). Failed runs are
recorded with their logs and **never retried**.

## 17. Source isolation

Each configuration runs the harness from its own full source copy; the harness resolves `sentinel` from its own tree
(`ROOT` from `__file__`, inserted first on `sys.path`). Before any run the script verifies, per tree: collector,
`perf_stats` and the harness's bound `pe_mod` all resolve inside the tree; the harness's `ProcessEventCollector` is
the tree's class; the architecture identifier is as expected; `instrument` on/off is effective. Tree file hashes are
recorded (`trees/*.sha256`); per-run `config.json` records `source_sha256` and the aggregator checks consistency per
configuration. The working repository's collector is never swapped.

## 18. Acceptance criteria

`acceptance.json` reports **experiment status only**: all planned runs valid (harness rc 0 and status complete,
expected architecture, expected instrumentation actually active), source hashes consistent per configuration,
historical artifacts unchanged (hash of every file under `benchmark-results` except the experiment, before vs after),
environment match (kernel 6.16.8+kali-amd64, Python 3.14.7 at `/usr/bin/python3`, 2 CPUs, 4.8 ± 0.3 GiB: recorded,
non-matching makes results non-comparable but does not abort), native regression suite rc 0, preflight rc 0 (abort
otherwise). It never declares an improvement.

## 19. Decision framework (applied by the owner to native results)

Compare ranges across ≥ 3 runs; overlapping ranges = no established difference.
- **A — poll latency better, metadata unchanged:** keep split-lock if correctness/overhead acceptable; do not claim the
  metadata problem solved.
- **B — socket receive pressure significant** (loss indications/ENOBUFS, `receipt_to_processing_start` growing with
  batch size): investigate a bounded ordered notification queue + one enrichment worker; do not assume earlier
  metadata.
- **C — procfs enrichment dominates** (`procfs_child`, `handle_exec` ≫ other stages, growing with batch size):
  reduce non-essential procfs work, keep identity validation reads.
- **D — instrumentation overhead material** (B vs C exact/full-metadata or timing ranges separate): optimize or make
  instrumentation default-off.
- **E — neither delivery nor processing improves:** reconsider retaining the split-lock complexity.
- **F — any correctness regression** (duplicates, identity/metadata loss in B vs A beyond run variability): do not
  accept until resolved.

## 20. Evidence export

`EXPORT_DIR` (optional) must be an existing, writable, owner-created directory (the Windows share is read-only from
Kali and is never written). The experiment directory is copied to `EXPORT_DIR/<experiment>`; `EXPORT_MANIFEST.tsv`
(relative path, size, SHA-256) is written to both copies and every file is compared with the Kali original (the
still-open orchestration log is the only exception). Kali originals are kept.

## 21. Remaining limitations

- C2: socket reception is still serialized with enrichment (S1/S3/S12, all builds). Not addressed; decision deferred
  to native data (§19 B/C).
- All procfs I/O remains under the state lock (listener-only contention).
- Stop does not drain; a listener blocked in `/proc` survives the join (now truthfully reported and contained).
- Grace fairness bounds skipped scans, not time.
- Snapshot consistency is per histogram and per queue, not global.
- Synthetic results (WSL2, fake `/proc`) do not establish native performance; S12 does not reproduce CN_PROC ENOBUFS.
- The orchestration was tested end-to-end in WSL2 with a **synthetic stub harness** (real collectors of each tree on
  synthetic notifications); the real harness, preflight and native suite were not run (native-only).

## 22. Final acceptance gate (corrections before native execution)

1. **D5 made atomic.** The earlier guard was a non-atomic check-then-write, and `Collector.warn()` also performs an
   unlocked RUNNING→DEGRADED transition. Under the runtime contract a poll overlaps `stop()` only when the runtime's
   10 s loop join times out, which is rare but possible. Every status transition of this collector (`start`, `stop`,
   `warn`, loss degradation, recovery to RUNNING, restart refusal) now runs under a reentrant leaf `_status_lock`.
   Two tests force the real interleaving (the poll thread's read starts a concurrent `stop()` before the write). Both
   **fail with the lock replaced by a no-op and pass with it**; a third checks normal degradation and recovery.
2. **Aggregator/harness contract.** The aggregator read `status.json`/`status`; the harness writes
   **`run_status.json` with key `state`**, so every native run would have been classified invalid. Fixed. Diagnostics
   are now matched to raw runs by `mode` (not position), and executed modes must equal requested modes. New
   `tests/test_phase3d5_harness_aggregate_contract.py` runs the **real** `phase3d2_harness.main()` concurrent command
   (real writers, ModeRun construction, `poll_once`/`_record`, scoring and collector; only spawning, the socket and
   `/proc` are faked; `--allow-non-native` debug flag, outputs labelled non-native) and aggregates its real outputs.
   The earlier hand-built fixtures were corrected to the real format.
3. **Interval validity.** An interval is computed only from bucket differences of two snapshots that are present,
   have 64 buckets, are both `consistent: true` and are monotonic. Otherwise it is
   `{"unavailable": "<reason>"}` (not measured / no buckets / incompatible layout / inconsistent snapshot /
   non-monotonic). Whole-run values from an inconsistent final snapshot are null. Percentiles are never subtracted.
4. **Comparability.** A/D and B/C share definitions for `receipt_to_processing_start`, `procfs_child`,
   `parent_lookup_listener`, `handle_exec`, `queue_residence` and `poll_total`. Lock metrics (`ingest_lock_*`,
   `poll_lock_*`, `poll_queue_lock_*`, `grace_scan`) have layout-specific definitions and are excluded from A-vs-B
   indicators. The original-layout snapshot takes timestamps with instrumentation **disabled** (receive, decode, lock,
   handling, procfs, parent and poll paths), so **A vs D is not a clean instrumentation-overhead measurement**. B vs C
   is clean (the revised disabled path takes no timestamps, tested).
5. **Workload identity.** One `WORKLOAD` array for all runs; no receive-buffer option is passed. The concurrent
   command constructs `ModeRun(mode, interval)` with `rcvbuf=None` (kernel default) in every configuration.
   `RUNS=3 × {A,B,D,C}` = 12 runs.
6. **Acceptance classification.** `complete` requires: every configuration in the recorded sequence has ≥ 1 planned
   run and all its runs valid; consistent source hashes; historical inputs unchanged; native regression suite rc 0;
   preflight rc 0; matching environment. A complete run set on a non-matching environment is
   `complete_environment_mismatch`; anything else is `incomplete_or_invalid` with explicit `blockers`. Failed runs
   are never retried.
7. **Environment.** `environment.json` records measured and expected values (kernel, Python version and path, CPUs,
   memory with tolerance); it is copied into `plan.json` and `acceptance.json`.

## 23. Native S4 failure and recovery (2026-11-29)

**Evidence (native Kali, 6.16.8+kali-amd64, Python 3.14.7, 2 vCPU, 4.79 GiB, no swap; all 16 hashes matched).**
- First regression run (`phase3d5-native-comparison-20261129T174438Z/logs/pytest.log`): 595 passed, 1 failed, 1
  skipped (346 s). Failure: `test_concurrent_ingest_poll_diagnostics_no_deadlock_consistent`,
  `completed_without_deadlock and not errors`. The script stopped; no benchmark workload ran.
- Targeted re-run (`recovery-20261129T175244Z-5481`): killed by an external 120 s deadline (rc 124); load average
  reached 53.34.
- Direct S4 with less desktop activity (`s4-direct-20261129T175934Z-2059/s4.log`): completed, 120/120 observations,
  0 duplicates, 0 ordering violations, counters consistent, 35.3 s elapsed. The 15 s stack dump showed the feeder in
  `ingest` (acquiring `_lock` after a datagram), two readers in pure-Python histogram statistics (`perf_stats._stats`,
  `bucket_upper`), the poller at the blocking fork-grace acquisition of `_lock`, and the main thread in `feeder.join`.
  Every thread then finished.
- These directories are preserved; the recovery batch writes a new experiment directory, and `historical.*.sha256`
  covers them.

**Cause: not established.** Leading hypothesis: three unpaced spinning threads (poller plus two readers that each build
the full diagnostics, including about 20 histogram snapshots) compete with one feeder for the GIL on 2 vCPUs under a
heavily loaded host, so the feeder could not finish 120 notifications in 60 s. For comparison, the same workload takes
about 0.015 s in the lock-step probe. Intermittent production lock starvation or deadlock is not ruled out by
the evidence, but the review found no mechanism:
- Acquisition graph: `_lock -> _qlock` and `_lock -> _diag_lock` only. `_status_lock` is a leaf; `warn()` takes no
  lock. The registry lock is a leaf: `claim()` runs in `_deliver` with no collector lock held, and `snapshot()`
  holds only its own lock. `perf_snapshot()` reads histograms lock-free and takes `_qlock` alone, after
  `_diag_lock` is released. No cycle exists.
- `ingest()` releases `_lock` after every notification. The poller blocks on `_lock` only after
  `GRACE_MAX_DEFERRALS` skipped scans. `threading.Lock` is not FIFO, so a waiter's latency depends on scheduling,
  but every holder releases in bounded time absent stuck `/proc` I/O.
- Stack dump: no thread was inside a critical section waiting on another lock.

**Confirmed probe defects (fixed).**
1. A missed feeder deadline was reported as `completed_without_deadlock: false`. Deadline expiry is not deadlock.
2. After `t.join(10)` the main thread called `poll()` even if the polling thread was still alive. That is two
   concurrent `poll()` callers, outside the single-poller contract and the single-writer histogram contract.
3. The timeout report called `diagnostics()` / `perf_snapshot()`, which take collector locks, after a possible hang.
4. The poller and readers were unpaced busy-spin loops, the feeder's progress was not reported, and the unfinished
   threads were neither named nor given stacks.

**No production defect identified; no production code changed.** Histogram computation was not optimized.

**Revised S4 contract** (`phase3d5_synthetic_probes.py`)
- **S4A `s4_concurrent` (correctness).** A `threading.Barrier(4)` releases the feeder, the poller and two
  diagnostic readers together every round. Each does one bounded unit per round: ingest `chunk` lifecycles, one
  `poll()`, or one `diagnostics()` plus `registry.snapshot()`. Every intended operation is counted, and the probe
  requires that every worker completed every round. Overlap with ingestion is measured per round from timestamps
  (`overlapping_rounds`, required > 0 for each worker type).
- **S4B `s4_stress` (contention).** Free-running workers with explicit cooperative pacing (`poll_pace_s` 0.5 ms,
  `diag_pace_s` 2 ms; `sleep` releases the GIL). Completion requires all three of:
  - the feeder delivered all 2n notifications before the deadline;
  - every worker exited without error;
  - polls and diagnostics both ran while the feeder was active.
- **Shared finish.**
  - Threads are joined against one deadline.
  - On expiry no collector lock is taken, no extra `poll()` runs, the unfinished threads are named with their stacks
    (`sys._current_frames`), and the outcome comes from lock-free progress counters sampled over 1 s:
    `deadline_expired_progressing` or `stalled_no_progress`. The latter is a deadlock suspect;
    `deadlock_confirmed` is always false.
  - The final drain `poll()` runs only after the polling thread has exited.
  - Worker exceptions are collected with the worker's name.
- **Isolation.** `run_isolated()` runs either probe in a child interpreter, with faulthandler dumping all stacks
  5 s before a hard timeout. The parent kills the child at the hard timeout and reports `subprocess_hard_timeout`
  with the stderr tail.

**Why this does not weaken verification.** Ingestion, polling and two diagnostic readers still run concurrently,
and overlap is now measured and required rather than assumed. The workload (FORK+EXEC then EXIT per pid) and the
assertions are unchanged: 2n observations, 0 duplicates, 0 ordering violations, emitted totals equal delivered,
`inserted == removed + depth`. In addition, missing operations, missing overlap, worker errors, timeouts and
stalls now fail explicitly.

**Tests** (`tests/test_process_events_perf.py`, `-k s4`): S4A isolated with instrumentation on and off; S4B isolated;
slow enrichment; deliberate reader failure (not success, error captured); deliberate stall (deadline, stall
classification, stacks, no lock-taking report, safe cleanup after opening the gate); isolated child deadline and hard
timeout with stack evidence.

**Native recovery.** `phase3d5_native_comparison.sh` step 9a runs these targeted tests (log `logs/s4_targeted.log`,
load average recorded) before the full suite. The order is: full suite, then preflight, then the 12 runs. Any
failure stops the batch, and the failure is preserved.

## 24. Native results, closure and Phase 3D.6 handoff (2026-11-30)

Sections 1–23 are kept as written before the native runs. The native results, their recomputation and the owner's
architectural decision are in `PHASE3D5_FINAL_REPORT.md`; the evidence reference is in
`benchmark-results/phase3d5-native-20261129-evidence/`.

**Section 19 framework applied** (report §15):
- A: not established.
- B: not observed.
- C: partly (procfs ≈ 89–91% of B handling time); procfs reduction deferred.
- D: events CPU ranges separate, so instrumentation is now default-off in the runtime.
- E: native performance not improved; split-lock retained on synthetic correctness and latency-isolation grounds.
- F: no B-vs-A regression; the C vs D events identity separation is unresolved.

**Source provenance:**
- The native experiment used the S4-recovery manifest `641917ad…ca814`, preserved byte-identical as
  `scripts/native_validation/phase3d5_native_tested_manifest.sha256` and in the evidence directory.
- The operational manifest `phase3d5_batch2_manifest.sha256` was regenerated after finalization; it covers the 16
  native-tested paths plus 5 finalization paths.
- Every changed hash is listed in `scripts/native_validation/phase3d5_post_native_changes.txt`.
- Post-native changes do not alter collector behaviour (`process_events.py` and `perf_stats.py` are unchanged).
  They add a runtime config default, make the probes' instrument flag explicit, and add documentation and tests.

### Phase 3D.6 handoff: Event Loss, Stale Tracks and Reconciliation Reliability (planning only)

**Research questions:**
- Can kernel notification loss (ENOBUFS, sequence gaps) be detected reliably, and distinguished from userspace
  queue pressure?
- Can missing FORK, EXEC or EXIT notifications be reconciled safely from `/proc` and the poller without fabricating
  lifecycles?
- How should stale tracks expire, and how should PID reuse after a loss gap be handled without identity errors?
- What happens downstream when observations are dropped?
- When, by measured loss, backlog or recovery time, is decoupling socket reception from enrichment justified? What
  evidence would justify a dedicated ingestion worker?
- Carried over from 3D.5:
  - the C vs D events identity separation (counterbalanced design, more runs);
  - serial-enrichment vs `/proc` lifetime attribution;
  - the cause of the first S4 failure.

**Baselines to reuse:** the Phase 3D.5 native medians and ranges (`recomputed.json`), the `loss_events` /
`queue_dropped` / `reconciliations` counters, `receipt_to_processing_start`, the queue high-water mark, and S12
socket-pressure probes.

**Acceptance conditions (proposed):**
- induced-loss experiments (small `receive_buffer_bytes`) report loss, with no fabricated or duplicate lifecycles;
- exact/conditional identity is never upgraded by reconciliation;
- PID-reuse tests pass;
- fully counterbalanced native design with at least 5 runs per cell;
- no regression against the Phase 3D.5 baselines.

**Risks:**
- reconciliation creating false identities after PID reuse;
- an extra queue delaying enrichment and lowering metadata coverage;
- loss detection depending on kernel behaviour that varies across versions;
- 2-vCPU scheduling noise.

