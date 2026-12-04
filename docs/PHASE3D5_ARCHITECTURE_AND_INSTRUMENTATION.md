# Phase 3D.5 (Batch 1: 3D.5A–3D.5D): Collector Architecture, Instrumentation and Lock Separation

**Status:** implemented and validated in WSL2 with synthetic probes only. **Native verification has not been
performed.** Nothing here establishes a native performance change.
Baseline revision (owner-supplied): `de11962`. Benchmark methodology `3d4f.3` and output schema `4` are unchanged.

## 1. Research objective

Under concurrent short-lived process workloads (native, Phase 3D.4G) every generated process was attributed, but
exact creation identity was 356/800 (events) and 341/800 (hybrid), and full correct metadata 253/800 and 238/800,
falling with batch size (100% / 42% / 19.6% events-only at batch 10 / 50 / 100). Collector-wide EXEC enrichment
diagnostics showed 506/902 (events) and 536/908 (hybrid) attempts finding the process already gone. The lifetime
workload (one process at a time) achieved 4199/4200 exact identity. The question for 3D.5 is where notification
processing time goes, whether ingestion is blocked by enrichment, and what is the smallest safe architectural change.

## 2. Existing architecture (as found at `de11962`)

There is **no** separate ingestion queue and **no** enrichment worker. One listener thread does everything from the
socket receive to observation construction; the runtime thread only drains finished observations.

## 3. Source-referenced notification path (before the change)

| # | Step | Where | Thread | Lock held |
|---|---|---|---|---|
| 1 | Kernel CN_PROC multicast | kernel | — | — |
| 2 | Socket receive (`select` + `recv`, 0.2 s timeout) | `proc_connector.py:237` `ConnectorSocket.recv`, called from `_listen` | listener | none |
| 3 | Decode datagram | `ingest` → `proc_connector.decode` | listener | none |
| 4 | Filtering (acks, thread clones, late FORK after EXIT) | `_handle` | listener | `_lock` |
| 5 | Queue insertion | none: there is no notification queue (kernel socket buffer is the only notification buffer) | — | — |
| 6 | Queue removal | n/a | — | — |
| 7 | Collector locking | `ingest`: `with self._lock` around **all events of the datagram** | listener | `_lock` |
| 8 | Identity inspection | `_enrich` → `ProcessCollector.inspect_identity` (`process.py:309`) | listener | `_lock` (I/O under lock) |
| 9 | Procfs metadata (stat, status, cmdline, exe, descriptor-bound) | same call | listener | `_lock` |
| 10 | Parent metadata (stat-only) | `_parent_name` → `inspect_stat` (`process.py:285`) | listener; **also poll thread** for fork-only grace emissions | `_lock` |
| 11 | Lifecycle state mutation (`_tracks`, `_recent_exit`) | `_handle` | listener / poll grace scan | `_lock` |
| 12 | Identity registry | `ProcessIdentityRegistry.claim` (`process_identity.py:99`), own internal lock | **poll thread**, at delivery | registry lock only |
| 13 | Observation creation | `_emit_*` → `_queue` appends `_Pending` to `_out` (deque, cap `max_queue`=50 000) | listener / poll grace | `_lock` |
| 14 | Poll return | `_poll`: `with self._lock` → grace scan + TTL prune + swap `_out` | poll thread | `_lock` |
| 15 | Normalization / publication | `Collector.poll` → runtime → `normalize.py` | runtime thread | none |

Notes from the audit:
- **Threads:** `sentinel-cn-proc` listener (daemon), runtime/harness poll thread. Nothing else in the collector.
- **Queues:** `_out` (observation queue, bounded at `max_queue`, overflow drops the observation, counts
  `queue_dropped`, sets `_loss_pending`, increments `loss_events`). The kernel socket receive buffer is the only
  notification queue; overflow there is ENOBUFS → `_mark_loss`.
- **Enrichment is not poll-coupled:** it happens immediately in the listener. Processing is **not** delayed by the poll
  interval; only *delivery* is (residence in `_out` until the next poll).
- **Slow enrichment blocks ingestion by construction** (same thread), not by lock contention: while one notification's
  `/proc` reads run, nothing reads the socket.
- **Poll held off by enrichment:** `_poll` needs `_lock`, which `ingest` holds for a whole datagram's `/proc` I/O.
  This is the confirmed R2 contention point (505.0 ms baseline).
- **Diagnostics** (`diagnostics()`) take only `_diag_lock` (held for increments or a copy, never across I/O) and do not
  contend with enrichment (Phase 3D.4A audit; still true).
- **Parent lookup** adds one stat read per emitted creation/transition under `_lock` (listener) and, for fork-only
  grace emissions, under `_lock` on the **poll** thread.
- **Shutdown:** `_stop` sets the event, `join(timeout=2)`, then closes the socket. A listener inside a slow read
  outlives the join; queued observations are not delivered by `stop()`.
- **Errors:** listener catches everything (`listener_errors`, `last_error`), never dies silently; poll errors are
  counted by `Collector.poll`.
- **Ordering:** per datagram, events are sorted by kernel timestamp; across datagrams, socket order. No global
  cross-CPU order is claimed. All state mutation and queueing happen in one thread (or under `_lock`), so `_out` order
  equals state-mutation order.

## 4. Thread and queue ownership (before)

| Object | Owner / writers | Readers | Bound |
|---|---|---|---|
| socket | listener (reconnect), `_stop` (close) | listener | kernel rcvbuf |
| `_tracks`, `_recent_exit` | listener; poll grace scan (both under `_lock`) | diagnostics (`len`, unlocked) | `max_tracks`, 10 000 |
| `_out` | listener / grace scan append; poll swaps | — | `max_queue` |
| `Counters` lifecycle fields | listener / poll (under `_lock` or single-writer) | diagnostics (unlocked ints) | fixed |
| diagnostic counters | listener / poll under `_diag_lock` | diagnostics under `_diag_lock` | fixed |

## 5. Lock ownership and acquisition order (before)

| Lock | Owner | Protected state | Acquisition sites | I/O under lock | Contention risk |
|---|---|---|---|---|---|
| `_lock` | collector | `_tracks`, `_recent_exit`, `_out`, `_loss_pending`, lifecycle counters | `ingest` (per datagram), `_poll`, `_mark_loss` | **yes**: all child and parent `/proc` reads of the datagram; parent reads in poll's grace scan | **high**: poll waits for a whole datagram of I/O (R2) |
| `_diag_lock` | collector | diagnostic counters (3D.4A) | `_enrich`, `_parent_name`, `_not_attributed`, `_poll` delivery, `diagnostics` | no | low |
| registry `_lock` | `ProcessIdentityRegistry` | facts | `claim`, `snapshot` | no | low (shared with poller) |

Order: `_lock → _diag_lock`; registry lock taken only from poll delivery, holding no collector lock.

## 6. Confirmed contention points vs hypotheses

**Confirmed (deterministic, synthetic):**
- C1. `poll()` blocks for the full duration of an in-flight datagram's `/proc` I/O (R2: 505.0 ms for 10 × 50 ms reads;
  S1/S3: poll blocked while a child read or a parent lookup is gated).
- C2. Socket ingestion cannot progress during enrichment (same thread). S1/S3: a second datagram is not ingested while
  enrichment is gated, in every build (this is structural, not a lock artefact).
- C3. Stop under a blocked read returns after the 2 s join timeout with the listener still alive; queued observations
  remain undelivered (S5).

**Hypotheses (not established; need native measurement):**
- H1. The native concurrent metadata deficit is caused by enrichment latency (time from kernel event to `/proc` read)
  rather than by lock contention; processes exit before they are read. Supported only indirectly (vanished counts grow
  with batch size; lifetime workload is near-perfect).
- H2. Kernel socket overflow is not the limiting factor natively: native runs reported **zero** loss indications
  (which does not prove zero loss).
- H3. Per-notification processing cost (four procfs reads + one parent stat, Python overhead) is the throughput limit
  under bursts.

## 7. Synthetic baseline measurements

Original build (`de11962`, backup copy), WSL2, synthetic `/proc`:
- **R2:** 10 intercepted reads, `poll_blocked_ms` = **505.0**, "CONFIRMED DESIGN RISK".
- S1–S5 and overhead: see §19 (column "original"; the original has no internal instrumentation, so internal metrics
  are reported as unavailable, measured externally where possible).

## 8. Instrumentation design

New module `sentinel/collectors/perf_stats.py`: `DurationHist` (64 fixed log2 buckets of ns + exact count, sum, min,
max) and `Gauge` (value + high-water). `_Perf` in `process_events.py` holds a **fixed** set of histograms; exposed via
`perf_snapshot()` and additively as `diagnostics()["perf"]`.

- **Clock:** `time.monotonic_ns` only. Kernel timestamps are never subtracted from userspace times.
- **No metrics lock.** Every histogram has exactly one writer thread: listener-side (`recv_call`, `decode`,
  `ingest_lock_*`, `receipt_to_processing_start`, `handle_fork|exec|exit`, `procfs_child`, `parent_lookup_listener`,
  `receipt_to_queued`) or poll-side (`poll_lock_*`, `poll_queue_lock_*`, `parent_lookup_poll`, `queue_residence`,
  `poll_total`). Queue gauge/counters are mutated only under the queue lock that already guards `_out`.
  Snapshots are lock-free; a snapshot concurrent with a write may be skewed by at most one in-flight sample per
  histogram (documented, not paid for with a contended lock).
- **Enabled by default** (`instrument=True`); `instrument=False` reports `{"enabled": false, "status": "unavailable"}`
  *Phase 3D.5 closure (2026-11-30):* the constructor default is unchanged, but the production runtime now builds the
  collector with `collectors.process_events.performance_instrumentation` (default **false**); see
  `PHASE3D5_FINAL_REPORT.md` §16.
  — never zeros. Existing diagnostics and APIs unchanged; `ingest(data)` keeps its signature (the listener passes the
  receipt time through a listener-owned attribute).
- **Complexity:** O(1) time per sample (one `bit_length`, no allocation); O(1) memory: 18 histograms × 64 ints plus a
  few counters, independent of notification count. No per-notification record is retained; nothing is logged per event.
- **Overhead (synthetic, single thread, fake `/proc`, 3000 notifications, 5 reps, median [min–max]):**

| Build | ingest ns/notification | empty poll ns | diagnostics() ns |
|---|---|---|---|
| original | 28 640 [27 700–29 800] | 715 [691–1 017] | 3 570 [3 341–3 631] |
| instrumentation-only, off | 28 930 [28 580–30 530] | 837 [828–988] | 3 749 |
| instrumentation-only, on | 33 000 [31 800–33 730] | 1 409 [1 374–1 601] | 43 220 |
| revised, off | 29 070 [28 380–30 010] | 1 168 [1 121–1 252] | 3 667 |
| revised, on | 32 550 [31 670–34 000] | 2 101 [2 002–2 233] | 48 620 |

  Instrumentation costs ≈ 4 µs per notification here (≈ 13% of a synthetic notification whose `/proc` reads hit a
  tmpfs-like fake tree); against native procfs reads the relative cost is expected to be smaller but **is unmeasured**.
  `diagnostics()` becomes ≈ 45 µs (18 histogram snapshots); it is not on the hot path. The architecture change itself
  (revised off vs instrumentation-only off) adds ≈ 0.3 µs per empty poll (second lock) and nothing measurable to ingest.

## 9. Metric definitions and limitations

| Metric | Definition | Limitation |
|---|---|---|
| `recv_call` | duration of `sock.recv(0.2)` | **includes idle blocking**; not kernel delivery latency, not processing overhead |
| `decode` | `decode()` of one datagram | — |
| `ingest_lock_wait` / `_hold` | per notification (revised) / per datagram (instrumentation-only build) | layouts differ: compare with care |
| `receipt_to_processing_start` | recv return → `_handle` start | userspace only; replayed `ingest()` without receipt uses call time |
| `handle_*` | `_handle` duration per kind, incl. enrichment and queueing | — |
| `procfs_child` | `inspect_identity` duration (all FORK/EXEC/EXIT attempts) | collector-wide, not only benchmark targets |
| `parent_lookup_listener` / `_poll` | `inspect_stat(ppid)` duration | — |
| `receipt_to_queued` | recv return → observation appended | listener-made observations only |
| `queue_residence` | queued → removed by poll | dominated by the poll interval; delivery, not processing |
| `poll_lock_*` | state lock in poll (grace scan) | only recorded when acquired |
| `poll_queue_lock_*` | queue lock in poll (drain) | revised build only |
| `queue.depth/high_water/inserted/removed/overflow` | `_out` bookkeeping | overflow = existing `queue_dropped` |
| `throughput.per_busy_second` | handled notifications / Σ handling time | CPU-side rate, not wall throughput |
| `throughput.per_span_second` | handled / (last − first processing time) | includes idle gaps |
| `procfs_ns_inside_state_lock` | Σ child + parent procfs time | all procfs I/O is still inside `_lock` |
| `stop` | stop duration, listener alive after join, observations queued at stop | — |

Percentiles are **approximate** (log2 bucket upper bound, ≤ 2× the true value, labelled
`approx_log2_bucket_upper_bound`); count, sum, min, mean, max are exact. Not end-to-end detection or policy latency.

## 10. Selected architecture and rationale

**Option A (narrow) + Option B (shorter critical section)**, without moving `/proc` I/O out of the state lock:

1. **Separate queue lock `_qlock`** for `_out`, `_loss_pending` and queue counters. `poll()` drains under `_qlock`
   alone, so already-queued observations are delivered without waiting for an in-flight enrichment (fixes C1).
2. **Non-blocking, bounded fork-grace scan:** `poll()` tries `_lock` without blocking; if the listener holds it the
   scan (fork-only emission + TTL prune) is skipped, at most `GRACE_MAX_DEFERRALS` = 4 consecutive times, after which
   poll waits. Fork-only reporting is delayed by at most 4 poll cycles; no starvation.
3. **State lock per notification instead of per datagram**: maximum hold is one notification's I/O.

Why this and not more: the confirmed contention (C1) is between poll and the listener, and it is removed. C2 (ingestion
blocked by enrichment) is structural; changing it requires a notification queue + ordered worker (Option C), and the
evidence does not justify that yet (see §11). Keeping all `/proc` I/O under the state lock means enrichment results are
always applied to the state they were read against — **no stale-result window is created**, so no version validation
was needed and no identity safeguard changes.

## 11. Rejected alternatives

- **Option C (notification queue + ordered enrichment worker) — deferred, checkpoint condition "native measurements
  are necessary before selecting a design".** Moving notifications into a userspace queue drains the socket faster
  (helps only if kernel overflow occurs — natively zero loss indications were reported, H2) but enrichment would happen
  *no earlier*; with the same per-notification cost, `/proc` reads would occur at the same or later time, so it is not
  expected to improve the metadata deficit (H1) and may worsen it. A larger buffer also risks being a queue-capacity
  substitute, which the phase forbids. Decide with native 3D.5B measurements (`receipt_to_processing_start`,
  `procfs_child`, `handle_*`, ENOBUFS counts).
- **Enrichment outside the state lock with version validation** — rejected for this batch: requires a stale-result
  check on every path (FORK duplicate detection, EXEC identity mismatch, EXIT zombie checks) for a benefit (poll
  progress) already obtained by the queue lock.
- **Multiple enrichment workers** — rejected: breaks the single-owner ordering contract.
- **Increasing `max_queue` / rcvbuf** — forbidden as a substitute; not changed.

## 12. Revised architecture diagram

```
 kernel CN_PROC ──► socket rcvbuf (kernel bound; ENOBUFS → _mark_loss)
                         │ recv (listener; recv_call)
                         ▼
   listener thread: decode ─► for each notification (kernel-ts order):
                                 with _lock (STATE):                    ◄─ poll grace scan: try-acquire,
                                    _handle: filter, inspect_identity       ≤4 deferrals then wait
                                    (procfs), parent inspect_stat,
                                    mutate _tracks / _recent_exit
                                    _queue ─► with _qlock (QUEUE): _out.append  (cap max_queue; overflow → drop+count+loss)
                                                                       │
   poll thread:  [try _lock: grace scan / TTL prune] ─► with _qlock: swap _out, take _loss_pending
                 ─► registry.claim (own lock) ─► _diag_lock counters ─► return observations ─► normalize
   diagnostics(): _diag_lock copy + lock-free perf snapshot
```

## 13. Revised lock ownership

| Lock | Owner | Protected state | Acquisition sites | I/O under lock | Contention risk |
|---|---|---|---|---|---|
| `_lock` (state) | collector | `_tracks`, `_recent_exit`, lifecycle counters, `loss_events` | `ingest` (per notification), `_poll` grace scan (non-blocking ≤4×), `_mark_loss`, short datagram counter section | **yes**: one notification's child + parent procfs reads; grace-scan parent reads | listener only; poll no longer waits except after 4 deferrals |
| `_qlock` (queue) | collector | `_out`, `_loss_pending`, queue perf counters | `_queue`, `_poll` drain, `_mark_loss` | no | very low (append / swap) |
| `_diag_lock` | collector | diagnostic counters | unchanged | no | low |
| registry lock | registry | facts | unchanged | no | low |

Order: `_lock → _qlock`, `_lock → _diag_lock`; `_qlock` and `_diag_lock` never nested; nothing takes `_lock` while
holding either. Tested by `test_lock_order_is_state_then_queue` and the S4 stress probe.

## 14. Queue bounds and overflow semantics

Unchanged: one bounded observation queue (`max_queue` = 50 000); overflow drops the new observation, increments
`queue_dropped` and `loss_events`, sets `_loss_pending` (→ DEGRADED at next poll). No new queue, no unbounded buffer,
no copying of notification batches. Kernel socket buffer unchanged. New: depth/high-water/inserted/removed counters.

## 15. Lifecycle state ownership

`_tracks` / `_recent_exit` are mutated only under `_lock`: by the listener (all notifications) and by poll's grace
scan. Enrichment results are produced and applied in the same critical section.

## 16. Ordering guarantees and limitations

Unchanged contract: notifications are handled by one thread in socket order, sorted by kernel timestamp within a
datagram; `_out` order equals state-mutation order (all queueing under `_lock`, appends under `_qlock`). New: the
grace scan may run between two notifications of one datagram — identical to what was already possible between
datagrams (normally one notification per datagram). No global cross-CPU ordering is claimed. Verified: zero ordering
violations and zero duplicates in S1–S4 for all builds.

## 17. Identity safeguards

All Phase 3D.3/3D.4 safeguards are untouched: `_handle`, `_enrich`, `_exit_subject`, `_parent_name` decision logic and
the registry are unchanged (only timing wrappers added). The full existing identity, lifecycle, FORK, parent-lookup and
diagnostics suites pass unchanged, except the R2 audit assertion (see §20).

## 18. Shutdown behaviour

Unchanged mechanics (`join(timeout=2)`, then socket close). New reporting in `perf.stop`: duration, whether the listener
was still alive after the join, and observations still queued (not delivered by `stop()`). S5: with a gated read, stop
returns at ≈ 2.0 s, listener alive, 1 observation queued, 4 datagrams never received; after the gate opens the listener
exits without touching the closed socket. No drain guarantee is claimed.

## 19. Before-and-after synthetic results

WSL2, synthetic, `scripts/native_validation/phase3d5_synthetic_probes.py --reps 5`; median [min–max] for timed probes.
"Instr." = instrumentation-only snapshot (`scripts/native_validation/phase3d5_baseline/process_events_instrumentation_only.py`,
original lock layout). S2: 60 processes × (FORK, EXEC, EXIT), 2 ms per child read, 1 ms per parent read, poller every 5 ms.

| Metric | Original | Instr. (baseline layout) | Revised | Difference (revised vs instr.) |
|---|---|---|---|---|
| R2 poll blocked by in-flight datagram | 505.0 ms | — | 0.0 ms | poll no longer waits |
| S1 poll returns during blocked enrichment | no | no | **yes** (0.24 ms) | fixed C1 |
| S1/S3 ingestion progress during blocked enrichment | no | no | no | unchanged (structural, C2) |
| S1 ingestion lock wait max | n/a | 501.4 ms | 0.18 ms | second ingest no longer queues behind a whole datagram |
| S3 poll returns during parent lookup | no | no | **yes** | fixed |
| S2 ingest lock wait max | n/a | 0.20 ms [0.17–0.38] | 0.0013 ms [0.0007–0.0018] | lower |
| S2 ingest (state) lock hold max | n/a | 4.21 ms [4.01–4.58] | 4.20 ms [3.73–4.83] | same (one notification's I/O dominates) |
| S2 poll lock wait max | n/a | 4.76 ms [4.61–5.36] | 4.51 ms [4.24–4.66] | similar (forced waits after deferrals) |
| S2 poll duration median | 3.32 ms | 3.29 ms | 0.039 ms | lower |
| S2 poll duration p95 | 4.71 ms | 4.68 ms | 3.84 ms | slightly lower |
| S2 queue residence p50 (approx) | n/a | 4.19 ms | 6.35 ms [4.19–6.43] | bucket boundary; dominated by poll interval |
| S2 queue residence max | n/a | 8.67 ms | 6.41 ms | lower |
| S2 queue high-water | n/a | 3 | 3 | same |
| S2 child procfs mean | n/a | 2.29 ms | 2.27 ms | same (injected) |
| S2 parent lookup mean | n/a | 1.23 ms | 1.23 ms | same (injected) |
| S2 processing throughput | 492 /s [486–503] | 493 /s [474–502] | 504 /s [500–520] | ≈ +2%, overlapping ranges: **no throughput claim** |
| Notification drops / loss | 0 | 0 | 0 | — |
| Observations (S2 / S4) | 120 / 400 | 120 / 400 | 120 / 400 | — |
| Duplicates | 0 | 0 | 0 | — |
| Ordering violations | 0 | 0 | 0 | — |
| S4 deadlock-free, counters consistent | yes | yes | yes | — |
| S5 stop duration / listener alive after join | 2.0 s / yes | 2.0 s / yes | 2.0 s / yes | now reported |

S4 elapsed time (14 s / 20 s / 31 s) is **not** a performance result: its poll and diagnostics threads busy-spin
(≈ 0.4–0.7 M polls per run) and compete with the feeder for the GIL; a poll that never blocks spins more. It was
investigated (poll counts per build, 3 repetitions) and is reported only as a stress-correctness probe. The real
runtime polls on an interval.

Source differences between the measurement configurations: original = backup of `de11962` `process_events.py`;
instrumentation-only = original + §8 instrumentation (identical lock layout); revised = instrumentation-only + §10.
`perf_stats.py` is shared by the two instrumented builds.

## 20. Regression test evidence

- New `tests/test_process_events_perf.py` (14 tests): histogram exactness/approximation/empty, bounded memory, queue
  and residence counters, disabled instrumentation (unavailable + identical observations), overflow accounting, poll
  progress while enrichment is gated, bounded grace deferral with untouched state, S4 deadlock/consistency, lock order,
  loss with queued observations, queue backlog during PID reuse, burst ordering, shutdown under backlog, repeated
  start/stop. Stable over 3 consecutive runs.
- Changed assertion: `test_r2_probe_delay_reaches_the_real_enrichment_path` previously asserted the R2 risk was still
  demonstrated (its comment anticipated 3D.5). It now asserts the probe still intercepts all 10 reads **and** poll is
  no longer blocked — a behaviour change by design, not a relaxation.
- Full WSL2 suite `bash scripts/wsl-test.sh -q -rs`: **566 passed, 1 skipped** (552 + 14). Skip: native-only
  `tests/test_process_events.py:658` (PID namespace mismatch in WSL2), expected.

## 21. Remaining bottlenecks

- C2 remains: socket ingestion is serialized with enrichment in the listener thread.
- All `/proc` I/O (child + parent) remains inside the state lock (listener-only contention now).
- Fork-only grace emissions still do a parent stat read under the state lock on the poll thread (rare path).
- Shutdown join timeout (2 s) can leave the listener alive; no drain guarantee.
- The native metadata deficit (H1) is not addressed by this batch and no improvement is claimed.

## 22. Controlled native benchmarking plan

Fixed VM: 2 vCPU, ≈ 4.8 GiB guest-visible RAM; identical workload parameters and methodology `3d4f.3`.
1. Instrumentation-only baseline: run the harness with the snapshot build in place of `process_events.py`
   (`collector_lock_architecture` = `3d4-single-lock` in `config.json`).
2. Revised build (`3d5-split-queue-lock`), same workloads (lifetimes + concurrent 10/50/100), ≥ 3 repetitions each.
3. Compare from `diagnostics.json` `event_collector.perf`: `receipt_to_processing_start`, `procfs_child`,
   `handle_exec`, `ingest_lock_*`, `poll_*`, queue high-water/residence, `recv_call`, loss indications; plus existing
   identity/metadata metrics. Optionally a third arm with `instrument=False` to bound instrumentation overhead.

## 23. Phase 3D.5E–3D.5G handover

- **3D.5E:** run the native plan above; decide on Option C only if native data show ingestion backlog
  (`receipt_to_processing_start` growing with batch size, ENOBUFS) rather than per-read cost.
- **3D.5F:** if per-notification cost dominates, reduce procfs work per notification (e.g. defer cmdline/exe for
  processes already known vanished, skip parent lookup when unnecessary) while preserving identity rules.
- **3D.5G:** stress (rcvbuf pressure, burst sizes beyond 100), shutdown/drain contract review.
- Owner decisions: whether instrumentation stays enabled by default in production; whether a drain-on-stop contract
  is wanted.

## 24. Closure note (2026-11-30)

The owner decisions listed in §23 are resolved in `PHASE3D5_FINAL_REPORT.md`:
- detailed instrumentation is off by default in the production runtime and can be enabled explicitly (§16);
- the split-lock layout is retained and the worker designs are deferred (§15).

The sections above are kept as written in Batch 1.
