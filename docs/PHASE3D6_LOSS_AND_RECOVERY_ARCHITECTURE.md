# Phase 3D.6 — Loss and Recovery Architecture (Batch 1: 3D.6A audit, 3D.6B/3D.6C implementation)

Status: Batch 1 complete in WSL2 (2026-11-30). No native verification was performed. Baseline revision `5fa98dd`.
Historical observations (Phase 3C–3D.5) are quoted as such; "NEW" marks Batch 1 findings or changes.

## 1. Actual pipeline (corrected)

```text
Linux kernel cn_proc (per-CPU numbered proc_event messages, broadcast to every CN_PROC listener)
  -> netlink connector socket (AF_NETLINK/NETLINK_CONNECTOR, group CN_IDX_PROC, kernel-default SO_RCVBUF unless set)
  -> ConnectorSocket.recv: select(0.2 s) + recvmsg(64 KiB)            [proc_connector.py]   (NEW: recvmsg + MSG_TRUNC)
  -> ProcessEventCollector._listen (single listener thread; owns the socket; reconnects with backoff)
  -> ingest(): decode_ex() outside locks; per-datagram counters + (NEW) sequence tracking under _lock
  -> _handle() per notification under _lock, INCLUDING synchronous /proc enrichment (_enrich, _parent_name)
  -> ProcessIdentityRegistry is NOT consulted here; claims happen at delivery
  -> _queue(): bounded deque _out (max_queue 50 000) under _qlock; full -> observation dropped
  -> runtime thread: Collector.poll() -> _poll(): grace scan (_lock, non-blocking up to GRACE_MAX_DEFERRALS),
     drain under _qlock -> _deliver(): session filter, registry.claim() de-dup, health transition
  -> Normalizer.translate_many() (unknown kind / validation error -> None, counted in normalizer)
  -> EventFabric.publish_many() (bounded buffer, priority load shedding, published = dispatched + dropped + pending)
  -> dispatch -> context graph / detection / storage
```

Differences from the handoff diagram: identity de-duplication happens at delivery (poll thread), not between
enrichment and the queue; the polling `ProcessCollector` does NOT reconcile the event collector's tracks — it runs
its own /proc diff each cycle and the shared registry suppresses facts already emitted, so "reconciliation" means
"the poller independently reports still-running processes", nothing more.

## 2. Loss-point inventory

| # | Location (file:function) | Mechanism | Class | Count known? | Detected before 3D.6 | Batch 1 representation | Health | Future action (batch) |
|---|---|---|---|---|---|---|---|---|
| 1 | kernel cn_proc send (alloc failure, GFP_NOWAIT) | message never queued to any socket | Unknown/unobservable (suspected via seq) | No | No | `sequence.discontinuities` (advisory) | none | native validation of seq contract (B2/native) |
| 2 | netlink rcvbuf overrun | ENOBUFS on recv | Confirmed loss | **No** | yes (`loss_events`) | `loss.by_category.transport_enobufs`, `transport.enobufs` | DEGRADED | loss epoch + reconciliation (B2) |
| 3 | per-socket drops | kernel `sk_drops` | Confirmed loss (kernel counter) | Approx. (drops, not notifications) | No | `transport.socket` (on demand, /proc/net/netlink by inode+port) | none | correlate with ENOBUFS natively |
| 4 | datagram > 64 KiB | MSG_TRUNC | Confirmed partial loss | No | **No** (recv silently truncated) | `transport_truncation` (+ decode problem for the damaged tail) | DEGRADED | none (not expected for CN_PROC) |
| 5 | other recv OSError | socket failure, reopen | Suspected loss (gap during reopen) | No | yes | `socket_failure` | DEGRADED | B2 epoch |
| 6 | recv timeout | select() returns nothing | not loss | – | correctly ignored | not counted | none | – |
| 7 | errors after stop requested | shutdown close | not loss | – | correctly ignored | not counted | none | – |
| 8 | malformed / truncated messages | decode() | Invalid input | per message | yes | `decode_problems` | none | – |
| 9 | NLMSG_ERROR/NOOP/OVERRUN | control messages | Invalid input / advisory | – | ERROR only | `decode_problems` (NEW keys) | none | – |
| 10 | UID/GID/SID/COMM/... events, thread clones/exits | filtering | Intentional filtering | exact | yes | `decode_problems.ignored_event_type`, `threads_ignored` | none | – |
| 11 | PID-namespace mismatch | self-test | Collector unavailable | – | yes | UNAVAILABLE | UNAVAILABLE | unchanged |
| 12 | process gone / EACCES during /proc read | enrichment | Metadata unavailability | exact per attempt | yes | `enrichment_attempts/fields/identity` | none | – |
| 13 | conditional identity | starttime exclusion checks | Identity uncertainty | exact | yes | `enrichment_identity`, `attribution` | none | B2 confirmed/uncertain tracks |
| 14 | synchronous enrichment under _lock | listener stalls, socket backlog | Delayed processing (can cause #2) | – | perf only | perf histograms (opt-in) + `transport.socket.rmem` | none | native experiment |
| 15 | observation queue full | `_queue` | Confirmed drop (known count) | **Yes** | yes | `queue.dropped`, `queue_overflow` | DEGRADED | none (capacity unchanged) |
| 16 | restart: previous-session tracks | `_start` | Intentional lifecycle discard | exact | yes (`shutdown`) | unchanged | none | B2 |
| 17 | stale-session queued observations | `_deliver` | Intentional discard | exact | yes | unchanged | none | – |
| 18 | TTL pruning of created tracks | `_grace_scan` | Intentional (exit via zombie read) | exact | yes | `tracks_pruned` | none | B2 stale tracks |
| 19 | runtime poll interval | runtime loop | Delayed processing | – | perf only | `queue.depth/high_water` (always on, NEW) | none | – |
| 20 | `Collector.poll` exception after drain | base.py:poll | Downstream delivery failure (silent) | No | errors counter only | unchanged (documented) | none | 3D.7 |
| 21 | Normalizer None | normalize.py:translate | Translation failure | exact (normalizer) | yes | normalizer counters | none | 3D.7 |
| 22 | EventFabric shedding | fabric.py:publish | Downstream load shedding | exact | yes | `fabric.dropped` | none | 3D.7 |

## 3. Existing mechanisms (findings)

* `loss_events` (process_events.py `_mark_loss`, `_queue`): incremented by ENOBUFS, any other recv OSError, and
  **once per dropped observation** on queue overflow. It therefore overlapped with `queue_dropped`
  (`loss_events >= queue_dropped`) and mixed "count unknown" with "count known" incidents. Ambiguity documented;
  the counter is kept unchanged for consumers. NEW: `loss.by_category` splits it; invariant
  `loss_events == sum(by_category)` (tested), `queue_overflow == queue_dropped`.
* `_loss_pending` is a single string; repeated indications before a poll were silently coalesced (last reason
  wins). NEW: `queue.loss_reports_coalesced`, `loss.reports_delivered`.
* DEGRADED: set in `_deliver` when a loss report is drained. RUNNING is restored when no report arrived for
  `recovery_s` (2 s) and a socket exists. **Recovery = quiet period, not reconciliation.** A collector can be
  RUNNING while gaps of this session are unresolved. Contract preserved (compatibility); NEW `recovery` section
  states it explicitly (`reconciliation_performed: false`, `unreconciled_*_in_session`).
* `reconciliations` counter: misnamed — counts delivered loss reports; no reconciliation runs. Kept, documented.
* Missing notifications are not detected as such. Indirect evidence: fork-only emission (`lifecycle.fork_only`,
  `fork_only_loss_reported` via per-track `loss_epoch`), untracked EXIT path. NEW: advisory sequence gaps.
* Stale tracks: removed only by TTL (created tracks, 300 s) and `max_tracks` bound; tracks whose EXIT was lost stay
  until TTL; a reused PID's FORK replaces the stale track (`stale_track_replaced`). B2.
* Registry and gaps: facts keyed (kind, pid, starttime); starttime-less keys use a match window. After loss + PID
  reuse a different starttime yields a new fact (correct); a pid-only fact may be suppressed within the window
  (documented B2 risk).
* Downstream: loss reaches consumers only as a health status/warning; observations carry `loss_during_lifetime`
  only for fork-only creations. No per-observation gap marker. B2/3D.7.
* Sessions: Counters are lifetime (never reset by stop/restart). NEW: `loss.session` = deltas since the current
  session's `_start`; sequence baselines reset per session.

## 4. Netlink and CN_PROC semantics (as used; kernel source NOT re-verified in this batch)

An attempt to re-read v6.16 `cn_proc.c` / `af_netlink.c` failed (HTTP 429). The following is the working model,
treated as unverified and used only where a wrong model cannot create false certainty:

* ENOBUFS: reported once per overrun episode on the next recv; the number of dropped messages is not reported.
  Classified as confirmed loss with **unknown count** (`lost_notification_count: null`). One ENOBUFS ≠ one lost
  process or notification.
* MSG_TRUNC: `recvmsg` flag when the datagram exceeded the buffer; CN_PROC messages are ~70 bytes, so this is not
  expected; it is now detected instead of silently ignored.
* NLMSG_OVERRUN: defined by netlink; not expected from the connector; counted as a decode problem only.
* Sequence: `cn_msg.seq` is believed to come from a **per-CPU** counter with `proc_event.cpu` set in the same
  critical section; ACKs echo the request's seq. Hence tracking is per CPU, ACKs (PROC_EVENT_NONE) excluded, and
  ignored event types still consume numbers (tracked so they do not create false gaps). Not established: counter
  advance without delivery to *this* socket for reasons other than loss, per-CPU ordering on older kernels,
  behaviour under CPU hotplug. Decision: **advisory only** — never increments `loss_events`, never changes health.

## 5. Synchronization (fresh review after implementation)

New state and owners:

| Field | Writer | Lock | Reader |
|---|---|---|---|
| `c.loss_indications` | listener (`_mark_loss`), `_queue` callers | `_lock` (+`_qlock` for queue_overflow) | diagnostics: GIL-atomic copy, no lock |
| `_seq` (SequenceTracker) | listener in `ingest` | `_lock`; reset in `_start` under `_lock` | diagnostics: lock-free snapshot (approximate) |
| `_session_base` | `_start` | `_lock` | diagnostics (copy) |
| `c.queue_enqueued/high_water/loss_reports_coalesced` | `_queue`, `_mark_loss` | `_qlock` | diagnostics under `_qlock` (exact) |
| `c.queue_removed` | `_poll` drain | `_qlock` | diagnostics under `_qlock` |
| `c.loss_reports_delivered` | poll thread (`_deliver`) | poll-owned | diagnostics |
| `_sock_stats` cache | diagnostics callers | none (tuple swap) | diagnostics |

Acquisitions added: `_lock -> _qlock` in `_mark_loss` (existing order); `_qlock` alone in diagnostics. No new
lock; no edge reversed; nothing is acquired under `_qlock` or `_diag_lock`; `/proc/net/netlink` is read with no
collector lock held, at most every 5 s (`SOCKET_STATS_MIN_INTERVAL_S`), never on the listener path. Storage is
O(CPUs) (capped at 4096) + fixed counters. No per-notification records or logging.

## 6. Known correctness gaps after Batch 1

1. RUNNING after quiet period with unreconciled gaps (now visible, not fixed).
2. No reconciliation of tracks after loss; tracks with lost EXIT persist until TTL.
3. No per-observation uncertainty marker beyond `loss_during_lifetime` on fork-only creations.
4. Sequence model unverified natively; socket `Drops` availability on the native kernel unverified.
5. `Collector.poll` exception after drain loses drained observations silently (3D.7).
6. `loss_events` historical semantics remain mixed (documented, preserved).

## 7. Research hypotheses (for native experiments)

* H1: under large bursts, synchronous enrichment delays recv enough to raise socket `rmem` and eventually ENOBUFS
  / `Drops`, while the observation queue stays far from capacity.
* H2: sequence discontinuities co-occur with ENOBUFS / `Drops` increments and not otherwise.
* H3: identity/metadata decline at burst 100 is explained by process lifetime vs listener delay, not kernel loss.

## 8. Implementation boundaries

Batch 1 changed detection and diagnostics only. Not changed: lock layout, queue capacity, receive path ownership,
health states, identity rules, enrichment. No worker, no queue, no Rust/eBPF/GNN.

## 9. Recovery contract proposal and Batch 2 handoff (3D.6D/E/F — not implemented)

Proposed health/recovery contract (additive, no new CollectorStatus values): keep RUNNING/DEGRADED semantics;
add `recovery.state` ∈ {`clean`, `transport_recovered_unreconciled`, `reconciling`, `reconciled`,
`irrecoverable_gap`} so "transport healthy", "processing healthy", "reconciliation completed" and "history
permanently unavailable" are separate facts.

* **Loss epoch**: monotonically increasing epoch incremented on each transport/socket/queue loss indication (and,
  advisory, on sequence gaps once natively validated). Every track records the epoch at creation (generalising the
  existing `loss_epoch`); a track is *confirmed* if no epoch boundary occurred during its tracked lifetime, else
  *uncertain*.
* **Stale tracks (3D.6D)**: after an epoch boundary, tracks are verified against /proc on the next grace scan (bounded
  batch per poll, outside `_qlock`): gone → close as `exit_unobserved` (no fabricated exit code); present with same
  starttime → keep, uncertain; present with different starttime → PID reused: drop old track (`pid_reused_in_gap`).
* **Missing EXEC (3D.6E)**: never infer an exec; report the current image as observed at reconciliation time with
  `lifecycle_gap: true`. **Missing EXIT**: as above (`exit_unobserved`). **Missing FORK**: EXEC/EXIT of an unknown
  pid uses existing untracked paths; mark `creation_unobserved`. Multiple missing notifications: only /proc state
  at reconciliation is reported; intermediate history is irrecoverable and stated as such.
* **PID reuse (3D.6F)**: identity key stays (pid, starttime); pid-only facts must not suppress or merge across an
  epoch boundary (registry receives the epoch; `_pid_match` ignores facts from earlier epochs).
* **Recovery complete** when every track uncertain at the boundary is resolved (verified, closed, or dropped) and
  no new indication arrived for `recovery_s`; processes that lived only inside the gap remain irrecoverable
  (`irrecoverable_gap` with unknown count).

Decisions needing Batch-1/native evidence first: whether sequence gaps may open an epoch (E1/E3); verification batch
size vs listener latency (E2); whether `Drops` increments without ENOBUFS occur on 6.16 (E3).

## 10. Manifests and historical provenance

* Historical, unchanged: `phase3d5_native_tested_manifest.sha256` (`641917ad…ca814`, native-tested sources) and
  `phase3d5_batch2_manifest.sha256` (`7fb11d27…6b77`, Phase 3D.5 finalization sources); compact evidence directory,
  baseline snapshots and the external archive (`4c493b09…f869`) verified intact.
* Current: `scripts/native_validation/phase3d6_batch1_manifest.sha256` (Phase 3D.6 Batch 1 files).
* Usage limitation: `phase3d5_native_comparison.sh` verifies the tree against the Phase 3D.5 batch2 manifest and will
  now refuse to run (process_events.py, CHANGELOG.md differ). This is intentional: it reproduces the Phase 3D.5
  experiment only from the `5fa98dd` tree. Phase 3D.6 native runs need their own orchestration (Batch 2/native).

---

## 11. Batch 2 corrective gate (2026-11-30): findings against Batch 1 (sections 1–10 kept as historical)

| # | Finding | Reproduced | Fix | Test |
|---|---|---|---|---|
| C1 | `socket_stats()` returned a cached sample within 5 s without checking it belonged to the current socket (socket A's drops shown after B opened) | yes | samples keyed by (session, socket generation); replacement during sampling gives `stale_socket_replaced`, never cached; `source` / `age_s` / `socket_generation` provenance | `test_socket_cache_never_returns_previous_socket_sample`, `test_socket_replaced_during_sampling_is_classified_stale` |
| C2 | concurrent diagnostics callers could all sample (rate limit not meaningful) | yes | leaf `_sock_stats_lock`, non-blocking: other callers get the bound cache or `sampling_in_progress` | `test_concurrent_diagnostic_callers_sample_once` |
| C3 | `identity()` / `effective_rcvbuf()` raced with close (re-read `self.sock`; `fileno() == -1`); `diagnostics()` dereferenced `self._sock` twice | yes (closed socket) | one local reference; OSError/ValueError give None; replaced-during-read gives None; `_effective_rcvbuf()` | `test_connector_socket_*`, `test_diagnostics_survive_socket_errors` |
| C4 | ACKs excluded from sequence tracking on the assumption their seq echoes the request. **Wrong for upstream v6.16**: `cn_proc_ack()` calls `send_msg()`, which overwrites seq and cpu with the per-CPU counter, so excluding ACKs created false gaps | yes (source) | ACKs included unless `cpu == 0xFFFFFFFF`; wording changed to "discontinuities among received numbers"; `unobserved_sequence_numbers` (alias `suspected_missing_estimate` kept) | `test_ack_consumes_sequence_numbers_no_false_gap` |
| C5 | sequence baselines reset per session only; a new socket subscription within a session kept stale baselines; no lifetime / session / generation split | yes | `new_session()`, `new_generation()` (listener, on socket install); scoped figures | `test_sequence_lifetime_session_generation_scopes`, `test_new_socket_subscription_starts_new_generation`, `test_sequence_gap_from_earlier_session_not_reported_in_clean_session` |
| C6 | queue invariant held, but drained observations discarded as stale-session were indistinguishable from delivered ones | yes | `queue.after_drain` = delivered / suppressed_duplicate / discarded_stale_session / in_delivery_or_failed; `removed` unchanged (= drained) | `test_queue_accounting_across_restart[both modes]`, `test_queue_fate_accounting_with_registry_suppression` |
| C7 | loss / session / sequence values read without a lock; session id and base read separately | yes (design) | all written under `_qlock` (+ `_lock`); session base is one atomic tuple; one `_qlock` copy (no /proc I/O behind it) | `test_snapshot_consistency_under_concurrent_loss` |
| C8 | EINTR (InterruptedError) would have become a `socket_failure` and reconnect | yes | retried, counted `transport.interrupted_receives`, no loss or epoch | `test_eintr_is_retried_not_loss` |
| C9 | Batch 1 report listed five categories in one place; the implementation has four | n/a | docs corrected: `transport_enobufs`, `transport_truncation`, `socket_failure`, `queue_overflow` | `test_loss_categories_and_boundaries` |

Investigated, not reproduced: lock-order violations (none); queue-invariant violations across restart (none; only
the fate breakdown was missing); negative session deltas (impossible once read under one `_qlock`).

### Verified kernel semantics (upstream v6.16; NOT proof for the exact Kali build)

Read: `https://github.com/torvalds/linux/blob/v6.16/drivers/connector/cn_proc.c` (`send_msg`, `cn_proc_ack`,
`proc_*_connector`) and `https://github.com/torvalds/linux/blob/v6.16/net/netlink/af_netlink.c` (`netlink_overrun`).

* `send_msg`: under `local_lock(&local_event.lock)`, `msg->seq = __this_cpu_inc_return(local_event.count) - 1`, and
  `ev->cpu = smp_processor_id()`; then `cn_netlink_send_mult(..., GFP_NOWAIT, cn_filter, ...)`. Numbering precedes
  per-socket filtering. An allocation failure drops the message for every listener and reports no error.
* Every sender returns early when `proc_event_num_listeners < 1`.
* `netlink_overrun` sets `sk_err = ENOBUFS` once per congestion episode (`NETLINK_S_CONGESTED`, unless
  `NETLINK_NO_ENOBUFS`) and increments `sk_drops` for each dropped message.
* The `/proc/net/netlink` header was not obtained verbatim; the column names the parser uses match the summary.
* `NLMSG_OVERRUN` and `NLMSG_NOOP` are not produced by cn_proc (counted as advisory decode problems). `MSG_TRUNC` is
  a recvmsg flag (handled). For EINTR, CPython retries internally (PEP 475); it is handled defensively.

Final classification:

| Class | Members |
|---|---|
| Confirmed transport loss (count unknown) | ENOBUFS, truncation |
| Continuity uncertainty (boundary set, loss not proven) | socket failure |
| Invalid input | decode problems |
| Advisory | sequence discontinuities, overrun messages, socket `Drops` |
| Intentional filtering | ignored event types, threads |
| Known drops (delivery boundary) | queue overflow |
| Intentional discard | stale-session observations, previous-session tracks |
| Metadata unavailability | enrichment outcomes |

## 12. Final recovery architecture

See `docs/PHASE3D6_RECONCILIATION_AND_IDENTITY_CONTRACT.md` (epochs, bounded verification, missing-lifecycle rules,
registry boundary, recovery fields, lock audit). §9 above (the Batch 1 proposal) is superseded where it differs:

* there is no single `recovery.state` enum; independent fields are used instead;
* missed EXEC and EXIT produce no `lifecycle_gap` / `exit_unobserved` observations; they are recorded in diagnostics
  only, and schema work is deferred to Phase 3D.7.

## 13. Phase 3D.6G (Batch 3) handoff: planning only

| Experiment | Ground truth | Injection | Acceptance / invariants | Bounds, reps |
|---|---|---|---|---|
| Missing F/E/X combinations (all 7 non-empty subsets) | synthetic lifecycle script | replay with omissions + /proc fixture edits | 0 fabricated observations; identity never merged; history flags set | exhaustive, deterministic |
| Repeated transport loss | indication schedule | `_mark_loss` at seeded random points | epochs monotonic; latest boundary completes; work ≤ tracks | 1e4 indications |
| Loss during reconciliation | hook log | hooks in `inspect_stat` | 0 stale applications | seeded, 100 runs |
| PID reuse during verification | fixture rewrites | hooks | 0 merges | 100 runs |
| Queue overflow × registry | registry log | small max_queue (test constructor only) | undelivered facts claimable by the poller; no duplicates | 20 runs |
| Continuous churn / high track counts | generator | 1e5 tracks | per-poll work ≤ batch; RSS bounded | 2 h max |
| Delayed / reordered notifications | kernel timestamps | cross-CPU reordering | late-exit guard correct | seeded |
| Stop/restart cycles | cycle log | 1e3 cycles | no resurrection; counters consistent | ≤ 10 min |
| Persistently unreadable /proc | fixture | EACCES | unresolved, not retired | deterministic |
| Diagnostic concurrency | caller log | 8 callers | one sample per interval; no exceptions | 10 min |
| Long-run memory | resource samples | 6 h synthetic | tracks / registry / RSS flat | 1 run |

Native follow-up (separate session): see `PHASE3D6_NATIVE_EXPERIMENT_PLAN.md` §4.

## 14. Final Batch 2 audit and 3D.6G status (2026-11-30)

The table in §13 remains the original proposed stress plan and is retained as historical planning evidence. The executed synthetic campaign, actual repetitions, results, limitations and evidence paths are recorded in `PHASE3D6_FAULT_INJECTION_AND_STRESS_REPORT.md`; it supersedes proposed counts where they differ. The campaign covered all eight missing FORK/EXEC/EXIT combinations under known and silent loss, repeated loss, queue overflow, PID reuse orderings, boundary provenance, and resource counts through 10,000 tracks. It did not execute the proposed 100,000-track, two-hour, 1,000-restart, or six-hour runs.

Final audit corrections:

* Pending event observations preserve the registry boundary generation captured at listener receipt. Claim time no longer makes a pre-boundary conditional fact current.
* For `MSG_TRUNC`, the listener snapshots the generation before publishing the loss boundary; a decodeable datagram prefix cannot acquire post-boundary provenance.
* Socket failure and successful resubscription each publish a continuity boundary. A disconnected reconciliation pass cannot close the resubscription boundary.
* Reconciliation counters distinguish scheduled work processed, unresolved work, invalidation by a newer boundary, and irrecoverable history. Completion is not a full-system inventory or historical restoration claim.
* PID-only registry indices are capped fail-closed. At capacity fuzzy matching is disabled while exact identity facts remain; no arbitrary eviction of exact identity evidence is used.

The final 127-row synthetic aggregate reports no fabricated lifecycle observations and no wrong exact-identity attribution. `incorrect_merges` remains unavailable because the collector's suppression counters are not independent ground truth. Native behavior remains unverified; refer to the native runbook before a Kali session.
