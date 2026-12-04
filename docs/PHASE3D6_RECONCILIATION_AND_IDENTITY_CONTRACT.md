# Phase 3D.6 — Reconciliation and Identity Contract (Batch 2: 3D.6D / 3D.6E / 3D.6F)

Status: implemented and WSL2-validated 2026-11-30; **native verification pending**. Baseline `5fa98dd` + Batch 1.
Source of truth: `sentinel/collectors/process_events.py` (`_mark_loss`, `_handle`, `_reconcile_pass`,
`_apply_verification`, `loss_pressure_snapshot`), `sentinel/collectors/process_identity.py`
(`continuity_boundary`). Tests: `tests/test_phase3d6_reconciliation.py`.

## 1. Reliability dimensions (never collapsed into one flag)

| Dimension | Values | Where |
|---|---|---|
| Identity confidence | exact `(pid, starttime)` / conditional (exclusion checks only) / unknown (`identity: pid_only`) | observation `identity`, `enrichment_identity` |
| Lifecycle continuity | `transport_gap_during_lifetime: true` when a transport boundary occurred while tracked; `fork_observed: false` when creation was not observed | observation data + `lifecycle` counters |
| Current-state verification | per track `verified_epoch` vs transport epoch; collector-level `recovery.current_state_reconciliation` | internal + diagnostics |
| Historical completeness | `recovery.historical_continuity` (`incomplete` once a transport boundary occurred in the session; never restored), `irrecoverable_history` | diagnostics |

Invariants: verification never changes identity or metadata of a track; an exact identity with an incomplete
lifecycle stays exact; conditional identity is never promoted; a track created after a boundary is directly
observed from its creation on, but says nothing about processes that lived only inside the gap.

## 2. Transport versus delivery uncertainty

* **Transport continuity boundary** — `transport_enobufs`, `transport_truncation`, `socket_failure` (socket outage
  and replacement). Advances `epochs.transport` *immediately* in `_mark_loss` (under `_lock`+`_qlock`) and reports
  a registry continuity boundary. The epoch value is a boundary generation, never a count of missing notifications.
* **Observation delivery boundary** — `queue_overflow` advances `epochs.delivery`. Kernel lifecycle knowledge (tracks)
  is intact; no track verification is triggered. The dropped observation never reached the registry (claims happen
  at delivery), so another source may still report the equivalent fact.
* **Advisory** — sequence discontinuities, NLMSG_OVERRUN messages and `/proc/net/netlink` drops: reported only;
  never an epoch, loss count, health change or reconciliation trigger.

Epochs advance per indication (O(1)); reconciliation coalesces: it always targets the newest transport epoch, and a
newer boundary discovered mid-pass restarts the work list, so no newer boundary is ever marked complete by an older
scan.

## 3. Track uncertainty rules

New `_Track` fields: `transport_epoch` (creation), `verified_epoch`, `version` (bumped by every EXEC), `fork_observed`,
`verify_attempts`, `unresolved_epoch`, `history_incomplete` (set at first verification, never cleared). A track is
*affected* iff `verified_epoch < epochs.transport` and it is not abandoned for that boundary, excluding fresh forks
whose fork-only emission is still pending (they are emitted by the grace scan from directly observed FORK evidence).
No per-loss track scan: the work list is built once per new boundary (one key copy, at most `max_tracks`).

## 4. Reconciliation scheduling (poll thread; no new thread)

`_reconcile_pass()` runs in `poll()` before delivery. Per poll: at most `reconcile_batch` (32) `/proc/<pid>/stat`
reads (descriptor-bound, stat only), each with **no collector lock held**. Every state-lock acquisition uses
`acquire(timeout=0.05 s)`; on timeout the pass defers and keeps its work. Before applying a result it revalidates:
same track object, same `version`, same session, same transport epoch, stop not requested; otherwise
`stale_results_rejected` (a still-current mutated track is re-queued). Starvation: tracks created after the boundary
are not affected, so fresh churn cannot grow the work list. Unreadable results are retried at most
`reconcile_max_attempts` (3) per boundary, then the track is left `unresolved` (kept, never treated as gone).

## 5. Procfs verification classification

| Result | Action | Counter |
|---|---|---|
| OK, same starttime | keep; `verified_epoch = target` (zombie counted separately) | `verified_present` / `verified_zombie` |
| OK, different starttime | retire the old track (PID reused); nothing attached to the new holder | `retired_pid_reused` |
| OK, track starttime unknown | retire (cannot link the holder to the track by PID alone) | `retired_identity_unverifiable` |
| VANISHED (ENOENT/ESRCH) | retire; termination NOT observed; no EXIT, code, signal or time emitted | `retired_absent` |
| permission denied / malformed / other OS error | not absence; bounded retry, then unresolved | `verification_unavailable`, `unresolved_exhausted` |

Retired tracks are never re-added; a later EXIT for that PID takes the existing untracked path (zombie check).

## 6–8. Missing FORK / EXEC / EXIT

* **Missing FORK** (EXEC→EXIT or EXIT only): no FORK is synthesized; parent and start time are not invented. EXEC of
  an unknown PID creates a track with `fork_observed=False` (emitted as `fork_observed: false`, counted
  `fork_unobserved`); identity only from the bound /proc read (else `pid_only`). EXIT-only emits the exit with
  zombie-checked identity or `pid_only`.
* **Missing EXEC**: never fabricated. FORK→EXIT yields the existing fork-only creation (`fork_only`, "no EXEC
  notification observed", not "no exec happened"); an observed later EXEC is reported once; the number of missed
  EXECs is never claimed. Verification reads stat only and emits nothing, so current images found by /proc are
  not rewritten as kernel EXECs. Subsequent valid EXECs are not suppressed (exec facts are keyed by name/exe).
* **Missing EXIT**: the track is retired by verified absence (or PID reuse) after a boundary; reconciliation time is
  never reported as exit time and no `proc.exit` is emitted (the downstream schema cannot express an unobserved
  termination safely: it stays in diagnostics; schema work is Phase 3D.7). Without a boundary the existing TTL
  (300 s, created tracks) still applies.
* **Late EXIT of an earlier holder**: an EXIT whose kernel timestamp precedes the FORK that created the tracked
  process (a PID is reused only after its holder exited and was reaped) is withheld
  (`attribution.exit_before_tracked_fork`) and does not remove or describe the newer track.

## 9. Multiple missing notifications

Recoverable: the *current* state of processes still present (verified by stat). Permanently unavailable: missed EXEC
images, exit times, codes and signals of processes gone during the gap, command lines no longer readable, and the
existence and number of processes that lived only inside the gap (`lost_notification_count: null`). Multiple
boundaries during one lifetime only re-verify current state; `history_incomplete` stays set. No placeholder processes.

## 10–11. PID reuse and registry deduplication

Exact identity remains `(pid, starttime)`; exact suppression is unchanged, including across boundaries. New:
`ProcessIdentityRegistry.continuity_boundary()` records the claim sequence at a boundary (one integer); PID-level
matches (a starttime-less claim on either side, or a starttime-less exact key) against claims at or before it are
rejected (`pid_match_rejected_boundary`) — duplicate-safe emission instead of merging. Reported by the event
collector on every transport boundary and on session restart (session > 1). The registry is never reset. The
documented residual ambiguity (PID reuse + lost EXIT + unknown starttime within 5 s) is closed whenever a boundary
was reported; without a reported boundary it remains (existing test unchanged). Current identity resolution never
revises facts already emitted. Polling-collector coordination: none added — the poller reports current state
independently and the registry de-duplicates; no collector-to-collector dependency.

## 12–13. Recovery state and completion

`recovery` fields (independent, not one state machine): `transport_connected`, `collector_status` (unchanged
RUNNING/DEGRADED quiet-period semantics), `current_state_reconciliation` ∈ {`not_required`, `pending`,
`in_progress`, `complete`}, `reconciliation_unresolved_tracks`, `historical_continuity`, `irrecoverable_history`,
`delivery_gaps_in_session`, `advisory_sequence_gaps_in_session`. `reconciliation.*` gives real work counters; the
legacy `reconciliations` counter still counts delivered loss reports only. A boundary is complete when its work list
is empty and no newer boundary exists; tracks are then verified, retired, superseded, or unresolved (counted, never
reported as verified). Completion never clears historical uncertainty; a quiet period alone proves nothing.

## 14. Synchronization (post-implementation lock audit)

Locks: `_lock` (state), `_qlock` (queue + loss/epoch/sequence copies), `_diag_lock`, `_status_lock` (leaf),
registry lock (leaf), new `_sock_stats_lock` (leaf, non-blocking). Edges: `_lock→_qlock`, `_lock→_diag_lock`,
`_lock→registry` (`_mark_loss`, after releasing `_qlock`). Nothing is acquired under `_qlock`, `_diag_lock`,
`_status_lock`, the registry lock or `_sock_stats_lock`. No cycle. No /proc I/O under `_qlock`; reconciliation does
/proc I/O with no lock; socket sampling holds only its leaf lock. Poll waits are bounded (50 ms per step). Python
assumption: correctness relies on explicit locks, not on GIL atomicity; values read without a lock are single
attribute reads, and reconciliation counters are poll-thread-owned (cross-field relation approximate, labelled).

## 15. Resource bounds

Per track: 7 extra scalar fields. Work list ≤ tracks (replaced, not appended, per boundary). Registry: +1 integer.
Sequence tracker ≤ 4096 CPUs. Socket sample: one cached dict. Per poll ≤ 32 stat reads. No per-loss history.
WSL2 synthetic check (not a native claim): ingest ≈38 µs/notification in Batch 1 and Batch 2 (difference within
noise), `_mark_loss` ≈0.23→0.30 µs, `diagnostics()` ≈6→9.5 µs (instrumentation off), 400 tracks verified in 13 polls
at ≈0.35 ms/poll.

## 16. Proven (WSL2, deterministic tests) and unresolved

Proven: no fabricated lifecycle observations in the tested scenarios; no identity merge on PID reuse across a gap;
stale verification results rejected after replacement, EXEC, new loss, stop and restart; bounded work; unreadable ≠
absent; registry exact dedup preserved. Unresolved: native behaviour (kernel numbering on the Kali build, real
ENOBUFS/`Drops` co-occurrence, procfs timing under load); interpretation of `fork_observed: false` for processes that
predate the subscription (creation simply not observed by this collector); downstream representation of unobserved
terminations (Phase 3D.7); `Collector.poll` exception after drain (counted as `in_delivery_or_failed`, Phase 3D.7).

## 17. Final provenance and completion audit (2026-11-30)

An observation now carries the registry boundary generation sampled at event receipt through queue storage and delayed delivery. Polling claims carry the generation sampled when the scan begins. Exact `(pid, starttime)` deduplication remains independent; stale-generation conditional facts cannot seed or use PID-only suppression. This addresses queued conditional FORK/EXEC/EXIT facts that cross a transport boundary. Truncated datagrams snapshot provenance before `_mark_loss`, so a valid prefix cannot be mislabeled post-boundary.

Socket failure marks continuity immediately. Successful resubscription marks a second boundary. Reconciliation while disconnected is only a check of known current tracks; it cannot establish that the disconnected interval's notifications were recovered. Diagnostics keep socket availability, current-state work, unresolved tracks, and historical continuity separate.

Completion means scheduled work for one boundary was processed. It does not establish a complete process inventory. A newer boundary invalidates older work; exhausted retries remain unresolved; a zero-track boundary may finish with zero checks while historical continuity remains incomplete. A missing or unreadable PID remains unknown rather than being represented as an observed EXIT.

The synthetic report records the final evidence and limits. The 32 stat-read-per-poll limit is an operation-count bound only. Lock acquisition attempts are capped at 50 ms each, but total wall time is variable and work-list construction is O(N). Windows synthetic resource probes reached 10,000 tracks; RSS, 100,000 tracks, long-duration churn, and native procfs behavior remain unmeasured. No Phase 3D.5 source comparison was manufactured where a complete immutable source snapshot was unavailable.

## 18. Linux corrective gate

A nonzero connector timestamp orders notifications. A tracked lifecycle's last accepted timestamp is a watermark, including for a track first seen through EXEC. An EXIT dated before that watermark is withheld. Emitting an ordinary PID-only EXIT in that case could affect a newer downstream PID association. The collector preserves the track, its metadata, and its recent EXIT state. A later ordered EXIT still closes the track. Equal valid timestamps retain datagram order and provide no evidence of PID reuse. Zero timestamps increment the invalid timestamp diagnostic and cannot create, change, or retire a track.

The age comparison excludes a procfs holder that started after the notification within the limits of the clock and tick calculation. The exclusion applies when FORK would install a different starttime and when EXEC would obtain the first starttime for a PID-only track. If positive, it leaves an existing track as it was. For EXIT, the collector checks a candidate zombie before attributing an EXIT to an untracked or previously unenriched PID. A positive exclusion withholds the EXIT, records `exit_timestamp_predates_pid_holder`, and preserves the track and its recent EXIT state. This prevents the current graph consumer from applying a PID-only EXIT to the replacement.

A compatible age or a matching PID supplies conditional evidence. CN_PROC uses host monotonic time. Procfs reports boot-time start ticks and namespace-adjusted uptime. The comparison uses the actual socket receive timestamp or an explicit clock-compatible replay receipt. It uses a two-tick margin at all uptimes and skips the check for undated replay. With a common monotonic clock and compatible procfs reads, suspend and the later uptime sample can increase measured holder age relative to the monotonic delivery delay. This makes exclusion more conservative. Tick resolution, clock domains, and silent loss still limit historical attribution. Reconciliation-retired PIDs retain their ambiguity guard, and a later poller snapshot remains independent evidence of the current holder.

The targeted timestamp audit reproduced false retirement in the Context Graph before this correction. Evidence under `benchmark-results/phase3d6-timestamp-audit-20261130T141933Z/` records the corrected source hashes, 36 focused fault rows, and 25 passing WSL tests. The prior full WSL result belongs to the candidate before this audit.
