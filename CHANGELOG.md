# Changelog

## [Unreleased] — 2026-12-03 (Phase 7 acceptance and custody closure)

- Recompute all 60 native timed trials, exact owned lifecycle capture, paired resource costs and both sustained audit segments.
- Publish reproducible analysis and figures while retaining the separate H5 wall-time and CPU findings. Verify the owner's Kali receipt for 651 private artifacts and 51 read-only database reopens, closing the final acceptance gate.
- Preserve the original native candidate, protocol and fixtures, and reconcile all 47 development release paths with closure documentation and minimized evidence.

## [Unreleased] — 2026-12-03 (Phase 6 acceptance and release closure)

- Verify the Kali archive, candidate transfer, authenticated audit session and persisted shutdown summary.
- Recompute the controlled performance comparison and record the distinction between native manual browser observations and automated WSL coverage.
- Seal the closure inventory and final release allowlist while preserving the original tested manifest and private evidence.

## [Unreleased] — 2026-12-03 (Phase 6 managed local workspace)

- Add a responsive analyst console with bounded event pages, exact process investigation, contextual relationships and collector health.
- Add local viewer, analyst and simulation-approver accounts with credential-bound reviews and managed presentation filters.
- Build and verify an isolated loopback deployment and record synthetic browser evidence. Preserve the default and historical launch paths.

## [Unreleased] — 2026-12-03 (Phase 5 acceptance and release review)

- Recompute all 11 native Kali audit gates and independently verify the SEN-103 identity links, safe audit decision, SQLite integrity and shutdown.
- Package compact, redacted acceptance evidence and reconcile the exact release paths. Preserve the original candidate, research and native archive.

## [Unreleased] — 2026-12-03 (Phase 5 evidence-aware policy candidate)

- Add opt-in audit recommendations based on corroborated, attributed evidence and current collector continuity.
- Require a separate operator credential, a confirmed incident and a durable single-use reservation for simulation.
- Preserve failure, expiry and unconfirmed outcomes through SQLite and display them in the incident dashboard.
- Record the frozen Phase 4 versus Phase 5 comparison and prepare a short owner-operated native audit smoke.

## [Unreleased] — 2026-12-03 (Phase 4 acceptance and handover)

- Record the independently verified corrective Kali smoke. All 14 gates passed, including exact SEN-103 evidence, two new owned TCP receipts and clean shutdown.
- Preserve the original failed smoke, the startup race reproduction, both candidate manifests and the controlled precision–recall results.
- Add a compact evidence package, merged release allowlist and fixture and live dashboard instructions.

## [Unreleased] — 2026-12-03 (Phase 4 contextual detection pilot)

- Add six opt-in audit hypotheses, bounded evidence windows, exact process and object joins and separate contextual incident episodes.
- Preserve existing scoring and add a behavioural evidence view to the incident detail.
- Compare the accepted detector against the pilot on deterministic held-out receipts and prepare the short Kali smoke gate.

## [Unreleased] — 2026-12-02 (Phase 3 acceptance and handover)

- Record the independently verified four-CPU Kali acceptance of the resource-recovery candidate, with 39 native workload rows and two passing controlled campaigns.
- Preserve the native-tested manifest and original archive. Add a compact evidence package, closure documentation inventory and owner review allowlist.
- Finalize onboarding and propose Phase 4 context-aware detection work. This closure updates documentation and evidence.

## [Unreleased] — 2026-12-02 (Phase 3D.8 native resource recovery)

- Add bounded post-regression and between-workload stabilization under the existing load, memory and child limits.
- Record flushed stage progress, resource admission evidence and coherent outcomes for workloads prevented from executing.
- Preserve the original native matrix and require a fresh N2 in the final four-CPU Kali campaign.

## [Unreleased] — 2026-12-02 (Phase 3D.8 regression reliability correction)

- Separate the paired benchmark's fixed workload from wall-clock comparability and record actual cycle timing.
- Coordinate S4 startup and per-worker progress during feeding, and retain untruncated subprocess diagnostics.
- Keep N2 mandatory, classify unexecuted workloads separately from source drift, and preserve interruption evidence.
- Prepare a distinct corrective candidate, gated owner runbook and final handover update.


## [Unreleased] — 2026-12-02 (Final Phase 3 development)

- Recompute archived native evidence using command-specific artifact contracts and independent child records.
- Release managed registry claims on pre-fan-out failure. Report partial fan-out, protect exact graph identity, retain bounded SQLite retries and expose shutdown status.
- Prepare an integrated native runner and acceptance checks for transport, identity, downstream persistence and resources. Owner native verification remains pending.
- Add the technical team handover and owner checklist.


## [Unreleased] — 2026-11-30 (Phase 3D.6 Batch 2: corrective gate, loss epochs, reconciliation, PID-reuse safeguards)

- Corrective gate: socket statistics bound to (session, socket generation) with provenance and replacement detection; serialised sampling; close-safe `identity()`/`effective_rcvbuf()`; ACKs included in per-CPU sequence tracking (upstream v6.16 `cn_proc_ack` renumbers via `send_msg`); lifetime/session/generation sequence scopes; queue `after_drain` fate breakdown; loss/epoch/sequence snapshot under one `_qlock`; EINTR retried, not loss.
- 3D.6D/E/F: transport and delivery epochs (O(1) per indication); bounded poll-thread verification of affected tracks (32 stat reads/poll, no lock held during /proc I/O, revalidated before applying); retire on verified absence / PID reuse / unlinkable identity; unreadable is never absence; no fabricated EXIT/EXEC/FORK; late EXIT older than the tracked FORK withheld; `transport_gap_during_lifetime` and `fork_observed` qualifiers; registry `continuity_boundary()` rejects PID-level matches across boundaries (exact dedup unchanged); `recovery` reports independent dimensions.
- Docs: `docs/PHASE3D6_RECONCILIATION_AND_IDENTITY_CONTRACT.md` (new), architecture doc sections 11-13, native plan section 4. WSL2-validated; native verification pending.

## [Unreleased] — 2026-11-30 (Phase 3D.6 Batch 1: loss detection and pressure diagnostics)

- Additive diagnostics in `ProcessEventCollector` (independent of `performance_instrumentation`): `loss` (loss_events split into transport_enobufs / transport_truncation / socket_failure / queue_overflow, session-scoped deltas, `lost_notification_count: null`), `transport` (requested/effective rcvbuf, on-demand `/proc/net/netlink` drops correlated by socket inode + port id), `sequence` (advisory per-CPU cn_msg.seq discontinuities; never affects loss_events or health), `queue` (always-on enqueued/removed/dropped/high-water, invariant check, coalesced loss reports), `recovery` (quiet-period policy stated; unreconciled gaps visible while RUNNING).
- `ConnectorSocket.recv` uses recvmsg and detects MSG_TRUNC; `decode_ex` exposes (cpu, seq); NLMSG_NOOP/OVERRUN counted as decode problems. `decode()` signature unchanged.
- Health contract, lock layout, queue capacity and identity rules unchanged. Docs: `docs/PHASE3D6_LOSS_AND_RECOVERY_ARCHITECTURE.md`, `docs/PHASE3D6_NATIVE_EXPERIMENT_PLAN.md`. WSL2 only; no native verification.

## [Unreleased] — 2026-11-30 (Phase 3D.5 finalization: native results, architectural closure)

The native Kali comparison `phase3d5-native-comparison-20261129T181930Z` is complete: 12/12 valid runs, 24 mode
executions, 19,200 processes. It ran on the S4-recovery sources, manifest `641917ad…ca814`. The final report is
`docs/PHASE3D5_FINAL_REPORT.md`.

### Changed
- **Detailed collector performance instrumentation is off by default in the production runtime.**
  - New config field `collectors.process_events.performance_instrumentation` (default `false`), passed by
    `build_collectors` as `instrument=`.
  - The `ProcessEventCollector` constructor default (`True`) is unchanged for API compatibility.
  - Benchmarks and probes select it explicitly.
  - When off, `diagnostics()["perf"]` reports `unavailable`; loss, queue, lifecycle, identity and health
    diagnostics are unchanged.
  - Basis: B vs C events harness CPU +5.8% with non-overlapping ranges (n = 3); hybrid +6.8%, ranges overlap.
- Synthetic probes request instrumentation explicitly in both directions.

### Added
- `scripts/native_validation/phase3d5_native_recompute.py`: an independent recomputation from per-run artifacts. It
  does not read `aggregate.json`.
- `benchmark-results/phase3d5-native-20261129-evidence/`: a compact evidence reference with archive checksums,
  byte-identical small archived files and the recomputed results. The 65 MB archive itself is not in the repository.
- `tests/test_phase3d5_instrumentation_default.py`.

### Native findings (descriptive; medians [ranges] over 3 runs)
- **Lifecycle capture:** 19,200/19,200 creations and exits attributed; 0 duplicates, 0 missing, 0 reported loss
  events, 0 queue drops.
- **Identity:** 8,943 exact and 10,257 conditional. Conditional identity is not exact identity.
- **A vs B:** events exact identity +9.75 pp, full metadata +9.25 pp; hybrid −0.125 / +1.125 pp. All ranges overlap.
  No polling-latency or throughput improvement was established.
- **Configuration D** (original layout, instrumentation off) has the highest median coverage. C vs D events exact
  identity ranges do not overlap. This is unresolved: the order is confounded (D always ran before C) and n = 3.
- **Burst size:** coverage falls from about 100% at burst 10 to about 37–53% at burst 100 while lifecycle capture
  stays complete. The supported but uncertain explanation is serial synchronous enrichment outliving 5 ms processes.

### Decision (owner)
- **Retained:** the split-lock layout and the reliability safeguards.
- **Deferred:** an ingestion worker, an enrichment worker, an extra queue, a capacity increase, procfs optimization,
  Rust and eBPF.
- The benchmark aggregator does not make architectural decisions.

## [Unreleased] — 2026-11-29 (Phase 3D.5 batch 2: concurrency audit, shutdown hardening, instrumentation integrity, native comparison preparation)

WSL2 and synthetic validation only; **native experiments not performed**. Methodology `3d4f.3` and output schema `4`
unchanged (all serialized changes are additive). See `docs/PHASE3D5_CONCURRENCY_AND_NATIVE_EXPERIMENT_PLAN.md`.

### Fixed
- **Fork-only observation fabricated by a poll between FORK and EXEC of one datagram** (introduced by Batch 1's per-notification state lock; reproduced deterministically). The fork-grace scan now skips tracks created by the datagram still being handled.
- **Restart after a timed-out stop started a second listener** (pre-existing: the stop event was shared and cleared on restart). Each session now has its own stop event; restart is refused (status UNAVAILABLE, counted) while the previous listener is alive.
- **Socket closed under a live listener** (pre-existing): a listener that outlives the stop join now keeps ownership of its socket and closes it on exit; a socket error during shutdown is no longer reported as event loss.
- **Observations and lifecycle tracks of a stopped session leaked into the next session** (pre-existing; includes late completions after a timed-out stop). They are discarded and counted (`stale_session_observations_discarded`, `previous_session_tracks_dropped`).
- A poll racing `stop()` can no longer overwrite STOPPED with DEGRADED.
- Disabled instrumentation (`instrument=False`) no longer takes any timestamps.
- Acceptance gate: all collector status transitions are atomic under a leaf status lock (forced-race tests); the native aggregator reads the harness's actual `run_status.json`/`state`, matches diagnostics by mode, rejects inconsistent/incompatible/non-monotonic histogram intervals with explicit reasons, excludes layout-specific lock metrics from A-vs-B indicators, and never classifies an incomplete configuration set, missing regression run or environment mismatch as complete. New real-harness writer-to-reader contract test.
- Native S4 recovery: the first native regression run failed the S4 stress probe (feeder unfinished at its 60 s deadline under load average up to 53 on 2 vCPUs; a later direct run completed 120/120). Cause not established; unpaced busy-spin GIL contention is the leading hypothesis, no production lock-order defect found. Confirmed probe defects fixed: deadline expiry was reported as deadlock, a second concurrent `poll()` ran while the polling thread could still be alive, and the timeout report took collector locks. S4 is now a barrier-coordinated lock-step correctness probe plus a paced stress probe with explicit completion criteria, unfinished-thread names, stack capture, stall-vs-progress classification and subprocess isolation with a hard timeout. Delivery, ordering, de-duplication and queue-accounting assertions are unchanged. The native script runs the targeted S4 tests before the full suite. No production code changed.

### Added
- `diagnostics()["shutdown"]`: stop requests, last stop (elapsed, join timeout, listener alive, in-flight, queued observations, socket ownership), late completions after stop, restart refusals, discarded stale-session observations/tracks. Constructor option `stop_join_timeout_s` (default 2.0 s, unchanged).
- Histogram snapshots are seqlock-validated (`consistent` flag) and can export raw buckets; `perf_stats.delta()` derives interval distributions from bucket differences. Queue counters are read under the queue lock (exact).
- `perf.grace` (deferrals, forced acquisitions, scan duration, deferral span, parent lookup); `throughput.lifecycle_notifications_handled` / `filtered_notifications_handled` (the Batch 1 `notifications_handled` includes filtered thread notifications and is kept).
- Harness: `--collector-instrumentation on|off`; `config.json` records the actual selection, `collector_module_file`, `collector_class`, `modes_requested`, `modes_available`; `execution.json` records executed modes; concurrent runs record per-batch-size `perf_epochs` (collector-wide).
- Synthetic probes S6–S12 and configurable instrumentation per implementation; comparison snapshot v2 (`phase3d5_baseline/process_events_instrumentation_only_v2.py`, v1 unchanged).
- `scripts/native_validation/phase3d5_native_comparison.sh` and `phase3d5_native_aggregate.py` (isolated per-configuration source trees, counterbalanced sequence, acceptance summary without automatic architectural conclusions, optional verified evidence export).
- Tests: `tests/test_process_events_concurrency_3d5.py`, `tests/test_phase3d5_native_aggregate.py`.

## [Unreleased] — 2026-11-28 (Phase 3D.5 batch 1: architecture audit, instrumentation, queue/state lock separation)

WSL2 and synthetic validation only; **native verification not performed**. Methodology `3d4f.3` and output schema `4`
unchanged. See `docs/PHASE3D5_ARCHITECTURE_AND_INSTRUMENTATION.md`.

### Added
- `sentinel/collectors/perf_stats.py`: bounded lock-free duration histograms (64 log2 buckets, exact count/sum/min/max, approximate percentiles) and high-water gauges.
- `ProcessEventCollector` performance instrumentation (enabled by default, `instrument=False` reports `unavailable`): receive call, decode, state/queue lock wait and hold, receipt→processing start, per-kind handling, child procfs and parent lookup durations, receipt→queued, queue depth/high-water/inserted/removed/overflow and residence, throughput, stop reporting. Exposed as `perf_snapshot()` and additively as `diagnostics()["perf"]`.
- Harness `config.json`: `collector_perf_instrumentation`, `collector_lock_architecture` (additive; no schema change).
- `scripts/native_validation/phase3d5_synthetic_probes.py` (S1–S5 + overhead, runs against any collector implementation) and the instrumentation-only baseline snapshot `scripts/native_validation/phase3d5_baseline/process_events_instrumentation_only.py`.
- `tests/test_process_events_perf.py` (14 tests).

### Changed
- Output queue now has its own lock (`_qlock`); `poll()` drains it without waiting for in-flight `/proc` enrichment. The fork-grace scan uses a non-blocking acquire of the state lock, deferred at most `GRACE_MAX_DEFERRALS` (4) consecutive polls. The state lock is taken per notification instead of per datagram. Queue capacity, overflow policy, ordering, identity and lifecycle logic are unchanged; `/proc` I/O stays inside the state lock (no stale-result window).
- `test_r2_probe_delay_reaches_the_real_enrichment_path` now asserts that poll is no longer blocked (synthetic R2: 505.0 ms → 0.0 ms).

### Not changed / limitations
- Socket ingestion remains serialized with enrichment in the listener thread; an ordered enrichment worker was deferred pending native measurements. No native performance or metadata improvement is claimed.

## [Unreleased] — 2026-11-28 (Phase 3D.4 completion: kernel evidence reporting, native validation report)

Benchmark-side only; production collectors, the identity registry and normalization are unchanged.

### Fixed
- **Missing raw kernel evidence reported as zero.** Historical concurrent raw runs (original harness, and schema 3) contain no kernel notification records; lifetime runs do (`kernel_events_for_children`, 6-tuples `(type, pid, parent, kernel_ts, harness_receipt_ns, is_thread)`, verified against the original writer). The rescorer passed the missing field as `None`, and the evaluator reported 0 FORK/EXEC/EXIT capture.

### Changed
- Methodology `3d4f.3`; output schema `4`. The schema changes because kernel capture numerators can now be null, `status` and `kernel_evidence` keys were added, and concurrent raw runs now record `kernel_events_for_children`.
- Kernel capture (`kernel_*_captured`, `legacy_kernel_captured`, `kernel_match_counts`) is computed only from recorded notifications:

  | Case | Status |
  |---|---|
  | recorded list | `recorded` (an empty list is a measured zero) |
  | collection enabled, no record | `unavailable` |
  | polling-only | `not_applicable` |
  | unknown mode and no records | `unknown` |

  When not recorded, the numerator and value are null and the generated-process denominator is kept. The rescorer also preserves the original kernel aggregates as `original_kernel_aggregate` (`original_reported_not_recomputed`) and reports `source_methodology_version` and `evaluation_methodology_version` separately. Schema-1, 2 and 3 inputs remain readable, and recorded schema versions are not rewritten.

### Added
- `scripts/native_validation/phase3d4_final_summary.py`: compact read-only verification summary over rescore outputs, with checks K1–K5.
- `tests/test_benchmark_kernel_evidence.py` (11 tests).
- `docs/PHASE3D4_NATIVE_VALIDATION_REPORT.md`.

### Native findings (Kali guest, owner-supplied; see report)
- 541 passed / 1 skipped natively.
- Lifetimes: 8400/8400 creations and exits attributed, 8398 exact identity, 8386 full metadata, 0 duplicates.
- Concurrent: 800/800 attributed for events and hybrid; exact identity 356/341; full metadata 253/238. No consistent improvement over earlier phases.
- Historical 3D.3 lifetime rescore: legacy 9727 vs corrected 9732 creations (2 hybrid exact-identity false misses, 3 polling).

### Limitations
- The VM memory changed between historical and fresh runs, which confounds cross-phase comparison. The runs were on a guest VM, not bare metal.
- No fresh polling lifetime run was executed.
- Historical latency and executable ground truth are unrecoverable.
- Kernel attribution has no starttime.
- Zero loss indications do not prove zero loss.
- The 3d4f.3 correction is pending native offline verification.

## [Unreleased] — 2026-11-28 (Phase 3D.4F: benchmark methodology correction)

### Final methodology audit (methodology 3d4f.1 → 3d4f.2, output schema 2 → 3)
- **F1 matching:** classes now exact / pid_conditional / pid_only_untimed / ambiguous / known_mismatch / outside_window / timing_contradiction. Previously a match with unknown ground-truth starttime, or a schema-1 PID-only match, was labelled like a verified one (`pid_unambiguous`). A schema-2 observation received before its child's spawn request is now a timing contradiction instead of a detection. Identical (pid, starttime) children give ambiguous. Capture is reported exact-only, conditional and combined; late exact receipts are counted.
- **F2 availability:** production uses `cmdline = ""` for both empty argv and some failed reads, and observations carry no per-field provenance. `""` is now `empty_uncertain`, not confirmed retrieval, and is excluded from cmdline correctness. Fields are classified present / empty_uncertain / unavailable / not_recorded; zero uid/gid/ppid are valid.
- **F3 ground truth:** the rescorer no longer infers the expected exe from the observed exe (circular). Sources are workload.json (new: written by the harness at generation), config, caller-supplied `--sleeper` / `--harness-pid` / `--original-dir` (labelled), env.json, and children's gt_ppid. When a value is missing or sources conflict, the dependent metrics are unavailable and the provenance is recorded.
- **F4 kernel notifications:** attribution now uses the harness receipt time (same clock as spawn and reap), not the kernel timestamp. An event goes to exactly one compatible child, otherwise it is ambiguous. Identical recorded tuples are counted once. The original rule, which could count one event for several reused-PID children, is kept as `legacy_kernel_captured`.
- **F5 legacy equivalence:** `legacy_full_metadata` now reproduces the original predicate exactly. That includes `starttime == gt_starttime` holding when both are unknown; 3d4f.1 had required a known starttime. Verified against the backed-up original evaluator on 15 deterministic cases.
- **F6 drain/status:** each run records its drain (polls, observations, consecutive empty polls, termination consecutive_empty / max_polls / collector_failure / interrupted, completeness "uncertain"). The new `interrupted` status covers interrupted runs. Every `run_status.json` notes that `complete` does not imply complete delivery or capture.
- Tests: `tests/test_benchmark_methodology_audit.py` (15); 4 existing methodology tests updated for the renamed classes and the cmdline contract.

Benchmark-side only; production collectors and the identity registry are unchanged. Historical results untouched.

### Fixed
- **Pre-poll observation timestamp (confirmed false-negative source).** `phase3d2_harness.ModeRun.poll_once` stamped every observation with the poll cycle's START time (`t_ns`); `evaluate` required `t_ns >= t_spawn_ns`, so a child spawned during the cycle and observed in it was scored as not observed (Phase 3D.3 hybrid lifetimes: 2 of 4200, ≈1.7 ms / 1.1 ms early). Observations now carry `t_poll_start_ns` (= legacy `t_ns`), `t_receipt_ns` (after the collector's `poll()` returned) and `poll_seq`; per-cycle `polls` records are saved.
- Output directories were not unique for two runs of one command in the same second and process (mkdir failed); a suffix is now added.

### Changed
- Scoring moved to `scripts/native_validation/benchmark_eval.py` (pure functions, `METHODOLOGY_VERSION = "3d4f.1"`, `OUTPUT_SCHEMA_VERSION = 2`): (pid, starttime) identity matching first; PID + temporal compatibility only when starttime is unknown; classifications exact / pid_unambiguous / ambiguous / known_mismatch / unmatched; ambiguous observations are never attributed; one observation attributes to at most one child; EXEC transitions counted separately from creations. Metadata availability and correctness reported separately with explicit num/den; historical keys never used. `legacy_creation_captured` and `legacy_full_metadata` reproduce the original matching and predicate for comparison. Latency is spawn-request/-completion → harness receipt (nearest-rank percentiles; negative samples kept and counted).
- Bounded final drain (until two consecutive empty polls, ≤10); `run_status.json` (`running` → `complete` / `finished_nonzero` / `failed`); `config.json` records versions, experiment id, source SHA-256s and caller-supplied `--revision`; diagnostics carry an `interpreted` view (intentional `fork:rejected` vs retrieval failures, withheld EXECs, registry suppression, parent lookups; counters missing from older schemas reported as null).

### Added
- `scripts/native_validation/rescore_experiment.py`: offline, read-only rescoring of saved experiment directories into a new `rescore-*` directory (original summary kept verbatim; limitations listed; latency not reconstructed for schema-1 artifacts).
- `tests/test_benchmark_methodology.py` (22 tests, synthetic fixtures incl. the historical defect).

## [Unreleased] — 2026-11-28 (Phase 3D.4E: parent lookup)

### Changed
- `ProcessCollector.inspect_stat(pid) -> StatResult` (new): opens `/proc/<pid>` once and reads only `stat` relative to that descriptor (name, starttime, ppid, state); dedicated result type (no placeholder `ProcInfo`). The full inspection contract is unchanged.
- `ProcessEventCollector._parent_name` (the only parent lookup; used for `parent_name` on creations and enriched transitions) now uses `inspect_stat` on the child's **current** `ppid`: 1 directory open + 1 metadata access instead of 1 + 4. The younger-parent exclusion (`parent.starttime > child.starttime` → no name; equal allowed) is unchanged — exclusion evidence only: an older unrelated process holding a reused parent PID is not excluded. `fork_parent_pid` (historical, from the FORK notification) is unaffected.

### Fixed
- **Stale tracked-parent name.** The lookup returned the tracked parent's snapshot whenever the parent was tracked, ignoring Phase 3D.4C `image_known` — after a failed parent EXEC (or an unobserved rename/exec) it reported the old image's name as the current parent name. The tracked fast path is removed; the name always comes from a fresh bound stat read (tracked parents: 0 → 2 accesses).
- Intentional improvement: a parent whose `status`/`exe`/`cmdline` was unreadable previously yielded no name (the full inspection failed); stat-only lookup still yields it, with the same exclusion.

### Added
- Diagnostics `parent_lookup{attempted, name_available, excluded_younger, unavailable}` (bounded; `attempted` = sum of the other three; counted per lookup, i.e. per queued observation; separate from child enrichment counters; `_diag_lock`, no I/O under it).
- `tests/test_process_parent_lookup.py` (21 tests). Measured (WSL2 only): parent lookup primitive 8.4 µs vs 24.5 µs median (real /proc); synthetic batches ≈ 10–15 % faster. No cache introduced.

## [Unreleased] — 2026-11-28 (Phase 3D.4D: FORK processing)

### Decision
- **The full FORK inspection is retained** for every attributable FORK. Measured in WSL2: full descriptor-bound inspection ≈ 24–27 µs median, stat-only ≈ 8 µs, stat+exe ≈ 9–10 µs — a lighter FORK read would save ≈ 14–17 µs (~60 %) per FORK, but would drop the FORK-time credentials and cmdline that `fork_only` observations (processes that never exec) and Phase 3D.4C `previous_image` rely on; deferring those reads cannot recover them as FORK-time data (a later read is a different observation; a zombie's cmdline is gone). Revisit only if Phase 3D.4G shows FORK cost drives EXEC-time enrichment lag natively.

### Changed
- `ProcessCollector.inspect_identity(..., accept=None)`: optional predicate called after the bound stat read; when it returns False the remaining reads are skipped (outcome UNREADABLE, reason `rejected`, stat identity kept, stat fields `discarded`, exe/status/cmdline `not_attempted`). Without it (poller, EXEC, EXIT, parent lookup) the sequence is unchanged.
- FORK handling passes `accept` so the inspection stops after stat when the FORK's metadata would be discarded anyway — parent exclusion (`fork_parent_mismatch`) or a duplicate kernel FORK of the already tracked instance. Decisions, emissions and tracked state are unchanged; those attempts now count as `unavailable` with `enrichment_failed["fork:rejected"]` (previously a full read whose result was discarded). `not_attempted` now also covers fields skipped after such a rejection.
- Measured (WSL2 synthetic batches of 10/50/100, 30 repetitions): FORK→EXEC→EXIT and FORK→EXIT unchanged within noise; rejected FORKs ≈ 37–39 % faster (2 instead of 5 logical accesses). No metadata coverage change.

### Added
- `tests/test_process_fork_processing.py` (17 tests: inspection contract, per-lifecycle logical access counts with child and parent reads separated, unchanged metadata and FORK history, diagnostics invariants with rejected attempts).

## [Unreleased] — 2026-11-28 (Phase 3D.4C: historical metadata preservation and lifecycle corrections)

### Fixed
- **D4 — stale image after a failed EXEC.** `_Track.info` (last successfully observed image) was emitted as current on EXIT and used as `previous_name`, although an accepted EXEC whose image could not be enriched had invalidated it (also after EXEC A ok → EXEC B failed). `_Track.image_known` now records whether that snapshot still describes the image; a failed EXEC clears it (snapshots kept as history), a later successful EXEC or an EXIT-time zombie read sets it. When unknown, creations/transitions/exits carry identity only (`name`, `exe`, `cmdline`, credentials, `ppid`, `state` = `None`, label `exec_unavailable`), `previous_name` is `None` for the transition after the unknown image, and the snapshot is reported only as `previous_image`.
- **D5 — `fork_only` overstated lifecycle knowledge.** The label is kept (legacy, unchanged value) with its precise meaning: metadata from the FORK snapshot and **no EXEC notification observed** — not proof that no exec occurred (absence of reported loss does not prove delivery). `loss_during_lifetime: true` is added when event loss was reported while the process was tracked.

### Added
- Optional, explicitly historical observation keys (whitelisted in `normalize._proc_common`, emitted only when informative, never read by detection, policy or the Context Graph's current-process attributes): `previous_image` = `{name, exe, cmdline, observed_at: fork|exec}` (no credentials, ppid or state) when the current image is unknown; `fork_parent_pid` (parent tgid from the FORK notification) when the current `ppid` differs (reparenting) or is unknown; `loss_during_lifetime`.
- Diagnostics `lifecycle{exit_image_unknown, transition_image_unknown, fork_only, fork_only_loss_reported}`: emitted observations only (counted after de-duplication), bounded, `_diag_lock`. Current-availability classification (`complete/partial/unavailable`) is computed from current metadata only, so historical keys never inflate it.
- `tests/test_process_lifecycle_metadata.py` (20 tests). `tests/test_process_metadata_diagnostics.py::test_failed_exec_retrieval_then_emission_with_historical_metadata` previously asserted the D4 behaviour (exit carrying the pre-exec name as complete metadata); it now asserts the corrected identity-only exit with `previous_image`.

### Unchanged / limitations
- Phase 3D.4B attribution (withheld ambiguous EXEC mismatches, descriptor-bound reads) and the Phase 3D.3 registry are unchanged; no `/proc` read was added. Partially read metadata of a failed *current* inspection is still discarded (needs optional `ProcInfo` fields; separate sub-phase). The Context Graph keeps a node's earlier `exe`/`cmdline` when a later event carries `None` (graph upsert ignores `None`) and does not relabel a node after exec — documented, not changed here.

## [Unreleased] — 2026-11-28 (Phase 3D.4B: identity-safe metadata enrichment)

### Changed
- `ProcessCollector.inspect_identity(pid, expected_starttime=None) -> InspectResult` (new; `inspect_fields()` and `inspect()` delegate to it with unchanged return contracts). `/proc/<pid>` is opened **once** and every read is made relative to that directory descriptor, in the order **stat → exe → status → cmdline** (was stat → status → cmdline → exe). A procfs directory descriptor stays bound to its process instance: after the process is reaped, reads through it fail with `ESRCH` even if the PID is reused (verified on WSL2's real procfs, kernel 6.6; native verification in Phase 3D.4G), so one result never combines data from two process instances. `exe`, the field lost first when a process exits, is now read right after the identity.
- Guarantees and limits: process-instance consistency across the reads of one inspection; **not** a match to an earlier kernel event unless `expected_starttime` is given and matches; **not** executable-image consistency (an execve during the reads keeps pid and starttime, so name/exe/cmdline/credentials can straddle an exec — tested, documented); not an atomic snapshot. Kernel event timestamps (CLOCK_MONOTONIC ns) and `stat` starttime (boot-time clock ticks) are different clock domains and are not compared.
- `ProcessEventCollector` event attribution (audit-corrected): the descriptor-bound read describes whichever instance holds the PID *now*, which need not be the subject of a delayed notification. Policy:
  - EXEC on a tracked process with a **mismatching** starttime (the tracked instance no longer holds the PID): the notification may be the tracked process's delayed EXEC or the EXEC of a new process whose FORK was missed. CN_PROC global ordering and complete loss detection are not established (absence of ENOBUFS / queue drops is not proof), so the subject cannot be determined: the notification is **withheld** (no observation, no timestamp attached to either identity), the observed metadata is never attached to the tracked process, and the stale track is dropped without fabricating an exit (`attribution.exec_mismatch_ambiguous`). This is lossy: the new holder is reported only by its own later events or, in hybrid mode, by the poller; in events-only mode its creation can be lost. Previously (pre-existing since Phase 3C) the event and the new holder's metadata were attributed to the new holder, which could also make the old process's delayed EXIT close the new holder's identity.
  - FORK: a child read whose `stat` ppid differs from the event's parent tgid is rejected (`attribution.fork_parent_mismatch`; a reparented child is also rejected). This is exclusion evidence only: a matching ppid does not verify the subject (another child of the same parent may hold the PID).
  - EXIT of an untracked / identity-less process: a non-zombie read is rejected (`attribution.exit_not_zombie`; a task still in do_exit, not yet state Z, is also rejected). Exclusion evidence only: a zombie read does not verify the subject (a later holder may itself have exited).
  - When a later read fails, the bound `stat` starttime is kept as **identity only** (metadata still discarded) subject to these checks, so such observations can carry `starttime` (`identity: "pid+starttime"`, availability `partial`) instead of `pid_only`; `historical` only when it came from an earlier attempt.
  - Kernel event timestamps are not used for attribution (different clock domain, suspend and tick-granularity effects not established).
- Field outcome change from the new order: when `status` fails, `exe` is reported `discarded` (it was read) instead of `not_attempted`.

### Added
- Diagnostics: `enrichment_identity[stage]` = `{unverified, match, mismatch, unavailable}` (exactly one per attempt; sums to `enrichment_attempts[stage].total`); `identity_without_metadata[stage]` (retrieval level: attempts whose metadata was discarded but whose stat identity was **acquired**; whether it is used depends on the attribution checks; ≤ `unavailable`); `attribution{exec_mismatch_ambiguous, fork_parent_mismatch, exit_not_zombie}` (notifications withheld / observed identities rejected; `exec_mismatch_ambiguous` counts withheld EXEC notifications). Guarded by `_diag_lock`; lock order `_lock` → `_diag_lock` unchanged.
- `InspectResult` also carries the stat-derived `ppid` and `state` of the bound instance. Disappearance detection is descriptor-bound: `ESRCH`, or `ENOENT` plus one descriptor-relative probe of `stat` on that failure path only; the numeric `/proc/<pid>` path (possibly a replacement process) is no longer consulted.
- `tests/test_process_event_attribution.py` (29 tests). `tests/test_process_events.py`: missed EXIT is covered both with and without reported loss (`…_when_exit_was_missed` / `…_without_reported_loss`), both expecting the withheld policy (the original expectation attributed an ambiguous event to the new holder).
- `tests/test_process_identity_safe_enrichment.py` (20 tests). Five existing tests moved their failure-injection point from `Path.read_text` / path-based `os.readlink` to `ProcessCollector._read_at` / `_readlink_at` (assertions unchanged except the authorized `exe` discarded-vs-not_attempted and access-order expectations). Synthetic probe R2 now injects at `inspect_identity` (still 10 intercepted reads, ≈ 506 ms blocked).
- Measured (WSL2 only): success-path inspection median ≈ 24 µs vs ≈ 38–39 µs before; vanished-PID path ≈ 5.2 µs vs ≈ 5.8 µs. Native unmeasured.

### Deferred
- Preserving partially read metadata (name/ppid/credentials/exe) when a later read fails needs optional `ProcInfo` fields, which the poller's privilege logic cannot accept (`None` vs uid 0) — observation-model change, Phase 3D.4C or later.

## [Unreleased] — 2026-11-28 (Phase 3D.4A: metadata enrichment diagnostics)

### Added
- `ProcessCollector.inspect_fields(pid)`: the same reads, order and results as `inspect()` (which now delegates to it), plus a per-field outcome for `name`, `starttime`, `ppid`, `credentials`, `cmdline`, `exe`: `available`, `empty` (cmdline read returned empty while this attempt's earlier stat state was not Z: consistent with a legitimately empty argv, not proof), `unavailable_exited` (empty cmdline / exe ENOENT while the earlier stat state was Z: an inference, the reads are not atomic), `vanished` (stat/status ENOENT/ESRCH; cmdline/exe only if the /proc/<pid> directory is also gone), `permission_denied`, `malformed`, `io_error`, `unclassified` (failure without identifying evidence), `discarded` (read and parsed but dropped because a later required read failed), `not_attempted` (never read; not a failure). No `/proc` read was added; measured WSL2 cost of the delegating `inspect()` ≈ +1–2 µs per call (≈3–5 %), native unmeasured.
- `ProcessEventCollector` diagnostics (additive keys in `diagnostics()`, returned as copies):
  - `enrichment_attempts[fork|exec|exit]` = `{total, complete, partial, unavailable}` — **retrieval attempts**. Contract: `complete` = usable result with every field present; `partial` = usable result (pid + starttime) with at least one field missing; `unavailable` = no usable result. Judged by read outcome, never truthiness (uid/ppid 0 are valid).
  - `enrichment_fields[stage][field][outcome]` — one outcome per field per attempt (bounded: 3 × 6 × 10).
  - `emitted_observations[create|exec_transition|exit]` = `{total, complete, partial, unavailable, historical}` — **emitted observations only** (after registry de-duplication; suppressed ones are not counted). `partial` without a usable result = identity only. `historical` = the metadata (or, without metadata, the starttime) comes from an earlier enrichment attempt than the emitting event (fork snapshot, exec-time snapshot at exit).
- `tests/test_process_metadata_diagnostics.py` (21 tests) and `tests/test_process_metadata_diagnostics_audit.py` (9 tests: R2 injection, invariants under concurrency, emission-path payload vs classification).

### Fixed (post-implementation audit)
- Synthetic probe R2 (`scripts/native_validation/phase3d2_synthetic_probes.py`) patched `inspect()`, which the event path no longer calls, so it silently stopped injecting its delay (reported "not reproduced", 0.0 ms). It now patches `inspect_fields()` and waits on an event set by the first delayed read (deterministic start); delay, read count and measurement are unchanged. It again demonstrates the ingestion-lock contention (deferred to Phase 3D.5).
- Diagnostic snapshots could observe half-recorded attempts/emissions (counters updated in two threads, read without a lock). A dedicated `_diag_lock` now guards the metadata-diagnostic counters and the legacy `enrichment_ok` / `enrichment_failed` / `emitted`; it is held only for increments or one copy, never across I/O. Order: `_lock` → `_diag_lock`; `_poll()` and `diagnostics()` take `_diag_lock` alone. Invariants per snapshot: attempts `total = complete + partial + unavailable`; per stage and field `Σ outcomes = total`; emissions `total = complete + partial + unavailable`, `historical ≤ total`; `emitted["proc.exec"] = create + exec_transition`, `emitted["proc.exit"] = exit`; `enrichment_ok = Σ(complete + partial)`, `Σ enrichment_failed = Σ unavailable`.
- `parent_name` is outside the completeness contract (resolved by a separate parent read; not consumed downstream).

### Unchanged (documented)
- The `enrichment` label in observations, `enrichment_ok`, `enrichment_failed["<phase>:<reason>"]` (attempt counts by whole-read outcome) and `emitted` keep their meaning; observation payloads are unchanged. Known label inaccuracies are now visible but not corrected (later sub-phases): `complete` despite a missing exe; exit observations carrying the fork-time (pre-exec) snapshot; `fork_only` under event-loss ambiguity.

## [Unreleased] — 2026-11-27 (Phase 3D.3: process identity registry correction)

### Fixed
- **Asymmetric enriched/unenriched matching in `ProcessIdentityRegistry.claim`.** The registry suppressed a known-starttime claim after an unenriched (`starttime=None`) claim for the same pid, but not the reverse. In hybrid mode, when the poller saw a short-lived process first and the backlogged event collector could only emit an unenriched creation/exit for it later, both were published (the likely cause of the 2 hybrid duplicates in the Phase 3D.2 50-process burst; not yet traced individually). Matching is now symmetric (`suppressed_known_match` counts the new path).
- **PID-reuse safety of pid-level matching.** A pid-level match (one side without starttime) is accepted only if no opposite lifecycle claim for that pid happened in between (no `exit` after the earlier `create`, no `create` after the earlier `exit`); otherwise the claim is emitted as a reused PID (`pid_match_rejected_lifecycle`). Starttime-less exact keys now also need the `unenriched_match_s` window and the same lifecycle (previously an identical `("create", pid, None)` key was suppressed for the full 600 s TTL, hiding a reused PID). Two different known starttimes are never suppressed. Remaining ambiguity: if a PID is reused and the earlier holder's exit was never claimed (lost events), a starttime-less claim for the new holder within the window is still suppressed.

- **Non-chronological fact timestamps under concurrent claims.** `claim()` read the clock before taking the registry lock, so a delayed thread could insert an older timestamp after a newer one (reproduced deterministically: `[(100.5, B, seq 1), (100.0, A, seq 2)]`); `_expire()` stops at the first unexpired fact and could therefore keep expired facts, and sequence order could contradict timestamp order. The clock is now read inside the critical section.

### Added
- `tests/test_process_identity_registry.py` (26 tests, including the deterministic L2 interleaving test and an explicit test of the documented PID-reuse/missed-EXIT limitation). Validation in WSL2 only; **not yet validated natively**.

### Known limitations (deferred)
- A PID reused after an EXIT that neither collector claimed: the new holder's unknown-starttime claim is suppressed within `unenriched_match_s` (asserted as a limitation by a test).
- PID-level indices are swept in full on every claim and have no hard size cap (bounded by the 5 s window).
- Exec transitions are matched exactly only (no cross-collector matching when name/exe differ or are unknown).
- An unknown-starttime exact key accepted after a lifecycle change or expiry is not counted in `pid_match_rejected_lifecycle`.

## [Unreleased] — 2026-11-24 (Phase 3C: event-driven process telemetry)

### Added
- `sentinel/collectors/proc_connector.py`: CN_PROC netlink socket, subscription and strict decoding (length/connector-id/type validation; malformed input counted, never raised).
- `sentinel/collectors/process_events.py`: `ProcessEventCollector` (disabled by default) with a namespace self-test (spawns `sh -c 'exit 37'`, requires matching FORK+EXIT; otherwise UNAVAILABLE), listener thread, bounded queue, immediate `/proc` enrichment through the Phase 3A `inspect()`, fork/exec/exit semantics without fabrication, ENOBUFS/queue/socket-loss handling (DEGRADED → RUNNING after a quiet period), reconnect, diagnostics.
- `sentinel/collectors/process_identity.py`: `ProcessIdentityRegistry` (bounded, TTL) shared by both process collectors for `(pid, starttime)`-keyed de-duplication.
- `collectors.process_events` configuration; `scripts/bench_process_events.py` (controlled enrichment experiment); `tests/test_process_events.py` (55 tests) and a recorded WSL2 payload fixture.

### Changed
- `ProcessCollector(registry=None)`: optional de-duplication claims; behaviour unchanged when no registry is given (default).
- `normalize._proc_common`: metadata also carries `source`, `enrichment`, `identity`, `exit_code`, `exit_signal`, `kernel_timestamp_ns` when present (absent for polling observations).

## [Unreleased] — 2026-11-24 (Phase 3A: ProcessCollector correctness)

### Fixed
- **False `process.created` from zombies.** Root cause: `_poll` treated any change of `exe` as an execve; a process that exits but is not yet reaped keeps its `/proc` entry while `readlink(/proc/<pid>/exe)` fails, so `exe` went from a path to `None` and an `exec_transition` `proc.exec` was emitted (the "spurious_unreadable_exe" class seen in Phase 2). Now an exec transition requires a changed `comm` or two readable, different `exe` paths on a non-zombie; an unreadable `exe` keeps the last known path.
- **Fabricated exit + creation on transient `/proc` failures.** Root cause: `read_proc` returned `None` for every `OSError`/`ValueError`/`IndexError`, so a permission-denied or malformed read dropped the process from the snapshot (`proc.exit`) and re-added it next poll (`proc.exec`). Reads are now classified (`inspect()`): vanished (ENOENT/ESRCH) → genuine exit; permission denied / other OSError / malformed → known process carried forward, unknown PID not reported until readable. Only `OSError` and `MalformedProcData` are handled; other exceptions propagate.
- **Parent attribution across PID reuse.** A ppid candidate is accepted only if it started no later than the child.
- `parse_stat`/`parse_status_ids` validate structure (field count, state letter, numeric/non-negative fields) and raise `MalformedProcData`.

### Added
- `tests/test_process_collector_reliability.py` (37 tests: zombies incl. real-kernel zombies, unreadable exe, permission denied, disappearing entries, malformed stat/status, PID reuse, parent identity, repeated polling, transient recovery, unexpected-error propagation). Event types, observation fields and `snapshot()`/`read_proc()` return types are unchanged.

## [Unreleased] — 2026-11-24 (Phase 2 collection-inclusive evaluation)

### Added
- `scripts/bench_collection_paired.py`: paired, calibrated, balanced-order comparison of independent collectors vs shared USEF vs shared direct calls (real procfs/inotify/socket collection). Phase 2F: append-only fsync'd journal with per-record SHA-256, atomic output writes, `--resume` (config-fingerprint and harness-hash validation; incomplete blocks re-run in full, partial runs kept as abandoned), `--detach` and `--status`.
- `scripts/verify_collection_paired.py` (independent verifier incl. journal integrity), `scripts/bench_collection_paired_charts.py`, `scripts/summarize_collection_paired.py`.
- `tests/test_bench_collection_paired.py` (58) and `tests/test_bench_collection_paired_recovery.py` (28 crash/resume/detach tests).
- `docs/USEF_COLLECTION_PERFORMANCE_EVALUATION.md` with verified results in `benchmark-results/reference-2026-11-24-collection-paired/full-20261124T0648Z` (156/156 runs, 0 invalid, 0 flagged, verifier 17/17 PASS).

## [Unreleased] — 2026-11-16

### Added
- `scripts/bench_comparative.py`: reproducible comparative evaluation of independent pipelines vs the shared USEF (plus a no-fabric reference), subprocess-isolated runs, delivery-invariant checks, JSON/CSV output.
- `scripts/bench_charts.py`: dependency-free SVG charts rendered from measured results.
- `tests/test_bench_comparative.py` (29 tests) and `docs/USEF_PERFORMANCE_EVALUATION.md`, with measured results in `benchmark-results/reference-2026-11-16-*`.

## [0.1.1-readiness] — 2026-11-03 (demonstration readiness audit)

### Fixed
- Version string: code and `pyproject.toml` said 0.1.0 while the changelog declared 0.1.1 (shown in `/api/health` and the dashboard header).
- Documentation: stale per-file test counts in ARCHITECTURE_MAPPING; "never rendered in a browser" statements superseded by real headless-Chrome results.

### Added
- `scripts/verify_dashboard.mjs`: reproducible headless-Chrome (DevTools Protocol) dashboard verification.
- `docs/DEMO_GUIDE.md`: verified 5–7 minute demonstration walkthrough.

## [0.1.1] — 2026-11-03 (independent audit)

### Fixed
- USEF: causal order now holds across batch boundaries (batches taken in publish order). Eviction is O(1) via per-priority queues. Drop logging is rate-limited.
- SEN-004: quadratic window scan replaced by a per-root sliding window with bounded re-emission (full pipeline 2.9k → 20k events/s).
- Context: new processes are never linked to exited PIDs; the incident graph API resolves by identity key.
- Privilege drops are no longer treated as escalation (new `direction` metadata).
- SEN-001 tolerates procfs/poll clock skew (`clock_skew_tolerance_seconds`).
- Incidents merge on `(pid, starttime)` identity, not raw PIDs.
- BLOCK verifies `(pid, starttime)` through a pidfd and signals via `pidfd_send_signal`; a bare PID is refused.
- Dashboard transition form no longer submits a stale target.

### Added
- Restart recovery of open incidents and policy state.
- Benchmark now reports bus, event-build and full-pipeline costs.
- `docs/AUDIT_2026-11-03.md`, `docs/DETECTION_RULES.md`; 23 regression tests.

## [0.1.0] — 2026-11-03

### Added
- Project scaffolding, packaging (`pyproject.toml`), pinned requirements, WSL test runner, `.gitattributes` (LF).
- `SecurityEvent` schema and Event Translation Layer.
- Unified Security Event Fabric: filtered multi-consumer pub/sub, stages, priority buffer with eviction, error isolation, quarantine.
- Process (with privilege telemetry), File (inotify), Network (procfs + fd inode) and USB (sysfs) collectors.
- Shared Security Context Engine and Context Graph with evidence-labelled relationships.
- Detection Engine with rules SEN-001 … SEN-007.
- Validated YAML configuration (`config/sentinel.yaml`, `config/lab.yaml`).
- Threat scoring (dedup, cap, repeats, decay, confidence weighting), Incident Engine with lifecycle, SQLite storage.
- Policy Engine (ALLOW/LOG/ALERT/BLOCK) and guarded Responder (audit by default).
- FastAPI backend, React dashboard, CLI (`run`, `api`, `simulate`, `demo`, `status`), lab simulation, fabric benchmark.
- Documentation set and traceability to the original Sentinel documents.

### Fixed
- USEF priority ordering delivered effects before causes to the Context Engine, which split attack chains into separate incidents. Dispatch is now batched per stage, with causal (FIFO) delivery for context.
- Incident context subgraph expanded through user hub nodes into unrelated processes.


### Final native acceptance - 2026-11-28

- Native regression suite: 552 passed, 1 expected skip.
- Initial timing-sensitive test failure preserved; three targeted
  reruns and the full subsequent suite passed without code changes.
- Six offline rescoring operations completed successfully.
- All original experimental artifacts remained unchanged.
- Final acceptance: 343/343 checks passed.
- Methodology 3d4f.3 and output schema 4 verified.
- Phase 3D.4 accepted within documented experimental limitations.
- Phase 3D.5 remains the next implementation phase.

### Phase 3D.6 final audit and native preparation - 2026-11-30

- Carried registry boundary provenance through queued event delivery and fixed truncated-prefix provenance before loss publication.
- Added a resubscription continuity boundary and clarified reconciliation completion versus unresolved and historical uncertainty.
- Bounded PID-only registry indices fail-closed while retaining exact identity facts.
- Added deterministic fault injection, synthetic performance comparison, native runner/preflight/aggregator, candidate manifest, and Kali transfer runbook.
- Synthetic fault report: 127 rows; zero fabricated lifecycle facts and zero wrong exact-identity attributions observed. Native verification remains pending; full WSL regression could not run because no WSL distro is installed.
