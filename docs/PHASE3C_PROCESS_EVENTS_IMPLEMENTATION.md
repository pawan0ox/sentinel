# Phase 3C: Event-Driven Process Telemetry (CN_PROC) Implementation Report

**Date:** 2026-11-24.
**Basis:** [PHASE3B_PROCESS_TELEMETRY_FEASIBILITY.md](PHASE3B_PROCESS_TELEMETRY_FEASIBILITY.md) (Option C: hybrid
CN_PROC plus `/proc` reconciliation). That report is unchanged.
**Environment:** WSL2, kernel 6.6.87.2-microsoft-standard-WSL2, Ubuntu 26.04, Python 3.14.4, unprivileged (uid 1000,
no capabilities). No native Linux environment was available: the only other distribution, `docker-desktop`, runs in
the same WSL2 VM.

| Status | Item |
|---|---|
| **Implemented** | ProcessEventCollector, CN_PROC protocol layer, identity registry, poller de-duplication, configuration, runtime wiring |
| **Unit-tested** | 53 deterministic tests on synthetic and recorded payloads with a fake `/proc` tree, plus 2 live-kernel tests |
| **Integration-tested (WSL2)** | Real subscription; namespace self-test → UNAVAILABLE; runtime fallback to polling; nothing published |
| **Controlled experiment (WSL2)** | Kernel capture vs enrichment vs polling by lifetime (harness-correlated own children; not the production path) |
| **Native Linux verified** | **NO: NOT TESTED** |
| **Benchmark verified (hybrid vs polling)** | **NO: NOT TESTED** (requires native Linux) |

**Short-lived process detection is not yet validated end to end.**

---

## 1. Architecture

```
kernel ──CN_PROC netlink──> ConnectorSocket (proc_connector.py)
                               │  listener thread: recv(0.2 s) → decode() (validated) → ingest()
                               v
                     ProcessEventCollector (process_events.py)
                       • per-datagram ordering by kernel timestamp
                       • immediate /proc enrichment via ProcessCollector.inspect()   (Phase 3A code)
                       • fork/exec/exit state machine, (pid, starttime) identity
                       • bounded output queue, loss flag
                               │  poll() (runtime thread): fork-grace promotion, registry claims
                               v
     RawObservation("proc.exec" / "proc.exit")  ──>  Normalizer (unchanged translators)  ──>  USEF  ──>  Context Graph
                               ^                                                                       ──> Detection ──> Incidents
     ProcessCollector (/proc polling, registered after) ── claims via the same ProcessIdentityRegistry ──┘
```

* **Separate collector**, `name="process_events"`, disabled by default (`collectors.process_events.enabled: false`).
* `build_collectors` registers it **before** the poller and injects one `ProcessIdentityRegistry` into both. There is
  no module-level state.
* **No schema change.** Same observation kinds and data keys, and the same `EventType`s:
  * `proc.exec` → `PROCESS_CREATED` (or an exec transition);
  * `proc.exit` → `PROCESS_EXITED`.
* The normalizer metadata whitelist additionally passes `source`, `enrichment`, `identity`, `exit_code`, `exit_signal`
  and `kernel_timestamp_ns`. These are absent for polling observations, so existing consumers are unaffected.
* The poller is unchanged when no registry is given, which is the default. It remains the only source of `priv.*`
  observations.

## 2. PID namespaces

* **Global vs local PIDs.** CN_PROC reports PIDs of the kernel's **initial** PID namespace. Sentinel reads `/proc` of
  **its own** namespace. On a native host where Sentinel runs in the initial namespace the two coincide. In a WSL2
  distribution or a container they differ, and from inside there is no reliable mapping: `NSpid` shows only the local
  level (Phase 3B, E12).
* **Self-test (at start).**
  1. Subscribe.
  2. Spawn `/bin/sh -c 'exit 37'`.
  3. Require a FORK whose parent tgid is `os.getpid()` and whose child tgid is the child's local PID, **and** an
     EXIT of that PID with status 37.
  4. Anything else is UNAVAILABLE, with the reason, the socket closed and nothing published.
* **No mapping is guessed.**
* **WSL2 result (VERIFIED, live):**
  * `status: unavailable`, self-test 2.0 s.
  * Reason: "PID namespace mismatch: 2 connector events received but none for the self-test child (local pid 710,
    parent 704); connector PIDs belong to another PID namespace (e.g. WSL2 distribution or container). Polling remains
    active."
  * `poll()` returned `[]`.
* **Runtime fallback (tested).** With the event collector unavailable, `SentinelRuntime.run_once()` continues to
  publish poller events.

| Environment | Expected self-test result | Verified |
|---|---|---|
| WSL2 distribution | UNAVAILABLE (mismatch) | **Yes** (live) |
| Container with its own PID namespace | UNAVAILABLE (mismatch) | No (inferred: same mechanism) |
| Native host, Sentinel in the initial PID namespace | RUNNING | **No: NOT TESTED** |
| Kernel requiring CAP_NET_ADMIN for subscription | UNAVAILABLE ("cannot subscribe… EPERM") | Unit-tested only |

## 3. Event semantics, enrichment and identity

| Event | Behaviour |
|---|---|
| FORK (thread clone, `child_pid != child_tgid`) | Ignored and counted |
| FORK (process) | Enrich the child **immediately** (its stat still shows the parent's image) and create a pending track. **No event yet:** a fork is not proof of an exec. |
| EXEC of a pending child | Enrich and emit `PROCESS_CREATED` with the **new** image (`enrichment=complete`). If `/proc` is gone, emit a creation with name and exe set to None and `enrichment=exec_unavailable`, keeping the fork-time identity. The parent's image is **never** reported as the exec'd program. |
| EXEC of a reported process | Exec transition (`exec_transition=True`, `previous_name`) |
| EXEC of an unknown tgid | If its starttime predates the subscription it is a pre-existing process, so an exec transition with `previous_name=None`; otherwise (FORK lost) a creation |
| Child that never execs | Reported as `fork_only` (it genuinely runs the parent's image) after `fork_grace_seconds` (0.25 s), or at its exit |
| EXIT | `PROCESS_EXITED` with `exit_code` or the terminating `exit_signal`. If the identity is still unknown, the zombie's stat is re-read at exit. |
| FORK arriving after the EXIT of the same tgid (older timestamp) | Not turned into a process (`late_fork_after_exit`) |
| Duplicate FORK (same identity) | Ignored (`duplicate_kernel_events`) |
| EXEC with a different starttime than the track | Stale track replaced: the EXIT of an earlier PID holder was lost, so the new process gets a new identity |

* **Identity** is `(pid, starttime)` from `/proc/<pid>/stat`. When unavailable: `starttime=None` and
  `identity="pid_only"`.
* **Parent attribution** reuses the Phase 3A rule: a parent younger than the child is rejected.
* **Ordering.** Events within a datagram are sorted by kernel timestamp (CLOCK_MONOTONIC); events without a timestamp
  are counted as `invalid_timestamp` and kept in arrival order. Cross-datagram reordering relies on the late-fork and
  stale-track rules above.

## 4. Enrichment results (controlled WSL2 experiment)

**Method.** `scripts/bench_process_events.py`.
* **Why a harness:** the production collector refuses to run in WSL2.
* **How it correlates:** the harness subscribes directly and correlates **only its own children**. It learns its
  global tgid from an exit-code-37 probe, then spawns children strictly one at a time.
* **Enrichment** uses the collector's own code (`ProcessCollector.inspect`) at EXEC receipt.
* **Children:** the compiled C sleeper (`comm snb_proc`).
* **Polling baseline:** a concurrent `ProcessCollector` at 0.5 s, the runtime default.
* **Two modes:**
  * Mode A keeps the child unreaped (`waitid WNOWAIT`) to read ground-truth starttime. This **biases enrichment
    upwards**, because a zombie's stat stays readable.
  * Mode B reaps immediately (realistic). Identity cannot be checked against ground truth in mode B.

**Mode B: immediate reap (realistic).**
`benchmark-results/reference-2026-11-24-phase3c-enrichment-wsl2-reap-immediately-v2/`

| Lifetime | n | FORK | EXEC | EXIT | Enrichment OK | Name correct | Exe correct | Parent correct | Polling captured | EXEC delivery p95 | Enrichment done after exec (p50) |
|---|---|---|---|---|---|---|---|---|---|---|---|
| ~1 ms | 200 | 1.000 | 1.000 | 1.000 | **0.995** | 0.995 | **0.815** | 0.995 | **0.000** | 234 µs | 332 µs |
| 5 ms | 200 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.040 | 285 µs | 462 µs |
| 10 ms | 200 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.045 | 270 µs | 458 µs |
| 50 ms | 100 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.150 | 254 µs | 526 µs |
| 100 ms | 50 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 0.240 | 247 µs | 505 µs |
| 500 ms | 20 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 510 µs | 669 µs |
| long (2 s) | 10 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 1.000 | 950 µs | 331 µs |

**Mode A: unreaped (identity verified against ground truth).**
`benchmark-results/reference-2026-11-24-phase3c-enrichment-wsl2/`
* Enrichment 1.000 at all lifetimes.
* **Identity correct 1.000 at all lifetimes; 0 wrong identities; 0 wrong names.**
* Exe 0.770 at ~1 ms. Some enrichments happened after exit, from the zombie, whose exe link is unreadable.
* Polling 0.035 / 0.040 / 0.065 / 0.160 / 0.260 / 1.000 / 1.000.

**Superseded run.** `…-reap-immediately/` is the first mode-B run; its `wrong_identity` field is a metric artefact
(ground truth unavailable in that mode, compared against None). It was fixed in the script and rerun as `-v2`. The
original is kept unmodified.

**Interpretation.**
* A kernel event is not an enriched observation: they are reported separately above.
* On an idle 16-CPU host, enrichment completed about 0.3–0.7 ms after exec, which beat even ~1 ms processes 99.5% of
  the time for name and identity, and 81.5% of the time for exe.
* Under load, or for sub-millisecond processes, the failure share will grow. Those cases are reported as
  `exec_unavailable` or `unavailable`, never guessed.
* ENOBUFS: 0 in all runs.
* **Caveats:**
  * WSL2 only;
  * strictly sequential spawning, so no churn;
  * correlation by harness, not by the production self-test path;
  * one host.

## 5. De-duplication and recovery (tested)

**De-duplication** (`ProcessIdentityRegistry`):

| Rule | Test |
|---|---|
| Event first: the poller's later create and exit are suppressed (counted per source) | `test_event_first_then_poller_suppressed_create_and_exit` |
| Poller first: the event's later facts are suppressed | `test_poller_first_then_event_suppressed` |
| An exec transition seen by both is emitted once | `test_exec_transition_deduplicated_across_sources` |
| An unenriched event (`starttime=None`) followed by a poll of the same pid within 5 s is treated as the same process; the window expires, so PID reuse is not suppressed | `test_unenriched_event_and_later_poll_of_same_pid_not_duplicated`, `test_unenriched_match_expires_so_pid_reuse_is_not_suppressed` |
| A different starttime is never suppressed | `test_registry_never_suppresses_different_starttime`, `test_pid_reuse_gives_two_identities` |
| Bounded registry: TTL 600 s, 100,000 entries, evictions counted | `test_registry_ttl_and_eviction_bounds` |

**Loss, reconnect and shutdown:**

| Behaviour | Test |
|---|---|
| ENOBUFS: `loss_events` counted, DEGRADED with a warning, `reconciliations`++; back to RUNNING after `recovery_seconds` without loss | `test_enobufs_marks_degraded_and_recovers_after_quiet_period` |
| Socket failure: close, back off, reopen (`reconnects`); the gap is flagged as loss | `test_socket_failure_reconnects_and_flags_gap` |
| Internal queue full: drops counted as loss | `test_bounded_queue_drops_are_counted_as_loss` |
| Unexpected exception in processing: the listener keeps running (`listener_errors`, `last_error`) | `test_listener_survives_unexpected_errors` |
| Clean stop joins the thread and closes the socket | `test_clean_shutdown_joins_thread_and_closes_socket` |

**Reconciliation.** The poller runs in the same runtime cycle after the event collector and re-diffs `/proc`, so
running processes missed during a gap are emitted by it. Processes that lived only inside a gap are not recoverable
and are not fabricated.

## 6. Configuration

```yaml
collectors:
  process_events:
    enabled: false                 # enable only on hosts where the namespace self-test passes
    receive_buffer_bytes: null     # SO_RCVBUF (>= 4096); null = kernel default (212,992 B observed)
    max_queue: 50000
    fork_grace_seconds: 0.25
    recovery_seconds: 2.0
    self_test_timeout_seconds: 2.0
    performance_instrumentation: false   # Phase 3D.5: detailed timing histograms (diagnostics "perf"); off -> "unavailable"
```

**Diagnostics** (`health.to_dict()["diagnostics"]`):
* namespace compatibility and reason;
* connected, rcvbuf;
* events, fork, exec, exit, threads ignored;
* decode problems by reason;
* enrichment successes, and failures by phase and reason;
* emitted, duplicates suppressed, duplicate, late and stale kernel events;
* loss events, queue drops, reconnect attempts and reconnects, reconciliations;
* listener errors, tracked processes, last error.

No command lines or paths are exposed in diagnostics.

## 7. Tests

* **New: `tests/test_process_events.py`, 55 tests (54 passed, 1 skipped).**
  * The skipped test is `test_live_end_to_end_short_lived_capture_native_only`, which runs only where the self-test
    passes. **NOT TESTED** in WSL2.
* **Full suite: 340 passed, 1 skipped, 0 failed** (previous baseline 286).
  * The Phase 3A reliability tests (37) and the collector, context and pipeline tests all pass unchanged.
* **Live (WSL2):**
  * real subscription and self-test → UNAVAILABLE;
  * nothing published during real process activity.

## 8. Performance

* **Measured** (WSL2, controlled experiment): EXEC delivery latency p95 234–950 µs; enrichment completed 0.33–0.67 ms
  (p50) after exec; ENOBUFS 0.
* **From Phase 3B:** decoding costs about 8 µs per event in Python.
* **NOT TESTED:**
  * the hybrid vs polling-only vs CN_PROC-only CPU and memory comparison under churn;
  * end-to-end processing latency;
  * reconciliation overhead.

  All need native Linux, where the production path can run. WSL2 harness numbers are **not** evidence of production
  integration performance.

## 9. Limitations

1. **Native Linux validation outstanding:** self-test success, end-to-end capture, enrichment under churn, CPU/RSS
   overhead and two-kernel coverage.
2. **WSL2 and containers cannot use the collector** (by design), so short-lived processes remain invisible there.
3. **Enrichment is a race.** Sub-millisecond processes and loaded hosts produce partial observations. Exe-based rules
   (SEN-006) cannot fire on `exe=None`; name-based rules (SEN-003) need `process_name`.
4. **Loss magnitude is unknown.** ENOBUFS gives no count, so processes inside a gap are lost.
5. **No privilege observations** from the event source (`priv.*` still come from polling; short-lived setuid processes
   remain unseen).
6. **Clock domains.** Kernel timestamps (monotonic) are used only for ordering, never converted to a starttime.
7. **Unprivileged subscription** is verified only on 6.6.87.2; older kernels may need CAP_NET_ADMIN, which shows up as
   UNAVAILABLE.
8. **Self-test cost.** It takes up to 2 s at start-up when it fails.

## 10. Remaining validation (exact steps)

On a native Linux VM (kernel ≥ 6.6 plus one older LTS kernel), as an ordinary user and, if authorised, as root:

1. `bash scripts/wsl-test.sh -q -rs` (or `pytest -q -rs`). `test_live_end_to_end_short_lived_capture_native_only`
   must **run and pass** (not skip).
2. Set `collectors.process_events.enabled: true`, start Sentinel, and confirm the collector status is `running` with
   `namespace_compatible: true`.
3. `python scripts/bench_process_events.py --reap-immediately --out benchmark-results/<new-dir>`, plus a variant with
   concurrent spawners for churn.
4. Paired hybrid vs polling-only benchmark (Phase 2F harness pattern, new results directory): recall by lifetime,
   enrichment, duplicates, CPU, RSS, loss behaviour with a small `receive_buffer_bytes`.
5. Context Graph and detection: SEN-003/SEN-006 scenarios using short-lived shells and `/tmp` binaries.
