"""Event-driven process collector (Linux proc connector, CN_PROC).

Observes fork/exec/exit as the kernel reports them, so processes that live for a few milliseconds are not missed
the way they are by /proc polling. It does NOT replace the polling ProcessCollector: the poller stays enabled for
privilege observations, reconciliation after event loss and fallback, and both share a ProcessIdentityRegistry so
each lifecycle fact is emitted once.

Correctness rules (Phase 3C):

* **Namespace self-test before use.** CN_PROC reports PIDs of the kernel's initial PID namespace. At start the
  collector spawns ``/bin/sh -c 'exit 37'`` and requires a FORK from this process to that child's local PID *and*
  an EXIT of that PID with status 37. Otherwise it reports UNAVAILABLE ("PID namespace mismatch") and publishes
  nothing (e.g. WSL2 distributions, containers). No PID mapping is ever guessed.
* **Enrich immediately, never invent.** Each event is enriched from /proc in the listener thread as soon as it is
  received (stat/status/cmdline/exe via the Phase 3A ``inspect``). Identity is ``(pid, starttime)`` from
  /proc/<pid>/stat. When the process is already gone, fields are None and ``metadata.enrichment`` says so; a
  pre-exec fork snapshot (the parent's image) is never reported as the name of the exec'd program.
* **Semantics.** FORK records a pending child (thread clones ignored). EXEC of a pending child emits
  PROCESS_CREATED with the new image; EXEC of an already-reported process emits an exec transition. A child that
  never execs is reported (fork-only, parent's image) after ``fork_grace_s`` or at its exit. EXIT emits
  PROCESS_EXITED (with exit code / terminating signal). A FORK that arrives after the EXIT of the same tgid is not
  turned into a process.
* **Loss.** ENOBUFS, a full internal queue or a socket failure marks the collector DEGRADED, is counted, and
  relies on the poller (same runtime cycle) to reconcile still-running processes. Processes that lived only
  inside a loss gap are unrecoverable and are not fabricated. The status returns to RUNNING after
  ``recovery_s`` without further loss.
"""
from __future__ import annotations

import errno
import os
import subprocess
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from .base import Collector, CollectorHealth, CollectorStatus, RawObservation
from .proc_connector import (AckEvent, ConnectorOverflow, ConnectorSocket, ExecEvent, ExitEvent, ForkEvent,
                             SequenceTracker, decode, decode_ex, read_netlink_socket_stats, supported_platform)
from .process import (FIELD_PRESENT, IDENTITY_OUTCOMES, METADATA_FIELDS, OK, VANISHED, InspectResult, ProcessCollector,
                      ProcInfo)
from .process_identity import ProcessIdentityRegistry
from .perf_stats import DurationHist, Gauge, now_ns

SOURCE = "cn_proc"
SELF_TEST_EXIT = 37
STAGES = ("fork", "exec", "exit")
EMITTED_KINDS = {"create": "create", "exec": "exec_transition", "exit": "exit"}
AVAILABILITY = ("complete", "partial", "unavailable")
LIFECYCLE_KEYS = (
    "exit_image_unknown",        # emitted EXIT whose current image is unknown (EXEC observed, enrichment failed)
    "transition_image_unknown",  # emitted creation/transition after an EXEC whose new image could not be enriched
    "fork_only",                 # emitted FORK-derived creation with no EXEC notification observed
    "fork_only_loss_reported",   # ... of which event loss was reported during the process's tracked lifetime
    # Phase 3D.6 (additive): lifecycle-continuity qualifications of emitted observations
    "transport_gap_during_lifetime",  # a transport continuity boundary occurred while the process was tracked
    "fork_unobserved",           # no FORK notification was observed for this process (creation not observed)
)
ATTRIBUTION_KEYS = (
    # Counts of kernel notifications / observed identities NOT attributed. The checks below are EXCLUSION evidence:
    # an incompatible observation is rejected; a compatible one is accepted but is NOT verified attribution.
    "exec_mismatch_ambiguous",   # EXEC withheld (no observation emitted): the PID is now held by an instance other
                                 # than the tracked one; delayed EXEC of the old process and EXEC of a new process
                                 # whose FORK was missed are indistinguishable (loss reporting is not proof of
                                 # completeness), so the notification's subject cannot be established
    "fork_parent_mismatch",      # FORK child read whose stat ppid differs from the event's parent tgid: rejected
    "exit_not_zombie",           # untracked/identity-less EXIT whose read is not a zombie: rejected
    "exit_before_tracked_fork",  # Phase 3D.6F: EXIT older than the FORK of the tracked holder: earlier holder's,
                                 # withheld (must not remove or describe the newer process)
    "fork_before_tracked_identity", "exec_before_tracked_identity", "exit_before_tracked_identity",
    "fork_timestamp_predates_pid_holder", "exec_timestamp_predates_pid_holder",
    "exit_timestamp_predates_pid_holder",
    "invalid_event_timestamp",    # unusable kernel time cannot order a notification for a reused PID
    "fork_after_reconciliation_ambiguous", "exec_after_reconciliation_ambiguous",
    "exit_after_reconciliation_ambiguous",
)


def attempt_availability(info: ProcInfo | None, fields: dict[str, str]) -> str:
    """Phase 3D.4A metadata contract for ONE enrichment attempt.

    complete    : a usable ProcInfo AND every field in METADATA_FIELDS present (available, or a legitimately empty
                  cmdline); a successful read with exe or cmdline unavailable is NOT complete.
    partial     : a usable ProcInfo (identity = pid + starttime known) with at least one field missing.
    unavailable : no usable ProcInfo (nothing from this attempt can be emitted).
    Values are judged by read outcome, never by truthiness (uid 0 and ppid 0 are valid)."""
    if info is None:
        return "unavailable"
    return "complete" if all(fields.get(k) in FIELD_PRESENT for k in METADATA_FIELDS) else "partial"


def observation_availability(info: ProcInfo | None, fields: dict[str, str] | None, starttime: int | None) -> str:
    """The same contract applied to the metadata actually placed in an observation: complete / partial (at least
    the identity, possibly identity only) / unavailable (no starttime)."""
    if info is None:
        return "partial" if starttime is not None else "unavailable"
    return attempt_availability(info, fields or {})


class ProcessEventHealth(CollectorHealth):
    diagnostics: Callable[[], dict] | None = None

    def to_dict(self) -> dict[str, Any]:
        d = super().to_dict()
        if self.diagnostics is not None:
            d["diagnostics"] = self.diagnostics()
        return d


@dataclass
class _Track:
    tgid: int
    starttime: int | None
    fork_info: ProcInfo | None        # snapshot taken at FORK (still the parent's image)
    info: ProcInfo | None             # latest enrichment (post-exec when exec seen)
    received_at: float                # local monotonic time of the first event
    kernel_ts: int | None
    created: bool = False
    execs: int = 0
    fork_fields: dict | None = None   # field outcomes of the attempt that produced fork_info (diagnostics only)
    info_fields: dict | None = None   # field outcomes of the attempt that produced info (diagnostics only)
    # Phase 3D.4C. ``info`` is the LAST SUCCESSFULLY OBSERVED image snapshot (fork_info until an EXEC is enriched).
    # image_known: whether that snapshot is still believed to describe the current image; an accepted EXEC whose
    # enrichment fails clears it (the snapshots are kept as history, never emitted as current).
    image_known: bool = True
    fork_parent_tgid: int | None = None  # parent tgid reported by the FORK notification (historical relation)
    dgram: int = 0                    # Phase 3D.5 B2: sequence number of the datagram whose FORK created the track
                                      # (the fork-grace scan skips tracks of the datagram still being handled)
    loss_epoch: int = 0               # Counters.loss_events at track creation: lets a fork_only observation say that
                                      # loss was reported during the lifetime (uncertainty only; not used for attribution)
    # Phase 3D.6D (see docs/PHASE3D6_RECONCILIATION_AND_IDENTITY_CONTRACT.md). Generation-based: a loss boundary
    # only advances the collector's transport epoch (O(1)); a track is AFFECTED when verified_epoch < that epoch.
    transport_epoch: int = 0          # transport epoch when the track was created (directly observed from then on)
    verified_epoch: int = 0           # latest epoch at which the track's current state is known consistent
    version: int = 0                  # bumped on every mutation by a notification (reconciliation revalidation)
    fork_observed: bool = True        # False: created from EXEC/EXIT without an observed FORK
    verify_attempts: int = 0          # unreadable verification attempts for the current boundary (bounded)
    unresolved_epoch: int = -1        # boundary for which verification was abandoned (retry budget exhausted)
    history_incomplete: bool = False  # a boundary occurred during the tracked lifetime (never cleared)
    last_event_ts: int | None = None  # ordering watermark for delayed/out-of-order lifecycle notifications
    identity_ambiguous: bool = False  # PID was retired across a gap; procfs cannot identify late lifecycle facts

    def __post_init__(self) -> None:
        if self.last_event_ts is None:
            self.last_event_ts = self.kernel_ts


@dataclass
class _Pending:
    claim: tuple
    obs: RawObservation
    availability: str = "unavailable"  # observation_availability() of the emitted metadata
    historical: bool = False           # metadata from an earlier enrichment attempt than this emission's event
    tags: tuple = ()                   # LIFECYCLE_KEYS counted if (and only if) the observation is emitted
    t_queued_ns: int | None = None     # Phase 3D.5B: monotonic time the observation entered the output queue
    session: int = 0                   # Phase 3D.5 B2: collector session (start) that produced the observation
    continuity_generation: int | None = None  # registry boundary generation at observation construction/enqueue
    allow_pid_match: bool = True                 # false for a fact whose process identity is ambiguous


PERF_ARCHITECTURE = "3d5-split-queue-lock"   # lock layout measured by this build (see perf_snapshot)
STOP_JOIN_TIMEOUT_S = 2.0   # default bounded wait for the listener in stop(); unchanged from Phase 3C
# Phase 3D.6B loss-indication categories (loss_events == sum of these; see docs/PHASE3D6_LOSS_AND_RECOVERY_...).
# transport_enobufs: kernel reported receive-buffer overrun (count of LOST NOTIFICATIONS UNKNOWN);
# transport_truncation: a datagram was cut (MSG_TRUNC); socket_failure: other receive error, socket reopened;
# queue_overflow: one known dropped observation each (== queue_dropped).
LOSS_CATEGORIES = ("transport_enobufs", "transport_truncation", "socket_failure", "queue_overflow")
SOCKET_STATS_MIN_INTERVAL_S = 5.0   # on-demand /proc/net/netlink read at most this often (never on the hot path)
TRANSPORT_BOUNDARY = frozenset({"transport_enobufs", "transport_truncation", "socket_failure"})
RECONCILE_BATCH = 32                # tracks verified per poll at most (bounded work on the poll thread)
RECONCILE_MAX_ATTEMPTS = 3          # unreadable verifications per track per boundary before it is left unresolved
RECON_LOCK_TIMEOUT_S = 0.05         # bounded wait for the state lock per reconciliation step (never unbounded)
RECON_KEYS = ("boundaries_started", "boundaries_completed", "passes", "passes_deferred", "inspected",
              "verified_present", "verified_zombie", "retired_absent", "retired_pid_reused",
              "retired_identity_unverifiable", "verification_unavailable", "unresolved_exhausted",
              "stale_results_rejected", "superseded", "late_exit_for_earlier_identity",
              "boundaries_invalidated", "boundaries_completed_with_unresolved")
GRACE_MAX_DEFERRALS = 4   # poll() skips the fork-grace scan at most this many consecutive times while the listener
                          # holds the state lock; the next poll then waits for it (bounded delay, no starvation)
PERF_LISTENER_HISTS = (
    # written ONLY by the thread that calls ingest() (the listener thread in production)
    "recv_call",                    # sock.recv() duration: INCLUDES idle blocking (select timeout 0.2 s); not latency
    "decode",                       # datagram decode
    "ingest_lock_wait", "ingest_lock_hold",
    "receipt_to_processing_start",  # recv return -> start of _handle() for each notification (userspace only)
    "handle_fork", "handle_exec", "handle_exit",   # _handle() duration per notification kind (incl. enrichment)
    "procfs_child",                 # ProcessCollector.inspect_identity() (child identity + metadata retrieval)
    "parent_lookup_listener",       # ProcessCollector.inspect_stat() of the parent, from the listener
    "receipt_to_queued",            # recv return -> observation appended to the output queue
)
PERF_POLL_HISTS = (
    # written ONLY by the thread that calls poll() (the runtime / harness thread)
    "poll_lock_wait", "poll_lock_hold",           # state lock (_lock), fork-grace scan only
    "poll_queue_lock_wait", "poll_queue_lock_hold",   # queue lock (_qlock), output-queue drain
    "parent_lookup_poll",           # parent lookups for fork-only grace emissions made inside poll()
    "queue_residence",              # observation queued -> removed from the queue by poll()
    "poll_total",                   # whole _poll() duration
    "reconciliation_lock_wait",    # every bounded state-lock attempt made by reconciliation
    "reconciliation_lock_hold",    # every reconciliation state-lock critical section
    "reconciliation_worklist_build",  # affected-track snapshot under the state lock
    "reconciliation_stat_inspection", # descriptor-bound proc stat read outside locks
    "reconciliation_result_application", # revalidated result update under the state lock
    "grace_scan",                   # fork-grace scan + TTL prune duration (state lock held)
    "grace_deferral_span",          # first deferred scan -> next successful scan (only after >= 1 deferral)
)


class _Perf:
    """Phase 3D.5B bounded instrumentation (see perf_stats). Fixed set of histograms and counters: O(1) memory."""

    def __init__(self) -> None:
        self.h = {k: DurationHist() for k in PERF_LISTENER_HISTS + PERF_POLL_HISTS}
        self.queue_depth = Gauge()   # mutated only while the queue's lock is held (see _queue / _poll)
        self.queue_inserted = 0      # same lock as queue_depth
        self.queue_removed = 0       # same lock as queue_depth
        self.first_processing_ns: int | None = None   # listener-owned
        self.last_processing_ns: int | None = None    # listener-owned
        self.grace_scans_deferred = 0                 # poll-owned
        self.grace_forced_acquisitions = 0            # poll-owned: blocking acquisitions after GRACE_MAX_DEFERRALS
        self.grace_first_deferral_ns: int | None = None   # poll-owned
        self.filtered_handled = 0                     # listener-owned: thread clones / thread exits handled
        self.stop: dict | None = None


@dataclass
class Counters:
    datagrams: int = 0
    events: int = 0
    fork: int = 0
    exec: int = 0
    exit: int = 0
    threads_ignored: int = 0
    acks: int = 0
    decode_problems: dict = field(default_factory=dict)
    enrichment_ok: int = 0
    enrichment_failed: dict = field(default_factory=dict)
    emitted: dict = field(default_factory=dict)
    duplicates_suppressed: int = 0
    duplicate_kernel_events: int = 0
    late_fork_after_exit: int = 0
    stale_track_replaced: int = 0
    loss_events: int = 0
    queue_dropped: int = 0
    # Phase 3D.6B (additive): loss_events broken down by cause. Owner: _lock (queue_overflow also under _qlock).
    loss_indications: dict = field(default_factory=lambda: dict.fromkeys(LOSS_CATEGORIES, 0))
    # Phase 3D.6C (additive, always collected): exact queue accounting under _qlock. Invariant:
    # queue_enqueued == queue_removed + current depth (drops are never enqueued).
    queue_enqueued: int = 0
    queue_removed: int = 0
    queue_high_water: int = 0
    loss_reports_coalesced: int = 0   # _qlock: a pending loss report replaced before poll() delivered it
    loss_reports_delivered: int = 0   # poll thread: loss reports delivered (each degrades health once)
    # Phase 3D.6 Batch 2: fate of DRAINED observations (poll thread). removed (== drained) is unchanged; drained =
    # delivered + suppressed_duplicate + discarded_stale_session (+ in-flight / failed after drain, see diagnostics).
    queue_delivered: int = 0
    queue_suppressed_duplicate: int = 0
    queue_discarded_stale_session: int = 0
    queue_claim_failed: int = 0
    reconnect_attempts: int = 0
    reconnects: int = 0
    reconciliations: int = 0
    tracks_pruned: int = 0
    listener_errors: int = 0
    # Phase 3D.4A (additive). Retrieval attempts, by lifecycle stage:
    enrichment_attempts: dict = field(default_factory=lambda: {s: dict.fromkeys(("total",) + AVAILABILITY, 0)
                                                               for s in STAGES})
    # stage -> field -> outcome -> count (bounded: 3 stages x 6 fields x 10 outcomes)
    enrichment_fields: dict = field(default_factory=lambda: {s: {f: {} for f in METADATA_FIELDS} for s in STAGES})
    # Phase 3D.4B: identity classification of each attempt (exactly one per attempt; sums to attempts total) and the
    # number of attempts whose metadata was discarded but whose bound starttime was retained as identity
    enrichment_identity: dict = field(default_factory=lambda: {s: dict.fromkeys(IDENTITY_OUTCOMES, 0)
                                                               for s in STAGES})
    # attempts whose metadata snapshot was discarded but whose stat identity was acquired (retrieval level only:
    # whether that identity is then used is decided by the attribution checks below)
    identity_without_metadata: dict = field(default_factory=lambda: dict.fromkeys(STAGES, 0))
    # Phase 3D.4B audit: observed identities NOT attributed to the triggering event (bounded fixed keys)
    attribution: dict = field(default_factory=lambda: dict.fromkeys(ATTRIBUTION_KEYS, 0))
    # Phase 3D.4C: emitted observations (after de-duplication) carrying a lifecycle qualification
    lifecycle: dict = field(default_factory=lambda: dict.fromkeys(LIFECYCLE_KEYS, 0))
    # Phase 3D.4E: parent-name lookups (stat-only, separate from child enrichment attempts). Invariant:
    # attempted = name_available + excluded_younger + unavailable. Counted per lookup, i.e. per queued observation
    # (including ones later suppressed by the registry).
    parent_lookup: dict = field(default_factory=lambda: dict.fromkeys(
        ("attempted", "name_available", "excluded_younger", "unavailable"), 0))
    # emitted observations (after registry de-duplication), by kind
    emitted_observations: dict = field(default_factory=lambda: {
        k: dict.fromkeys(("total",) + AVAILABILITY + ("historical",), 0) for k in EMITTED_KINDS.values()})


class ProcessEventCollector(Collector):
    name = "process_events"

    def __init__(self, proc_root: str | Path = "/proc", registry: ProcessIdentityRegistry | None = None,
                 rcvbuf: int | None = None, max_queue: int = 50_000, fork_grace_s: float = 0.25,
                 recovery_s: float = 2.0, self_test_timeout_s: float = 2.0, track_ttl_s: float = 300.0,
                 max_tracks: int = 100_000,
                 socket_factory: Callable[[], Any] | None = None,
                 spawn_probe: Callable[[], subprocess.Popen] | None = None,
                 clock: Callable[[], float] = time.monotonic, instrument: bool = True,
                 stop_join_timeout_s: float = STOP_JOIN_TIMEOUT_S, reconcile_batch: int = RECONCILE_BATCH,
                 reconcile_max_attempts: int = RECONCILE_MAX_ATTEMPTS) -> None:
        super().__init__()
        self.health = ProcessEventHealth(self.name)
        self.health.diagnostics = self.diagnostics
        self.proc = ProcessCollector(proc_root, emit_baseline=False)  # reused for inspect()/_data() only
        self.registry = registry
        # The event's continuity provenance is captured when its datagram enters ingest(), before decode or lock
        # contention.  A boundary racing with decoding must not reclassify an older notification as post-boundary.
        self._ingest_provenance = threading.local()
        self.rcvbuf = rcvbuf
        self.max_queue = max_queue
        self.fork_grace_s = fork_grace_s
        self.recovery_s = recovery_s
        self.self_test_timeout_s = self_test_timeout_s
        self.track_ttl_s = track_ttl_s
        self.max_tracks = max_tracks
        self._injected = socket_factory is not None
        self._socket_factory = socket_factory or (lambda: ConnectorSocket(self.rcvbuf))
        self._spawn_probe = spawn_probe or (lambda: subprocess.Popen(["/bin/sh", "-c", f"exit {SELF_TEST_EXIT}"],
                                                                     stdin=subprocess.DEVNULL))
        self.clock = clock
        self.c = Counters()
        self.namespace_compatible: bool | None = None
        self.namespace_reason = "not tested"
        self.last_error: str | None = None
        self._sock: Any = None
        self._lock = threading.Lock()
        # Phase 3D.5C lock layout. _lock = STATE lock: _tracks, _recent_exit, the lifecycle Counters and
        # loss_events; held per NOTIFICATION (not per datagram) and still across that notification's /proc I/O, so
        # enrichment results are applied to the state they were read against (no stale-result window).
        # _qlock = QUEUE lock: guards ONLY the output queue _out, _loss_pending and the queue perf counters; held for
        # an append or a swap, never across I/O. poll() drains under _qlock alone, so delivering already-queued
        # observations never waits for an in-flight enrichment.
        # Diagnostics lock (Phase 3D.4A audit): guards ONLY the metadata-diagnostic counters below plus the legacy
        # enrichment_ok / enrichment_failed / emitted, so a snapshot is internally consistent. Held for a few
        # increments or one copy, never across I/O.
        # Acquisition order (never reversed): _lock -> _qlock, and _lock -> _diag_lock. _qlock and _diag_lock are
        # never held together; nothing acquires _lock while holding _qlock or _diag_lock. poll() and diagnostics()
        # take _diag_lock alone; poll() takes _lock only for the fork-grace scan (non-blocking, see
        # GRACE_MAX_DEFERRALS) and _qlock alone for the drain.
        self._qlock = threading.Lock()
        # Status lock (acceptance gate): every health.status check-then-write in this collector (start, stop, warn,
        # loss degradation, recovery) is done under this reentrant LEAF lock, so a poll racing stop() (possible when
        # the runtime's loop join times out) cannot overwrite STOPPED. Nothing else is acquired while holding it.
        self._status_lock = threading.RLock()
        self._grace_deferrals = 0                 # poll-thread-owned
        self._diag_lock = threading.Lock()
        self._tracks: dict[int, _Track] = {}
        self._retired_gap_pids: set[int] = set()  # bounded by max_tracks
        self._retired_gap_pid_overflow = False    # fail closed if the ambiguity set reaches its bound
        self._recent_exit: dict[int, int | None] = {}
        self._out: deque[_Pending] = deque()
        self._loss_pending: str | None = None
        self._last_loss: float | None = None
        self._stop_evt = threading.Event()
        self._thread: threading.Thread | None = None
        self._sub_ticks: int | None = None
        # Phase 3D.5B: bounded performance instrumentation (enabled by default; instrument=False -> "unavailable")
        self._perf: _Perf | None = _Perf() if instrument else None
        self._recv_return_ns: int | None = None   # set by the listener just before ingest()
        self._cur_receipt_ns: int | None = None   # receipt time of the datagram being handled (listener, under _lock)
        self._ctx = "listener"                    # "poll" while poll() runs grace emissions (under _lock)
        # Phase 3D.5 B2: datagram sequence (listener-owned) and the datagram currently being handled (written by the
        # listener under _lock at datagram start, cleared after its last notification; read by the grace scan under
        # _lock). A FORK of the in-flight datagram is never reported fork-only before its datagram completes.
        self._dgram_seq = 0
        self._inflight_dgram: int | None = None
        # Phase 3D.6: advisory per-CPU sequence tracking (listener, under _lock; reset per session), session baselines
        # for session-scoped loss figures, and the on-demand socket-statistics cache (diagnostics callers only).
        self._seq = SequenceTracker()
        self._proc_root = str(proc_root)
        self._sock_stats: tuple[tuple, float, dict] | None = None   # ((session, generation), time, sample)
        # Batch 2: socket generation (listener; bumped under _lock+_qlock when a socket is installed) and a LEAF lock
        # serialising /proc/net/netlink sampling (never held with any other lock; non-blocking acquisition).
        self._sock_gen = 0
        self._interrupted_receives = 0            # listener-owned (EINTR retries)
        self._sock_stats_lock = threading.Lock()
        # Batch 2 epochs (written under _lock AND _qlock, so readers under either lock see a stable value). They mark
        # continuity / delivery BOUNDARIES; their values are not counts of missing notifications.
        self._transport_epoch = 0
        self._delivery_epoch = 0
        self._socket_resubscription_boundaries = 0
        # session baseline, replaced atomically as one tuple under _lock+_qlock: (session, loss categories,
        # transport epoch, delivery epoch) at session start
        self._session_base = (0, dict.fromkeys(LOSS_CATEGORIES, 0), 0, 0)
        # Batch 2 bounded reconciliation (poll thread only)
        self.reconcile_batch = reconcile_batch
        self.reconcile_max_attempts = reconcile_max_attempts
        self._recon_target = 0
        self._recon_work: deque[int] = deque()
        self.recon = dict.fromkeys(RECON_KEYS, 0)
        self.recon["completed_epoch"] = 0
        self.recon["unresolved_at_completion"] = 0
        self.recon["completed_while_disconnected"] = 0
        self._recon_completed_connected: bool | None = None
        # Phase 3D.5 B2 lifecycle contract (see _start/_stop): one listener per session; a listener that outlives the
        # stop() join keeps ownership of its socket and blocks restart until it exits.
        self.stop_join_timeout_s = stop_join_timeout_s
        self._session = 0
        self._in_flight = False                   # listener-owned: inside ingest()
        self.shutdown: dict[str, Any] = {"stop_requests": 0, "last_stop": None, "late_completions_after_stop": 0,
                                         "restart_refused": 0, "stale_session_observations_discarded": 0,
                                         "previous_session_tracks_dropped": 0}

    # ------------------------------------------------------------------ availability / namespace self-test
    def availability(self) -> tuple[bool, str]:
        if self._listener_alive():
            self.shutdown["restart_refused"] += 1
            return False, ("restart refused: the previous listener is still running (incomplete shutdown); it keeps "
                           "its socket until it exits")
        ok, why = (True, "injected socket") if self._injected else supported_platform()
        if not ok:
            return False, why
        try:
            sock = self._socket_factory()
            sock.open()
        except OSError as exc:
            return False, f"cannot subscribe to proc connector: {errno.errorcode.get(exc.errno, exc.errno)} {exc}"
        ok, reason = self.namespace_self_test(sock)
        self.namespace_compatible, self.namespace_reason = ok, reason
        if not ok:
            sock.close()
            return False, reason
        self._sock = sock
        self._sub_ticks = self._boot_ticks_now()
        return True, f"proc connector subscribed; {reason}"

    def namespace_self_test(self, sock) -> tuple[bool, str]:
        """Spawn a known child and require matching FORK (parent = this process, child = its local PID) and EXIT
        (same PID, status 37). Any other outcome means connector PIDs cannot be used with this /proc."""
        me = os.getpid()
        try:
            child = self._spawn_probe()
        except OSError as exc:
            return False, f"self-test child could not be started: {exc}"
        seen_fork = seen_exit = False
        foreign_events = 0
        deadline = time.monotonic() + self.self_test_timeout_s  # real time: bounded even with an injected clock
        try:
            while time.monotonic() < deadline and not (seen_fork and seen_exit):
                try:
                    data = sock.recv(0.05)
                except ConnectorOverflow:
                    continue
                except OSError as exc:
                    return False, f"self-test receive failed: {exc}"
                if not data:
                    continue
                events, _ = decode(data)
                for ev in events:
                    if isinstance(ev, ForkEvent) and not ev.is_thread:
                        if ev.child_tgid == child.pid and ev.parent_tgid == me:
                            seen_fork = True
                        else:
                            foreign_events += 1
                    elif isinstance(ev, ExitEvent) and not ev.is_thread:
                        if ev.tgid == child.pid and ev.exit_code == SELF_TEST_EXIT:
                            seen_exit = True
                        else:
                            foreign_events += 1
        finally:
            try:
                child.wait(timeout=5)
            except (subprocess.TimeoutExpired, OSError):
                pass
        if seen_fork and seen_exit:
            return True, f"PID namespace compatible (self-test child pid {child.pid} matched FORK and EXIT)"
        if foreign_events:
            return False, (f"PID namespace mismatch: {foreign_events} connector events received but none for the "
                           f"self-test child (local pid {child.pid}, parent {me}); connector PIDs belong to another "
                           "PID namespace (e.g. WSL2 distribution or container). Polling remains active.")
        return False, "no proc connector events received during self-test"

    def _boot_ticks_now(self) -> int | None:
        try:
            up = float((self.proc.proc_root / "uptime").read_text().split()[0])
            return int(up * self.proc._clk_tck)
        except (OSError, ValueError, IndexError):
            return None

    # ------------------------------------------------------------------ lifecycle
    # Contract (Phase 3D.5 B2): each _start() opens a SESSION with its own stop event; the listener of a session
    # owns its socket and closes it when it exits. stop() waits at most stop_join_timeout_s. If the listener is still
    # running (e.g. inside a slow /proc read) stop() does NOT close the socket (no close under a live user; the
    # listener closes it on exit), reports the incomplete shutdown, and restart is refused until that listener has
    # exited. Observations queued by an earlier session are never delivered by a later one (discarded and counted).
    # Python threads are never killed; queued observations are not drained by stop().
    def start(self) -> None:
        ok, reason = self.availability()
        with self._status_lock:
            self.health.status = CollectorStatus.RUNNING if ok else CollectorStatus.UNAVAILABLE
            self.health.detail = reason
        if ok:
            self._start()

    def stop(self) -> None:
        with self._status_lock:
            if self.health.status != CollectorStatus.UNAVAILABLE:
                self.health.status = CollectorStatus.STOPPED
        self._stop()

    def warn(self, msg: str) -> None:
        with self._status_lock:
            super().warn(msg)

    def _listener_alive(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def _start(self) -> None:
        if self._listener_alive():
            self.shutdown["restart_refused"] += 1
            with self._status_lock:
                self.health.status = CollectorStatus.UNAVAILABLE
                self.health.detail = "restart refused: previous listener still running (incomplete shutdown)"
            return
        self._session += 1
        with self._lock:                          # Phase 3D.6: session-scoped baselines (one atomic tuple)
            with self._qlock:
                self._session_base = (self._session, dict(self.c.loss_indications), self._transport_epoch,
                                      self._delivery_epoch)
                self._seq.new_session()
            # tracks of an earlier session are dropped below: nothing remains to reconcile for older boundaries
            self._recon_work = deque()
            self._recon_target = self.recon["completed_epoch"] = self._transport_epoch
        if self._session > 1 and self.registry is not None:
            self.registry.continuity_boundary(SOURCE)   # notifications between sessions were not observed
        if self._session > 1:
            # Tracks left by an earlier session (including late completions after a timed-out stop) describe
            # lifecycles whose later notifications were not observed: they are dropped and counted, never turned into
            # observations of this session. EXITs of such processes take the untracked (zombie-read) path.
            with self._lock:
                self.shutdown["previous_session_tracks_dropped"] += len(self._tracks)
                self._tracks.clear()
                self._retired_gap_pids.clear()
                self._retired_gap_pid_overflow = False
        self._stop_evt = threading.Event()
        self._thread = threading.Thread(target=self._listen, args=(self._session, self._stop_evt, self._sock),
                                        name="sentinel-cn-proc", daemon=True)
        self._thread.start()

    def _stop(self) -> None:
        t0 = time.monotonic_ns()
        self.shutdown["stop_requests"] += 1
        self._stop_evt.set()
        th = self._thread
        if th is not None:
            th.join(timeout=self.stop_join_timeout_s)
        alive = th is not None and th.is_alive()
        if alive:
            sock_state = "close_deferred_to_listener"      # the live listener owns it and closes it on exit
            self.health.detail = (f"stopped; shutdown incomplete: listener still running after "
                                  f"{self.stop_join_timeout_s} s (in /proc read or receive); restart refused until it "
                                  "exits")
            self.warn("process event listener did not exit within the stop timeout")
        else:
            self._thread = None
            if self._sock is not None:                     # never started, or listener exited without closing
                try:
                    self._sock.close()
                except OSError:
                    pass
                sock_state = "closed"
            else:
                sock_state = "closed_by_listener" if th is not None else "none"
        self._sock = None
        last = {"elapsed_ns": time.monotonic_ns() - t0, "join_timeout_s": self.stop_join_timeout_s,
                "listener_alive": alive, "in_flight": alive and self._in_flight,
                "queued_observations": len(self._out), "socket": sock_state, "session": self._session}
        self.shutdown["last_stop"] = last
        if self._perf is not None:                         # Batch 1 key kept for existing consumers
            self._perf.stop = {"duration_ns": last["elapsed_ns"], "listener_alive_after_join": alive,
                               "queued_observations_at_stop": last["queued_observations"]}

    def drain_after_stop(self) -> list[RawObservation]:
        if self._listener_alive():
            return []
        with self._qlock:
            pending, self._out = list(self._out), deque()
            loss, self._loss_pending = self._loss_pending, None
            self.c.queue_removed += len(pending)
            if self._perf is not None:
                self._perf.queue_removed += len(pending)
                self._perf.queue_depth.set(0)
        out: list[RawObservation] = []
        self._deliver(pending, loss, self.clock(), out)
        for observation in out:
            observation.collector = self.name
        self.health.observations += len(out)
        return out

    def _listen(self, session: int = 0, stop_evt: threading.Event | None = None, sock: Any = None) -> None:
        stop_evt = stop_evt if stop_evt is not None else self._stop_evt
        backoff = 0.2
        reconnect_boundary_pending = False
        try:
            while not stop_evt.is_set():
                try:
                    if sock is None:
                        self.c.reconnect_attempts += 1
                        sock = self._socket_factory()
                        sock.open()
                        if stop_evt.is_set():
                            break
                        with self._lock:
                            with self._qlock:             # new subscription: new socket generation and baselines
                                self._sock_gen += 1
                                self._seq.new_generation()
                                if reconnect_boundary_pending:
                                    # A reconciliation performed during the outage only describes the state at that
                                    # earlier instant.  Publish a second boundary after subscription succeeds so a
                                    # bounded pass verifies current tracked state after the missing interval ended.
                                    self._transport_epoch += 1
                                    self._socket_resubscription_boundaries += 1
                            self._sock = sock
                            if reconnect_boundary_pending and self.registry is not None:
                                self.registry.continuity_boundary(SOURCE)
                        reconnect_boundary_pending = False
                        self.c.reconnects += 1
                        backoff = 0.2
                    perf = self._perf
                    if perf is None:
                        data = sock.recv(0.2)
                        if data:
                            self._recv_return_ns = now_ns()
                    else:
                        t0 = now_ns()
                        data = sock.recv(0.2)
                        t1 = now_ns()
                        perf.h["recv_call"].record(t1 - t0)
                        if data:
                            self._recv_return_ns = t1  # listener-owned; consumed by ingest() (signature unchanged)
                    if data and getattr(sock, "last_truncated", False):
                        # MSG_TRUNC: the datagram's tail was discarded by the kernel (confirmed partial loss; how
                        # many notifications is unknown). Capture the prefix's provenance BEFORE publishing its
                        # boundary: its events belong to the datagram that exposed the loss, not to post-boundary
                        # evidence. The intact prefix is still decoded below.
                        prefix_generation = (self.registry.continuity_generation()
                                             if self.registry is not None else None)
                        self._mark_loss("netlink datagram truncated (MSG_TRUNC)", "transport_truncation")
                    else:
                        prefix_generation = None
                    if data:
                        self._in_flight = True
                        try:
                            if prefix_generation is None:
                                self.ingest(data)
                            else:
                                self.ingest(data, continuity_generation=prefix_generation)
                        finally:
                            self._recv_return_ns = None
                            self._in_flight = False
                        if stop_evt.is_set():
                            self.shutdown["late_completions_after_stop"] += 1
                except InterruptedError:
                    # EINTR: no data was consumed and the socket is intact (CPython normally retries internally,
                    # PEP 475): retry, never reconnect, never a loss indication or continuity boundary
                    self._interrupted_receives += 1
                    continue
                except ConnectorOverflow:
                    if stop_evt.is_set():
                        break
                    self._mark_loss("kernel receive buffer overflow (ENOBUFS)", "transport_enobufs")
                except OSError as exc:
                    if stop_evt.is_set():
                        break                              # socket closed during shutdown: not a loss
                    self.last_error = f"socket failure: {exc}"
                    self._mark_loss(f"connector socket failure: {exc}", "socket_failure")
                    reconnect_boundary_pending = True
                    try:
                        if sock is not None:
                            sock.close()
                    except OSError:
                        pass
                    if self._sock is sock:
                        self._sock = None
                    sock = None
                    stop_evt.wait(backoff)
                    backoff = min(backoff * 2, 5.0)
                except Exception as exc:  # never let the listener die silently
                    self.c.listener_errors += 1
                    self.last_error = f"{type(exc).__name__}: {exc}"
                    self.log.exception("process event listener error")
                    stop_evt.wait(0.1)
        finally:
            if sock is not None:                           # the listener owns its socket: close it on exit
                try:
                    sock.close()
                except OSError:
                    pass
                if self._sock is sock:
                    self._sock = None

    def _mark_loss(self, reason: str, category: str = "socket_failure") -> None:
        """Counts the indication and, for transport categories, establishes the continuity boundary IMMEDIATELY
        (epoch advance, O(1)); health degradation still happens when poll() delivers the report."""
        with self._lock:
            with self._qlock:
                self.c.loss_events += 1
                self.c.loss_indications[category] += 1
                if category in TRANSPORT_BOUNDARY:
                    self._transport_epoch += 1
                if self._loss_pending is not None:
                    self.c.loss_reports_coalesced += 1
                self._loss_pending = reason
            if category in TRANSPORT_BOUNDARY and self.registry is not None:
                self.registry.continuity_boundary(SOURCE)   # registry lock is a leaf

    # ------------------------------------------------------------------ event handling (listener thread)
    def ingest(self, data: bytes, receipt_ns: int | None = None,
               continuity_generation: int | None = None) -> None:
        """Decode one datagram and process its events (public for tests / recorded-data replay).

        The listener supplies the socket's monotonic receive time. Replay can provide receipt_ns when it shares
        the clock of the recorded notification. Without a receipt timestamp, replay skips the procfs age check.

        Supported callers: ONE thread at a time (the listener; replay or tests must not call ingest() concurrently).
        Concurrent callers keep state consistent (every mutation is under _lock) but their notifications interleave
        per notification and the single-writer instrumentation may lose samples."""
        perf = self._perf
        ingest_generation = (continuity_generation if continuity_generation is not None else
                             self.registry.continuity_generation() if self.registry is not None else None)
        listener_receipt_ns, self._recv_return_ns = self._recv_return_ns, None
        # An injected socket can replay a stream from an unrelated clock.
        if receipt_ns is None and not self._injected:
            receipt_ns = listener_receipt_ns
        now = self.clock()
        if perf is None:
            events, problems, seqs = decode_ex(data)
        else:
            receipt = receipt_ns if receipt_ns is not None else listener_receipt_ns
            if receipt is None:
                receipt = now_ns()
            t0 = now_ns()
            events, problems, seqs = decode_ex(data)
            perf.h["decode"].record(now_ns() - t0)
        with self._lock:
            self.c.datagrams += 1
            if seqs:
                with self._qlock:                 # Phase 3D.6B: advisory only (never loss_events / health / epochs)
                    for cpu, sq in seqs:
                        self._seq.update(cpu, sq)
            for k, v in problems.items():
                self.c.decode_problems[k] = self.c.decode_problems.get(k, 0) + v
            self._dgram_seq += 1
            self._inflight_dgram = self._dgram_seq
        # within a datagram, order by kernel timestamp (stable for missing timestamps). Phase 3D.5C: the state lock
        # is taken per notification, so poll() may run between two notifications of one datagram (delivery of
        # earlier observations, fork-grace scan). B2: the grace scan skips tracks created by this datagram, so a
        # FORK followed by EXEC/EXIT in the same datagram is handled exactly as under datagram-wide locking.
        order = sorted(range(len(events)), key=lambda i: (events[i].timestamp_ns or 0, i)
                       if not isinstance(events[i], AckEvent) else (0, i))
        self._ingest_provenance.generation = ingest_generation
        self._ingest_provenance.receipt_ns = receipt_ns
        try:
            if perf is None:
                for i in order:
                    with self._lock:
                        self._handle(events[i], now)
            else:
                for i in order:
                    tw = now_ns()
                    with self._lock:
                        th = now_ns()
                        self._cur_receipt_ns = receipt
                        try:
                            self._timed_handle(events[i], now, receipt)
                        finally:
                            self._cur_receipt_ns = None
                        perf.h["ingest_lock_hold"].record(now_ns() - th)
                    perf.h["ingest_lock_wait"].record(th - tw)
        finally:
            with self._lock:
                self._inflight_dgram = None
            try:
                del self._ingest_provenance.generation
                del self._ingest_provenance.receipt_ns
            except AttributeError:
                pass

    def _timed_handle(self, ev, now: float, receipt: int) -> None:
        perf = self._perf
        t = now_ns()
        perf.h["receipt_to_processing_start"].record(t - receipt)
        if perf.first_processing_ns is None:
            perf.first_processing_ns = t
        self._handle(ev, now)
        e = now_ns()
        perf.last_processing_ns = e
        kind = ("handle_fork" if isinstance(ev, ForkEvent) else "handle_exec" if isinstance(ev, ExecEvent)
                else "handle_exit" if isinstance(ev, ExitEvent) else None)
        if kind is not None:
            perf.h[kind].record(e - t)
            if getattr(ev, "is_thread", False):
                perf.filtered_handled += 1

    def _enrich(self, pid: int, phase: str, expected_starttime: int | None = None, accept=None
                ) -> tuple[ProcInfo | None, dict[str, str], "InspectResult"]:
        """One identity-bound enrichment attempt; returns (info, field outcomes, bound starttime). The starttime is
        returned even when the metadata snapshot was discarded (info None) because it was read from the same process
        instance (see ProcessCollector.inspect_identity); it is the identity of whatever process holds the PID now,
        verified against an earlier event only when expected_starttime is given. Legacy counters keep their meaning:
        enrichment_ok / enrichment_failed["<phase>:<reason>"] count ATTEMPTS by whole-read outcome."""
        t0 = now_ns() if self._perf is not None else 0
        if accept is None:
            r = self.proc.inspect_identity(pid, expected_starttime)    # /proc I/O: outside _diag_lock
        else:
            r = self.proc.inspect_identity(pid, expected_starttime, accept=accept)
        if self._perf is not None:
            self._perf.h["procfs_child"].record(now_ns() - t0)
        outcome, info, reason, fields = r.outcome, r.info, r.reason, r.fields
        if outcome != OK:
            info = None
        availability = attempt_availability(info, fields)
        with self._diag_lock:                     # one attempt is recorded atomically
            if outcome == OK:
                self.c.enrichment_ok += 1
            else:
                key = f"{phase}:{reason}"
                self.c.enrichment_failed[key] = self.c.enrichment_failed.get(key, 0) + 1
            att = self.c.enrichment_attempts[phase]
            att["total"] += 1
            att[availability] += 1
            per_field = self.c.enrichment_fields[phase]
            for name, out in fields.items():      # exactly one outcome per field per attempt
                per_field[name][out] = per_field[name].get(out, 0) + 1
            self.c.enrichment_identity[phase][r.identity] += 1
            if info is None and r.starttime is not None:
                self.c.identity_without_metadata[phase] += 1
        return info, fields, r

    def _not_attributed(self, key: str) -> None:
        with self._diag_lock:
            self.c.attribution[key] += 1

    def _notification_predates_pid_holder(self, event_timestamp_ns: int | None,
                                           starttime: int | None) -> bool:
        """Exclude a procfs PID holder using elapsed time and a two-tick margin.

        This assumes the notification and receipt share a monotonic clock and the procfs reads share a boottime
        clock. Holder age includes suspend and is sampled after receipt, so it is an upper bound for this comparison.
        A negative result leaves attribution conditional.
        """
        receipt_ns = getattr(self._ingest_provenance, "receipt_ns", None)
        if not event_timestamp_ns or starttime is None or receipt_ns is None:
            return False
        delay_ns = receipt_ns - event_timestamp_ns
        if delay_ns <= 0:
            return False
        now_ticks = self._boot_ticks_now()
        if now_ticks is None or now_ticks < starttime:
            return False
        holder_age_ticks = now_ticks - starttime
        return delay_ns * self.proc._clk_tck > (holder_age_ticks + 2) * 1_000_000_000

    def _handle(self, ev, now: float) -> None:
        if isinstance(ev, AckEvent):
            self.c.acks += 1
            return
        self.c.events += 1
        if isinstance(ev, ForkEvent):
            self.c.fork += 1
            if ev.is_thread:
                self.c.threads_ignored += 1
                return
            if not ev.timestamp_ns or ev.timestamp_ns < 0:
                self._not_attributed("invalid_event_timestamp")
                return
            tg = ev.child_tgid
            if tg in self._recent_exit and (ev.timestamp_ns is None or self._recent_exit[tg] is None
                                            or ev.timestamp_ns <= self._recent_exit[tg]):
                self.c.late_fork_after_exit += 1
                return
            old = self._tracks.get(tg)
            if old is not None and old.last_event_ts is not None and ev.timestamp_ns < old.last_event_ts:
                self._not_attributed("fork_before_tracked_identity")
                return
            if old is not None and old.identity_ambiguous:
                # Keep the PID-only track. A delayed FORK and a new holder's FORK cannot be separated here without
                # independent evidence; procfs for the current holder is not enough.
                return
            if old is None and (tg in self._retired_gap_pids or self._retired_gap_pid_overflow):
                t = _Track(tg, None, None, None, now, ev.timestamp_ns, fork_parent_tgid=ev.parent_tgid,
                           dgram=self._inflight_dgram or 0, transport_epoch=self._transport_epoch,
                           verified_epoch=self._transport_epoch, history_incomplete=True,
                           identity_ambiguous=True)
                self._tracks[tg] = t
                self._bound_tracks()
                self._not_attributed("fork_after_reconciliation_ambiguous")
                return
            parent = ev.parent_tgid

            def accept(start: int, ppid: int, state: str) -> bool:
                # Phase 3D.4D: stop after stat when the FORK's metadata would be discarded anyway — parent exclusion
                # (below) or a duplicate kernel FORK of the already tracked instance. Decisions are unchanged.
                return ppid == parent and not (old is not None and old.starttime == start)
            info, fields, r = self._enrich(tg, "fork", accept=accept)
            st = r.starttime
            if ((old is None or old.starttime != st)
                    and self._notification_predates_pid_holder(ev.timestamp_ns, st)):
                self._not_attributed("fork_timestamp_predates_pid_holder")
                if old is not None:
                    return  # the current procfs holder cannot justify replacing this track
                self._tracks[tg] = _Track(tg, None, None, None, now, ev.timestamp_ns,
                                          fork_parent_tgid=ev.parent_tgid, dgram=self._inflight_dgram or 0,
                                          transport_epoch=self._transport_epoch,
                                          verified_epoch=self._transport_epoch, history_incomplete=True,
                                          identity_ambiguous=True)
                self._bound_tracks()
                return
            if st is not None and r.ppid is not None and r.ppid != ev.parent_tgid:
                # Exclusion evidence: the process now holding the PID is not a child of this FORK's parent (the child
                # exited and the PID was reused, or it was reparented): neither its identity nor its metadata is
                # attributed. A MATCHING ppid is not verification: the same parent may have created another child
                # that now holds the PID.
                self._not_attributed("fork_parent_mismatch")
                info, st = None, None
            old = self._tracks.get(tg)
            if old is not None:
                if st is not None and old.starttime == st:
                    self.c.duplicate_kernel_events += 1
                    return
                self.c.stale_track_replaced += 1  # missed EXIT of an earlier holder of this PID
            self._tracks[tg] = _Track(tg, st, info, info, now, ev.timestamp_ns,
                                      fork_fields=fields, info_fields=fields, fork_parent_tgid=ev.parent_tgid,
                                      dgram=self._inflight_dgram or 0, loss_epoch=self.c.loss_events,
                                      transport_epoch=self._transport_epoch, verified_epoch=self._transport_epoch)
            self._bound_tracks()
        elif isinstance(ev, ExecEvent):
            self.c.exec += 1
            if not ev.timestamp_ns or ev.timestamp_ns < 0:
                self._not_attributed("invalid_event_timestamp")
                return
            tg = ev.tgid
            t = self._tracks.get(tg)
            if t is not None and t.last_event_ts is not None and ev.timestamp_ns < t.last_event_ts:
                self._not_attributed("exec_before_tracked_identity")
                return
            if t is not None and t.identity_ambiguous:
                t.execs += 1
                t.version += 1
                t.last_event_ts = ev.timestamp_ns
                if not t.created:
                    t.created = True
                    self._emit_create(t, None, "identity_ambiguous_after_gap", historical=True,
                                      tags=("transition_image_unknown",), kernel_timestamp_ns=ev.timestamp_ns)
                else:
                    self._emit_transition(t, None, None, historical=True,
                                          tags=("transition_image_unknown",), kernel_timestamp_ns=ev.timestamp_ns)
                return
            if t is None and (tg in self._retired_gap_pids or self._retired_gap_pid_overflow):
                t = _Track(tg, None, None, None, now, ev.timestamp_ns, created=True,
                           transport_epoch=self._transport_epoch, verified_epoch=self._transport_epoch,
                           fork_observed=False, history_incomplete=True, identity_ambiguous=True)
                self._tracks[tg] = t
                self._bound_tracks()
                self._not_attributed("exec_after_reconciliation_ambiguous")
                self._emit_create(t, None, "identity_ambiguous_after_gap", historical=True,
                                  tags=("transition_image_unknown",), kernel_timestamp_ns=ev.timestamp_ns)
                return
            info, fields, r = self._enrich(tg, "exec", t.starttime if t is not None else None)
            st = r.starttime
            if ((t is None or t.starttime is None)
                    and self._notification_predates_pid_holder(ev.timestamp_ns, st)):
                self._not_attributed("exec_timestamp_predates_pid_holder")
                if t is not None:
                    return  # do not upgrade a PID-only track with this procfs holder
                t = _Track(tg, None, None, None, now, ev.timestamp_ns, created=True,
                           transport_epoch=self._transport_epoch, verified_epoch=self._transport_epoch,
                           fork_observed=False, history_incomplete=True, identity_ambiguous=True)
                self._tracks[tg] = t
                self._bound_tracks()
                self._emit_create(t, None, "identity_ambiguous_delayed_notification", historical=True,
                                  tags=("transition_image_unknown",), kernel_timestamp_ns=ev.timestamp_ns)
                return
            if t is not None and st is not None and t.starttime is not None and st != t.starttime:
                # Identity mismatch: the bound stat read shows the tracked instance no longer holds the PID. The
                # notification may be the tracked process's delayed EXEC or the EXEC of a new process whose FORK was
                # missed; global ordering and complete loss detection are not established (absence of ENOBUFS /
                # queue drops is not proof), so its subject cannot be determined. Conservative policy: WITHHOLD it
                # (no observation, no timestamp attached to either identity), never attach the observed metadata to
                # the tracked process, and drop the tracked process's stale track (it is proven gone) without
                # fabricating an exit. This loses the notification: the new holder is reported only by its own later
                # events or, in hybrid mode, by the poller.
                self._not_attributed("exec_mismatch_ambiguous")
                self.c.stale_track_replaced += 1          # legacy name: the stale track is dropped, not replaced
                del self._tracks[tg]
                return
            identity_from_this_attempt = False
            if t is None:
                pre_existing = (info is not None and self._sub_ticks is not None
                                and info.starttime < self._sub_ticks)
                # previous image unknown (process predates the subscription, or its FORK was lost)
                t = _Track(tg, st, None, None, now, ev.timestamp_ns, created=pre_existing,
                           loss_epoch=self.c.loss_events, transport_epoch=self._transport_epoch,
                           verified_epoch=self._transport_epoch, fork_observed=pre_existing)
                self._tracks[tg] = t
                self._bound_tracks()
                identity_from_this_attempt = st is not None
            elif t.starttime is None and st is not None:
                t.starttime, identity_from_this_attempt = st, True        # identity retained from this attempt
            t.execs += 1
            t.version += 1                        # reconciliation results read before this EXEC are stale
            t.last_event_ts = ev.timestamp_ns
            # previous image name only if the last snapshot still described the image (unknown after a failed EXEC)
            previous = t.info.name if (t.info is not None and t.image_known) else None
            if info is not None:
                if t.created:
                    self._emit_transition(t, info, previous, fields, kernel_timestamp_ns=ev.timestamp_ns)
                else:
                    t.info, t.created = info, True
                    self._emit_create(t, info, "complete", fields, kernel_timestamp_ns=ev.timestamp_ns)
                t.info, t.info_fields, t.image_known = info, fields, True
            else:
                # accepted EXEC, new image not enriched: earlier image metadata no longer describes the process; it
                # is kept as history (previous_image), never emitted as current
                historical = t.starttime is not None and not identity_from_this_attempt
                prev_image = self._previous_image(t)
                if not t.created:
                    t.created = True
                    self._emit_create(t, None, "exec_unavailable" if t.starttime is not None else "unavailable",
                                      historical=historical, previous_image=prev_image,
                                      tags=("transition_image_unknown",), kernel_timestamp_ns=ev.timestamp_ns)
                else:
                    self._emit_transition(t, None, previous, historical=historical, previous_image=prev_image,
                                          tags=("transition_image_unknown",), kernel_timestamp_ns=ev.timestamp_ns)
                t.image_known = False
        elif isinstance(ev, ExitEvent):
            self.c.exit += 1
            if ev.is_thread:
                self.c.threads_ignored += 1
                return
            if not ev.timestamp_ns or ev.timestamp_ns < 0:
                self._not_attributed("invalid_event_timestamp")
                return
            tg = ev.tgid
            t = self._tracks.get(tg)
            if t is not None and t.last_event_ts is not None and ev.timestamp_ns < t.last_event_ts:
                # Out-of-order delivery cannot let an older process's EXIT remove or describe a newer tracked
                # identity. This also covers tracks first seen through EXEC, which have no FORK timestamp.
                self.recon["late_exit_for_earlier_identity"] += 1
                self._not_attributed("exit_before_tracked_fork" if t.fork_parent_tgid is not None
                                     else "exit_before_tracked_identity")
                return
            untracked_after_gap = t is None and (tg in self._retired_gap_pids or self._retired_gap_pid_overflow)
            info, fields, st = None, None, None
            if (t is None and not untracked_after_gap) or (
                t is not None and t.starttime is None and not t.identity_ambiguous
            ):
                # A zombie can also be a replacement. Check before recording the EXIT or retiring a track.
                info, fields, r = self._enrich(tg, "exit")
                info, fields, st = self._exit_subject(info, fields, r)
                if self._notification_predates_pid_holder(ev.timestamp_ns, st):
                    self._not_attributed("exit_timestamp_predates_pid_holder")
                    # The downstream EXIT handler resolves PID-only observations to the current process.
                    return
            self._recent_exit[tg] = ev.timestamp_ns
            if len(self._recent_exit) > 10_000:
                for k in list(self._recent_exit)[:5_000]:
                    del self._recent_exit[k]
            if t is not None and t.identity_ambiguous:
                self._tracks.pop(tg, None)
                if not t.created:
                    t.created = True
                    self._emit_fork_only(t, True)
                self._emit_exit(t, ev)
                return
            if untracked_after_gap:
                t = _Track(tg, None, None, None, now, ev.timestamp_ns, created=True,
                           transport_epoch=self._transport_epoch, verified_epoch=self._transport_epoch,
                           fork_observed=False, history_incomplete=True, identity_ambiguous=True)
                self._not_attributed("exit_after_reconciliation_ambiguous")
                self._emit_exit(t, ev)
                return
            t = self._tracks.pop(tg, None)
            exit_info = None                  # metadata obtained by THIS exit's own attempt (current, not historical)
            exit_identity = False             # starttime obtained by THIS exit's own attempt
            if t is None:
                t = _Track(tg, st, None, info, now, ev.timestamp_ns, created=True, info_fields=fields,
                           transport_epoch=self._transport_epoch, verified_epoch=self._transport_epoch,
                           fork_observed=False)
                exit_info, exit_identity = info, st is not None
            elif t.starttime is None:
                # Use the EXIT-time read above for a previously unenriched track.
                if info is not None and (t.info is None or not t.image_known):
                    # a zombie read at exit describes the image at exit (it replaces an invalidated snapshot)
                    t.info, t.info_fields, exit_info, t.image_known = info, fields, info, True
                if st is not None:
                    t.starttime, exit_identity = st, True
            if not t.created:
                # fork-only child: genuinely ran the parent's image; report it before its exit
                t.created = True
                self._emit_fork_only(t, t.fork_info is not None or t.starttime is not None)
            self._emit_exit(t, ev, exit_info, exit_identity)

    def _exit_subject(self, info, fields, r):
        """Exclusion check for an EXIT-time read: a non-zombie at the PID cannot be the exited process's unreaped
        remains (it may be a later holder), so its data is rejected (missing is preferred to misattributed; a task
        still in do_exit and not yet in state Z is also rejected). A ZOMBIE read is accepted but is NOT verified
        attribution: another process that later took the PID may itself have exited."""
        if r.starttime is not None and r.state != "Z":
            self._not_attributed("exit_not_zombie")
            return None, None, None
        return info, fields, r.starttime

    def _bound_tracks(self) -> None:
        while len(self._tracks) > self.max_tracks:
            self._tracks.pop(next(iter(self._tracks)))
            self.c.tracks_pruned += 1

    # ------------------------------------------------------------------ observation construction
    def _data(self, t: _Track, info: ProcInfo | None, enrichment: str,
              kernel_timestamp_ns: int | None = None, **extra) -> dict:
        if info is not None:
            d = self.proc._data(info)
        else:
            d = {"pid": t.tgid, "ppid": None, "name": None, "starttime": t.starttime,
                 "start_time": self.proc.start_time_iso(t.starttime) if t.starttime is not None else None,
                 "ruid": None, "euid": None, "rgid": None, "egid": None, "cmdline": None, "exe": None,
                 "state": None, "self": t.tgid == os.getpid()}
        d.update(source=SOURCE, enrichment=enrichment,
                 kernel_timestamp_ns=t.kernel_ts if kernel_timestamp_ns is None else kernel_timestamp_ns,
                 identity="pid+starttime" if d.get("starttime") is not None else "pid_only")
        if t.history_incomplete or t.transport_epoch != self._transport_epoch:
            d["transport_gap_during_lifetime"] = True    # lifecycle notifications may be missing (not verified)
        if t.identity_ambiguous:
            d["identity_attribution"] = "pid_only_ambiguous_after_gap"
            d["transport_gap_during_lifetime"] = True
        if not t.fork_observed:
            d["fork_observed"] = False                   # creation not observed by this collector
        d.update(extra)
        return d

    def _parent_identity(self, info: ProcInfo | None) -> dict:
        """Name of the child's CURRENT parent (``info.ppid`` from the child's latest read), from a fresh
        descriptor-bound stat-only read of /proc/<ppid> (Phase 3D.4E; previously a full inspection, or the tracked
        parent's snapshot, which could be a stale pre-exec image after a failed parent EXEC).

        Exclusion only: a process at that PID that started after the child cannot be its parent (current parents
        are older ancestors, also after reparenting to init or a subreaper), so its name is not used; equal
        starttimes are allowed (clock-tick granularity). A compatible (older) process is NOT verified to be the
        parent: a reused parent PID held by an older unrelated process cannot be excluded."""
        if info is None:
            return {"parent_name": None}
        t0 = now_ns() if self._perf is not None else 0
        r = self.proc.inspect_stat(info.ppid)                       # /proc I/O: outside _diag_lock
        if self._perf is not None:
            self._perf.h["parent_lookup_poll" if self._ctx == "poll" else "parent_lookup_listener"].record(
                now_ns() - t0)
        if r.outcome != OK:
            key = "unavailable"
        elif r.starttime > info.starttime:
            key = "excluded_younger"
        else:
            key = "name_available"
        with self._diag_lock:
            self.c.parent_lookup["attempted"] += 1
            self.c.parent_lookup[key] += 1
        return {"parent_name": r.name, "parent_starttime": r.starttime} if key == "name_available" else {"parent_name": None}

    def _queue(self, claim: tuple, kind: str, data: dict, availability: str = "unavailable",
               historical: bool = False, tags: tuple = ()) -> None:
        """Called with _lock held (listener, or poll()'s grace scan); takes _qlock for the append only. Capacity
        and overflow policy are unchanged: a full queue drops the observation, counts it and reports loss."""
        perf = self._perf
        obs = RawObservation(kind, data)
        if data.get("transport_gap_during_lifetime"):
            tags = tags + ("transport_gap_during_lifetime",)
        if data.get("fork_observed") is False:
            tags = tags + ("fork_unobserved",)
        # The registry claim happens after queue drain.  Keep the provenance captured while the event was handled so
        # a claim delayed across a loss boundary cannot seed or use post-boundary PID-only deduplication.
        continuity_generation = (getattr(self._ingest_provenance, "generation", None)
                                 if self.registry is not None else None)
        if self.registry is not None and not hasattr(self._ingest_provenance, "generation"):
            # Poll-driven grace-scan observations have no ingest context; capture their current boundary.
            continuity_generation = self.registry.continuity_generation()
        if continuity_generation is not None:
            data["continuity_generation"] = continuity_generation
        data["metadata_availability"] = availability
        if historical:
            data["historical_metadata"] = True
        allow_pid_match = data.get("identity_attribution") != "pid_only_ambiguous_after_gap"
        with self._qlock:
            if len(self._out) >= self.max_queue:
                self.c.queue_dropped += 1
                if self._loss_pending is not None:
                    self.c.loss_reports_coalesced += 1
                self._loss_pending = "internal queue full"
                self.c.loss_events += 1           # loss_events: also guarded by _lock, held by every caller
                self.c.loss_indications["queue_overflow"] += 1
                self._delivery_epoch += 1         # delivery boundary only: kernel lifecycle knowledge is intact
                return
            self.c.queue_enqueued += 1            # Phase 3D.6C: always collected (instrumentation-independent)
            if len(self._out) >= self.c.queue_high_water:
                self.c.queue_high_water = len(self._out) + 1
            if perf is None:
                self._out.append(_Pending(claim, obs, availability, historical, tags, None, self._session,
                                          continuity_generation, allow_pid_match))
                return
            t = now_ns()
            self._out.append(_Pending(claim, obs, availability, historical, tags, t, self._session,
                                      continuity_generation, allow_pid_match))
            perf.queue_inserted += 1
            perf.queue_depth.set(len(self._out))
        if self._ctx == "listener" and self._cur_receipt_ns is not None:
            perf.h["receipt_to_queued"].record(t - self._cur_receipt_ns)

    @staticmethod
    def _previous_image(t: _Track) -> dict | None:
        """Last successfully observed image, explicitly historical: name / exe / cmdline only (never credentials,
        ppid or state) and the lifecycle stage it was observed at."""
        if t.info is None:
            return None
        return {"name": t.info.name, "exe": t.info.exe, "cmdline": t.info.cmdline,
                "observed_at": "fork" if t.info is t.fork_info else "exec"}

    @staticmethod
    def _historical(t: _Track, d: dict, previous_image: dict | None = None) -> dict:
        """Optional historical keys, added only when they carry information the current fields do not."""
        extra = {}
        if previous_image is not None:
            extra["previous_image"] = previous_image
        if t.fork_parent_tgid is not None and d.get("ppid") != t.fork_parent_tgid:
            extra["fork_parent_pid"] = t.fork_parent_tgid   # creation-time parent (FORK notification); current
        return extra                                        # ppid differs (reparenting) or is unknown

    def _emit_create(self, t: _Track, info: ProcInfo | None, enrichment: str, fields: dict | None = None,
                     historical: bool = False, previous_image: dict | None = None, tags: tuple = (),
                     kernel_timestamp_ns: int | None = None,
                     **extra) -> None:
        d = self._data(t, info, enrichment, kernel_timestamp_ns=kernel_timestamp_ns,
                       **self._parent_identity(info), **extra)
        d.update(self._historical(t, d, previous_image))
        self._queue(("create", t.tgid, d["starttime"]), "proc.exec", d,
                    observation_availability(info, fields, d["starttime"]), historical, tags)

    def _emit_fork_only(self, t: _Track, historical: bool) -> None:
        """FORK-derived creation. 'fork_only' means: metadata from the FORK snapshot and NO EXEC NOTIFICATION
        OBSERVED — not that no exec occurred (an exec may have been missed); loss_during_lifetime=True adds that event
        loss was reported while the process was tracked."""
        if t.fork_info is None:
            self._emit_create(t, None, "unavailable", historical=historical)
            return
        loss = self.c.loss_events != t.loss_epoch
        tags = ("fork_only", "fork_only_loss_reported") if loss else ("fork_only",)
        self._emit_create(t, t.fork_info, "fork_only", t.fork_fields, historical=historical, tags=tags,
                          **({"loss_during_lifetime": True} if loss else {}))

    def _emit_transition(self, t: _Track, info: ProcInfo | None, previous_name: str | None,
                         fields: dict | None = None, historical: bool = False,
                         previous_image: dict | None = None, tags: tuple = (),
                         kernel_timestamp_ns: int | None = None) -> None:
        d = self._data(t, info, "complete" if info else "exec_unavailable", exec_transition=True,
                       kernel_timestamp_ns=kernel_timestamp_ns, previous_name=previous_name,
                       **self._parent_identity(info))
        d.update(self._historical(t, d, previous_image))
        self._queue(("exec", t.tgid, d["starttime"], d.get("name"), d.get("exe")), "proc.exec", d,
                    observation_availability(info, fields, d["starttime"]), historical, tags)

    def _emit_exit(self, t: _Track, ev: ExitEvent, exit_info: ProcInfo | None = None,
                   exit_identity: bool = False) -> None:
        tags: tuple = ()
        previous_image = None
        if t.image_known:
            info = t.info or t.fork_info
            fields = t.info_fields if t.info is not None else t.fork_fields
            label = "complete" if info else "unavailable"
        else:
            # D4: an EXEC was observed but its image never enriched: the last snapshot no longer describes the
            # exiting process. Emit identity only; the snapshot is reported as previous_image (historical).
            info, fields = None, None
            previous_image = self._previous_image(t)
            label = "exec_unavailable" if t.starttime is not None else "unavailable"
            tags = ("exit_image_unknown",)
        d = self._data(t, info, label, kernel_timestamp_ns=ev.timestamp_ns,
                       exit_code=ev.exit_code, exit_signal=ev.killed_by_signal)
        d.update(self._historical(t, d, previous_image))
        # historical unless the metadata (or, without metadata, the starttime) came from this exit's own attempt
        historical = (info is not None and info is not exit_info) or (info is None and t.starttime is not None
                                                                        and not exit_identity)
        self._queue(("exit", t.tgid, d["starttime"]), "proc.exit", d,
                    observation_availability(info, fields, d["starttime"]), historical, tags)

    # ------------------------------------------------------------------ poll (runtime thread)
    def _poll(self) -> list[RawObservation]:
        perf = self._perf
        tp0 = now_ns() if perf is not None else 0
        now = self.clock()
        out: list[RawObservation] = []
        # fork-grace scan + TTL pruning need the state lock. Phase 3D.5C: do not wait for an in-flight enrichment
        # unless the scan was already skipped GRACE_MAX_DEFERRALS times in a row.
        # A blocking acquisition bounds the number of skipped scans, not wall-clock time: its progress depends on
        # the listener releasing _lock (it does so after every notification) and on scheduling.
        must = self._grace_deferrals >= GRACE_MAX_DEFERRALS
        self._reconcile_pass()
        if perf is None:
            if self._lock.acquire(blocking=must):
                self._grace_deferrals = 0
                try:
                    self._grace_scan(now)
                finally:
                    self._lock.release()
            else:
                self._grace_deferrals += 1
            with self._qlock:
                pending, self._out = list(self._out), deque()
                loss, self._loss_pending = self._loss_pending, None
                self.c.queue_removed += len(pending)
        else:
            tw = now_ns()
            if self._lock.acquire(blocking=must):
                tl = now_ns()
                try:
                    self._grace_scan(now)
                finally:
                    self._lock.release()
                te = now_ns()
                perf.h["poll_lock_hold"].record(te - tl)
                perf.h["poll_lock_wait"].record(tl - tw)
                perf.h["grace_scan"].record(te - tl)
                if must:
                    perf.grace_forced_acquisitions += 1
                if perf.grace_first_deferral_ns is not None:
                    perf.h["grace_deferral_span"].record(tl - perf.grace_first_deferral_ns)
                    perf.grace_first_deferral_ns = None
                self._grace_deferrals = 0
            else:
                self._grace_deferrals += 1
                perf.grace_scans_deferred += 1
                if perf.grace_first_deferral_ns is None:
                    perf.grace_first_deferral_ns = tw
            tq = now_ns()
            with self._qlock:
                tqa = now_ns()
                pending, self._out = list(self._out), deque()
                loss, self._loss_pending = self._loss_pending, None
                td = now_ns()
                perf.queue_removed += len(pending)
                self.c.queue_removed += len(pending)
                perf.queue_depth.set(0)
                perf.h["poll_queue_lock_hold"].record(td - tqa)
            perf.h["poll_queue_lock_wait"].record(tqa - tq)
            for p in pending:
                if p.t_queued_ns is not None:
                    perf.h["queue_residence"].record(td - p.t_queued_ns)
        self._deliver(pending, loss, now, out)
        if perf is not None:
            perf.h["poll_total"].record(now_ns() - tp0)
        return out

    def _grace_scan(self, now: float) -> None:
        """Caller holds _lock."""
        self._ctx = "poll"
        try:
            # fork-only children past the grace period
            for t in list(self._tracks.values()):
                if not t.created and now - t.received_at >= self.fork_grace_s:
                    if self._inflight_dgram is not None and t.dgram == self._inflight_dgram:
                        continue  # its datagram's later notifications (EXEC/EXIT) are not handled yet
                    if t.fork_info is None:
                        continue  # nothing known yet; reported at EXIT (or pruned)
                    t.created = True
                    self._emit_fork_only(t, True)
                elif now - t.received_at > self.track_ttl_s and t.created:
                    del self._tracks[t.tgid]  # long-lived and fully reported; exit will be enriched from /proc
                    self.c.tracks_pruned += 1
        finally:
            self._ctx = "listener"

    def _deliver(self, pending: list, loss: str | None, now: float, out: list) -> None:
        for p in pending:
            if p.session != self._session:
                self.shutdown["stale_session_observations_discarded"] += 1   # produced by an earlier session
                self.c.queue_discarded_stale_session += 1
                continue
            kind, pid, st, *rest = p.claim
            try:
                accepted = self.registry is None or self.registry.claim(
                    kind, pid, st, *rest, continuity_generation=p.continuity_generation,
                    allow_pid_match=p.allow_pid_match, source=SOURCE,
                    observation=p.obs if self.delivery_acknowledgements else None)
            except Exception:
                if p.obs.abandon_claim is not None:
                    p.obs.abandon_claim()
                self.c.queue_claim_failed += 1
                self.log.exception("process observation claim failed")
                continue
            if not accepted:
                self.c.duplicates_suppressed += 1
                self.c.queue_suppressed_duplicate += 1
                continue
            with self._diag_lock:                 # one emission is recorded atomically (legacy + new counters)
                self.c.emitted[p.obs.kind] = self.c.emitted.get(p.obs.kind, 0) + 1
                em = self.c.emitted_observations[EMITTED_KINDS[kind]]   # only observations that passed de-dup
                em["total"] += 1
                em[p.availability] += 1
                em["historical"] += p.historical
                for tag in p.tags:
                    self.c.lifecycle[tag] += 1
            out.append(p.obs)
            self.c.queue_delivered += 1           # handed to the runtime (not proof of downstream delivery)
        if loss:
            self._last_loss = now
            self.c.reconciliations += 1           # legacy name: loss reports handled; NO reconciliation is run here
            self.c.loss_reports_delivered += 1
            with self._status_lock:                 # check-then-write atomic w.r.t. stop() (never overwrite STOPPED)
                if self.health.status in (CollectorStatus.RUNNING, CollectorStatus.DEGRADED):
                    self.health.status = CollectorStatus.DEGRADED
                self.warn(f"event loss: {loss}; the /proc poller reconciles running processes, processes that "
                          "lived only during the gap cannot be recovered")
        else:
            with self._status_lock:
                if (self.health.status == CollectorStatus.DEGRADED and self._last_loss is not None
                        and now - self._last_loss >= self.recovery_s and self._sock is not None):
                    self.health.status = CollectorStatus.RUNNING

    # ------------------------------------------------------------------ diagnostics
    def diagnostics(self) -> dict[str, Any]:
        c = self.c
        with self._diag_lock:                     # consistent, isolated copies of the guarded counters
            guarded = {
                "enrichment_ok": c.enrichment_ok, "enrichment_failed": dict(c.enrichment_failed),
                "emitted": dict(c.emitted),
                "enrichment_attempts": {s: dict(v) for s, v in c.enrichment_attempts.items()},
                "enrichment_fields": {s: {f: dict(o) for f, o in fv.items()}
                                      for s, fv in c.enrichment_fields.items()},
                "emitted_observations": {k: dict(v) for k, v in c.emitted_observations.items()},
                "enrichment_identity": {s: dict(v) for s, v in c.enrichment_identity.items()},
                "identity_without_metadata": dict(c.identity_without_metadata),
                "attribution": dict(c.attribution),
                "lifecycle": dict(c.lifecycle),
                "parent_lookup": dict(c.parent_lookup)}
        return {"source": SOURCE, "namespace_compatible": self.namespace_compatible,
                "namespace_reason": self.namespace_reason, "connected": self._sock is not None,
                "rcvbuf": self._effective_rcvbuf(),
                "events_received": c.events, "fork": c.fork, "exec": c.exec, "exit": c.exit,
                "threads_ignored": c.threads_ignored, "decode_problems": dict(c.decode_problems),
                "enrichment_ok": guarded["enrichment_ok"], "enrichment_failed": guarded["enrichment_failed"],
                "emitted": guarded["emitted"], "duplicates_suppressed": c.duplicates_suppressed,
                "duplicate_kernel_events": c.duplicate_kernel_events, "late_fork_after_exit": c.late_fork_after_exit,
                "stale_track_replaced": c.stale_track_replaced, "loss_events": c.loss_events,
                "queue_dropped": c.queue_dropped, "reconnect_attempts": c.reconnect_attempts,
                "reconnects": c.reconnects, "reconciliations": c.reconciliations,
                "listener_errors": c.listener_errors, "tracked": len(self._tracks), "last_error": self.last_error,
                # Phase 3D.4A (copies taken under _diag_lock: consistent and isolated)
                "enrichment_attempts": guarded["enrichment_attempts"],
                "enrichment_fields": guarded["enrichment_fields"],
                "emitted_observations": guarded["emitted_observations"],
                "enrichment_identity": guarded["enrichment_identity"],
                "identity_without_metadata": guarded["identity_without_metadata"],
                "attribution": guarded["attribution"],
                "lifecycle": guarded["lifecycle"],
                "parent_lookup": guarded["parent_lookup"],
                # Phase 3D.5B (additive): bounded performance instrumentation, read without locks
                "perf": self.perf_snapshot(),
                # Phase 3D.5 B2 (additive): shutdown / restart lifecycle evidence (independent of instrumentation)
                "shutdown": {**self.shutdown, "listener_alive": self._listener_alive(), "session": self._session},
                # Phase 3D.6 (additive; independent of performance_instrumentation)
                **self.loss_pressure_snapshot()}

    # ------------------------------------------------------------------ Phase 3D.6 reconciliation (poll thread)
    def _recon_lock_acquire(self) -> tuple[bool, int | None]:
        perf = self._perf
        started = now_ns() if perf is not None else None
        acquired = self._lock.acquire(timeout=RECON_LOCK_TIMEOUT_S)
        if perf is not None:
            perf.h["reconciliation_lock_wait"].record(now_ns() - started)
        return acquired, now_ns() if acquired and perf is not None else None

    def _recon_lock_release(self, hold_started_ns: int | None) -> None:
        if hold_started_ns is not None and self._perf is not None:
            self._perf.h["reconciliation_lock_hold"].record(now_ns() - hold_started_ns)
        self._lock.release()

    def _reconcile_pass(self) -> None:
        """Bounded current-state verification of tracks affected by a transport continuity boundary
        (docs/PHASE3D6_RECONCILIATION_AND_IDENTITY_CONTRACT.md). Poll thread only; no new thread.

        * At most ``reconcile_batch`` tracks are inspected per poll; every state-lock acquisition is bounded by
          RECON_LOCK_TIMEOUT_S (on timeout the pass is deferred, the work kept).
        * The work list is a snapshot of affected tgids taken when a NEW boundary is first seen (one O(tracks) key
          copy per boundary change, not per indication). A newer boundary replaces the list (every track must be
          re-verified for it), so pending work never grows beyond the number of tracks.
        * /proc is read with NO collector lock held (stat only, descriptor-bound). The result is applied only if the
          track object, its version, the session and the transport epoch are unchanged and no stop was requested;
          otherwise it is rejected (stale_results_rejected).
        * Nothing is emitted: verification restores trustworthy CURRENT state; it does not create lifecycle
          observations (no EXIT, exit code, timestamp or EXEC is fabricated)."""
        r = self.recon
        if self._recon_target == self._transport_epoch and not self._recon_work:
            return
        if self._stop_evt.is_set():
            return
        if self._recon_target != self._transport_epoch:
            acquired, hold_started = self._recon_lock_acquire()
            if not acquired:
                r["passes_deferred"] += 1
                return
            try:
                if self._recon_target != r["completed_epoch"]:
                    r["boundaries_invalidated"] += 1
                self._recon_target = self._transport_epoch
                t0 = now_ns() if self._perf is not None else 0
                self._recon_work = deque(tg for tg, t in self._tracks.items() if self._affected(t))
                if self._perf is not None:
                    self._perf.h["reconciliation_worklist_build"].record(now_ns() - t0)
                r["boundaries_started"] += 1
                r["unresolved_at_completion"] = 0
                self._recon_completed_connected = None
            finally:
                self._recon_lock_release(hold_started)
        r["passes"] += 1
        target = self._recon_target
        budget = self.reconcile_batch
        while budget > 0 and self._recon_work:
            if self._stop_evt.is_set():
                return
            tg = self._recon_work.popleft()
            acquired, hold_started = self._recon_lock_acquire()
            if not acquired:
                self._recon_work.appendleft(tg)
                r["passes_deferred"] += 1
                return
            try:
                t = self._tracks.get(tg)
                if t is None or not self._affected(t) or self._transport_epoch != target:
                    r["superseded"] += 1          # exited / replaced / already resolved, or a newer boundary
                    continue
                snap = (t, t.version, self._session, self._transport_epoch)
            finally:
                self._recon_lock_release(hold_started)
            budget -= 1
            inspect_started = now_ns() if self._perf is not None else 0
            res = self.proc.inspect_stat(tg)      # /proc I/O with no collector lock held
            if self._perf is not None:
                self._perf.h["reconciliation_stat_inspection"].record(now_ns() - inspect_started)
            r["inspected"] += 1
            acquired, hold_started = self._recon_lock_acquire()
            if not acquired:
                self._recon_work.appendleft(tg)   # result discarded (not applied without revalidation)
                r["passes_deferred"] += 1
                return
            try:
                if (self._tracks.get(tg) is not snap[0] or snap[0].version != snap[1] or self._session != snap[2]
                        or self._transport_epoch != snap[3] or self._stop_evt.is_set()):
                    r["stale_results_rejected"] += 1
                    cur = self._tracks.get(tg)
                    if cur is snap[0] and self._transport_epoch == target and self._session == snap[2]:
                        self._recon_work.append(tg)   # mutated by a notification meanwhile: verify again
                    continue
                apply_started = now_ns() if self._perf is not None else 0
                self._apply_verification(snap[0], res, target)
                if self._perf is not None:
                    self._perf.h["reconciliation_result_application"].record(now_ns() - apply_started)
            finally:
                self._recon_lock_release(hold_started)
        if not self._recon_work and self._recon_target == self._transport_epoch == target \
                and r["completed_epoch"] != target:
            # Completion means every scheduled item reached a terminal result.  It does not mean every track was
            # verified: bounded retry exhaustion remains an explicit unresolved outcome.
            acquired, hold_started = self._recon_lock_acquire()
            if not acquired:
                r["passes_deferred"] += 1
                return
            try:
                if self._recon_target == self._transport_epoch == target and not self._recon_work:
                    unresolved = sum(t.unresolved_epoch == target for t in self._tracks.values())
                    r["completed_epoch"] = target
                    r["unresolved_at_completion"] = unresolved
                    r["boundaries_completed"] += 1
                    if unresolved:
                        r["boundaries_completed_with_unresolved"] += 1
                    self._recon_completed_connected = self._sock is not None
                    if self._recon_completed_connected is False:
                        r["completed_while_disconnected"] += 1
            finally:
                self._recon_lock_release(hold_started)

    def _affected(self, t: _Track) -> bool:
        """Caller holds _lock. A track needs verification for the current boundary unless it was verified for it,
        was abandoned for it (retry budget), or is a fresh fork whose grace emission is still pending."""
        if t.verified_epoch >= self._transport_epoch or t.unresolved_epoch >= self._transport_epoch:
            return False
        return t.created or t.fork_info is None

    def _apply_verification(self, t: _Track, res, target: int) -> None:
        """Caller holds _lock; ``t`` revalidated. Classification (identity rules unchanged; PID alone never links)."""
        r = self.recon
        t.history_incomplete = True               # a boundary occurred during its tracked lifetime: never cleared
        if res.outcome == OK and t.starttime is not None and res.starttime == t.starttime:
            t.verified_epoch = target             # same instance still holds the PID (current state only)
            r["verified_zombie" if res.state == "Z" else "verified_present"] += 1
        elif res.outcome == OK and t.starttime is None:
            self._retire(t, "identity_unverifiable")   # a holder exists but cannot be linked to this track
        elif res.outcome == OK:
            self._retire(t, "pid_reused")         # different starttime: the tracked process is gone
        elif res.outcome == VANISHED:
            self._retire(t, "absent")             # termination NOT observed: no EXIT/exit code/time is emitted
        else:                                     # permission denied, malformed, other OS errors: NOT absence
            r["verification_unavailable"] += 1
            t.verify_attempts += 1
            if t.verify_attempts >= self.reconcile_max_attempts:
                t.unresolved_epoch = target
                r["unresolved_exhausted"] += 1
            else:
                self._recon_work.append(t.tgid)

    def _retire(self, t: _Track, reason: str) -> None:
        """Caller holds _lock. Drops a stale track (never re-added). A later EXIT for the PID takes the untracked
        path, whose zombie check rejects data of a different holder."""
        if self._tracks.get(t.tgid) is t:
            del self._tracks[t.tgid]
        if not self._retired_gap_pid_overflow and t.tgid not in self._retired_gap_pids:
            if len(self._retired_gap_pids) >= self.max_tracks:
                self._retired_gap_pid_overflow = True
                self._retired_gap_pids.clear()
            else:
                self._retired_gap_pids.add(t.tgid)
        self.recon[f"retired_{reason}"] += 1

    # ------------------------------------------------------------------ Phase 3D.6 layered diagnostics
    def _effective_rcvbuf(self) -> int | None:
        sock = self._sock                         # local reference: the listener may replace/close it
        if sock is None or not hasattr(sock, "effective_rcvbuf"):
            return None
        try:
            return sock.effective_rcvbuf()
        except (OSError, ValueError):
            return None

    def loss_pressure_snapshot(self) -> dict[str, Any]:
        """Phase 3D.6 layered evidence. Loss categories, session baselines, epochs, sequence tracking and queue
        counters are all written under _qlock (loss/epochs/sequence also under _lock), so one _qlock acquisition
        yields a mutually consistent copy of them without waiting for /proc I/O (_qlock is never held across I/O).
        Reconciliation counters are poll-thread-owned and copied separately (approximate relation). Unknown counts
        are None; unsupported features say so; never 0."""
        c = self.c
        with self._qlock:
            li = dict(c.loss_indications)
            sid, base, t_base, d_base = self._session_base
            seq = self._seq.snapshot()
            t_epoch, d_epoch = self._transport_epoch, self._delivery_epoch
            q = {"capacity": self.max_queue, "depth": len(self._out), "enqueued": c.queue_enqueued,
                 "removed": c.queue_removed, "dropped": c.queue_dropped, "high_water": c.queue_high_water,
                 "loss_report_pending": self._loss_pending is not None,
                 "loss_reports_coalesced": c.loss_reports_coalesced}
            reports_delivered = c.loss_reports_delivered
        q["drained"] = q["removed"]
        q["occupancy"] = q["depth"] / self.max_queue if self.max_queue else None
        q["consistent"] = q["enqueued"] == q["removed"] + q["depth"]
        q["after_drain"] = {"delivered": c.queue_delivered, "suppressed_duplicate": c.queue_suppressed_duplicate,
                            "discarded_stale_session": c.queue_discarded_stale_session, "claim_failed": c.queue_claim_failed}
        q["after_drain"]["in_delivery_or_failed"] = q["removed"] - sum(q["after_drain"].values())
        session = {k: li[k] - base.get(k, 0) for k in LOSS_CATEGORIES}
        transport_session = sum(session[k] for k in TRANSPORT_BOUNDARY)
        rc = dict(self.recon)
        work = len(self._recon_work)
        if t_epoch == t_base:
            cur_state = "not_required"
        elif rc["completed_epoch"] == t_epoch:
            cur_state = "complete_with_unresolved" if rc["unresolved_at_completion"] else "complete"
        elif self._recon_target == t_epoch:
            cur_state = "in_progress"
        elif self._recon_target != rc["completed_epoch"]:
            cur_state = "invalidated_by_newer_boundary"
        else:
            cur_state = "pending"
        last = self._last_loss
        return {
            "loss": {"by_category": li, "session": session, "session_id": sid,
                     "lost_notification_count": None,   # unknown: no kernel interface reports how many were lost
                     "known_dropped_observations": li["queue_overflow"],
                     "reports_delivered": reports_delivered},
            "transport": {"enobufs": li["transport_enobufs"], "truncated_datagrams": li["transport_truncation"],
                          "socket_failures": li["socket_failure"],
                          "decode_problems": dict(c.decode_problems),
                          "rcvbuf_requested": self.rcvbuf,
                          "socket_generation": self._sock_gen,
                          "socket_resubscription_boundaries": self._socket_resubscription_boundaries,
                          "interrupted_receives": self._interrupted_receives,
                          # NLMSG_OVERRUN: advisory transport evidence (not expected from CN_PROC; never an epoch)
                          "overrun_messages": c.decode_problems.get("netlink_overrun_message", 0),
                          "socket": self.socket_stats()},
            "sequence": seq,
            "queue": q,
            "epochs": {"transport": t_epoch, "delivery": d_epoch, "session_transport_base": t_base,
                       "session_delivery_base": d_base,
                       "meaning": "boundary generations; not counts of missing notifications"},
            "reconciliation": {**rc, "target_epoch": self._recon_target, "pending_tracks": work,
                               "batch": self.reconcile_batch, "max_attempts": self.reconcile_max_attempts,
                               "outcome": cur_state,
                               "scheduled_work_processed": cur_state in ("complete", "complete_with_unresolved"),
                               "affected_tracks_unresolved_at_completion": rc["unresolved_at_completion"],
                               "all_affected_tracks_resolved": cur_state == "complete",
                               "full_process_inventory_reconstructed": False,
                               "historical_continuity_restored": False},
            "identity_ambiguity": {"retired_gap_pids_retained": len(self._retired_gap_pids),
                                   "guard_overflow_fail_closed": self._retired_gap_pid_overflow},
            "recovery": {"policy": "quiet_period", "recovery_s": self.recovery_s,
                         "last_loss_age_s": None if last is None else max(0.0, self.clock() - last),
                         "transport_connected": self._sock is not None,
                         "collector_status": self.health.status.value
                         if hasattr(self.health.status, "value") else str(self.health.status),
                         "current_state_reconciliation": cur_state,
                         "reconciliation_unresolved_tracks": rc["unresolved_at_completion"],
                         "reconciliation_connection_state_at_completion": (
                             "connected" if self._recon_completed_connected is True else
                             "disconnected" if self._recon_completed_connected is False else None),
                         "socket_resubscription_boundaries": self._socket_resubscription_boundaries,
                         "socket_state": "connected" if self._sock is not None else "unavailable",
                         "full_process_inventory_reconstructed": False,
                         # historical continuity is never restored by reconciliation
                         "historical_continuity": "incomplete" if transport_session else "no_boundary_in_session",
                         "irrecoverable_history": bool(transport_session),
                         "delivery_gaps_in_session": session["queue_overflow"] > 0,
                         "advisory_sequence_gaps_in_session": seq["session"]["discontinuities"] > 0,
                         # Batch 1 keys (kept)
                         "reconciliation_performed": rc["inspected"] > 0,
                         "unreconciled_transport_loss_in_session": transport_session > 0 and cur_state != "complete",
                         "unreconciled_queue_drops_in_session": session["queue_overflow"] > 0,
                         "suspected_sequence_gaps": seq["discontinuities"] > 0}}

    def socket_stats(self, force: bool = False) -> dict[str, Any]:
        """On-demand /proc/net/netlink correlation for the CURRENT socket. Samples are bound to (session, socket
        generation): a cached sample of another socket is never returned as current. Sampling is serialised by a
        leaf lock taken non-blockingly (concurrent callers get the bound cache or 'sampling_in_progress', so the
        rate limit holds); no collector lock is held during the read; never on the listener path."""
        now = self.clock()
        key = (self._session, self._sock_gen)
        cached = self._sock_stats
        if not force and cached is not None and cached[0] == key and now - cached[1] < SOCKET_STATS_MIN_INTERVAL_S:
            return {**cached[2], "source": "cache", "age_s": now - cached[1]}
        if not self._sock_stats_lock.acquire(blocking=False):
            if cached is not None and cached[0] == key:
                return {**cached[2], "source": "cache", "age_s": now - cached[1]}
            return {"status": "sampling_in_progress", "session": key[0], "socket_generation": key[1]}
        try:
            sock = self._sock
            gen = self._sock_gen
            key = (self._session, gen)
            if sock is None:
                r = {"status": "unavailable", "reason": "not connected"}
            elif not hasattr(sock, "identity"):
                r = {"status": "unsupported", "reason": "socket does not expose its identity"}
            else:
                ident = sock.identity()
                if ident is None:
                    r = {"status": "unavailable", "reason": "socket closed or identity temporarily unreadable"}
                else:
                    r = read_netlink_socket_stats(f"{self._proc_root}/net/netlink", ident.get("inode"),
                                                  ident.get("portid"))
            eff = None
            if sock is not None and hasattr(sock, "effective_rcvbuf"):
                try:
                    eff = sock.effective_rcvbuf()
                except (OSError, ValueError):
                    eff = None
            if self._sock is not sock or self._sock_gen != gen:   # replaced while sampling: never mismatched
                r, eff = {"status": "stale_socket_replaced"}, None
            r = {**r, "rcvbuf_effective": eff, "read_at": now, "session": key[0], "socket_generation": gen}
            if r["status"] != "stale_socket_replaced":
                self._sock_stats = (key, now, r)
            return {**r, "source": "fresh", "age_s": 0.0}
        finally:
            self._sock_stats_lock.release()

    def perf_snapshot(self) -> dict[str, Any]:
        """Lock-free snapshot of the Phase 3D.5B instrumentation. Durations are userspace monotonic_ns; nothing here
        is kernel delivery latency or end-to-end detection latency. Disabled -> status "unavailable" (not zeros)."""
        perf = self._perf
        if perf is None:
            return {"enabled": False, "status": "unavailable"}
        c = self.c
        hs = {k: v.snapshot(buckets=True) for k, v in perf.h.items()}
        with self._qlock:                       # exact, mutually consistent queue counters (append/swap only)
            queue = {"depth": perf.queue_depth.value, "high_water": perf.queue_depth.high_water,
                     "capacity": self.max_queue, "inserted": perf.queue_inserted, "removed": perf.queue_removed,
                     "overflow": c.queue_dropped, "consistent": True}
        busy = sum(hs[k]["sum_ns"] for k in ("handle_fork", "handle_exec", "handle_exit"))
        handled = sum(hs[k]["count"] for k in ("handle_fork", "handle_exec", "handle_exit"))
        span = (perf.last_processing_ns - perf.first_processing_ns
                if perf.first_processing_ns is not None and perf.last_processing_ns is not None else None)
        return {
            "enabled": True, "status": "collected", "clock": "time.monotonic_ns (userspace)",
            "architecture": PERF_ARCHITECTURE,
            "notifications": {"datagrams": c.datagrams, "received": c.events, "acks": c.acks,
                              "filtered_threads": c.threads_ignored,
                              "accepted": c.events - c.threads_ignored,
                              "queue_dropped_observations": c.queue_dropped, "loss_indications": c.loss_events},
            "queue": queue,
            "consistency": ("each histogram: seqlock-validated copy ('consistent'); queue: exact under _qlock; "
                            "notification counters and cross-histogram relations: approximate (no global lock)"),
            "throughput": {"notifications_handled": handled,   # includes filtered thread notifications
                           "filtered_notifications_handled": perf.filtered_handled,
                           "lifecycle_notifications_handled": handled - perf.filtered_handled,
                           "handling_busy_ns": busy,
                           "per_busy_second": handled / (busy / 1e9) if busy else None,
                           "processing_span_ns": span,
                           "per_span_second": handled / (span / 1e9) if span else None},
            "grace_scans_deferred": perf.grace_scans_deferred,     # Batch 1 key (= grace.deferred)
            "grace": {"deferred": perf.grace_scans_deferred, "forced_acquisitions": perf.grace_forced_acquisitions,
                      "max_consecutive_deferrals": GRACE_MAX_DEFERRALS,
                      "scan": hs["grace_scan"], "deferral_span": hs["grace_deferral_span"],
                      "parent_lookup": hs["parent_lookup_poll"]},
            "procfs_ns_inside_state_lock": hs["procfs_child"]["sum_ns"] + hs["parent_lookup_listener"]["sum_ns"]
            + hs["parent_lookup_poll"]["sum_ns"],
            "stop": perf.stop,
            "durations": hs}
