# Phase 3D.5 Batch 2 comparison snapshot v2 (configuration A / D). Identical to
# process_events_instrumentation_only.py (v1, Batch 1, SHA-256 e4b66e53...a1b, original 3D.4 datagram-wide lock
# layout) except ONE line in perf_snapshot(): histogram snapshots include raw buckets (buckets=True) so per-batch
# interval distributions can be derived. Requires the Batch 2 perf_stats.py (snapshot(buckets=...)). Not production.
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
                             decode, supported_platform)
from .process import FIELD_PRESENT, IDENTITY_OUTCOMES, METADATA_FIELDS, OK, InspectResult, ProcessCollector, ProcInfo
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
    loss_epoch: int = 0               # Counters.loss_events at track creation: lets a fork_only observation say that
                                      # loss was reported during the lifetime (uncertainty only; not used for attribution)


@dataclass
class _Pending:
    claim: tuple
    obs: RawObservation
    availability: str = "unavailable"  # observation_availability() of the emitted metadata
    historical: bool = False           # metadata from an earlier enrichment attempt than this emission's event
    tags: tuple = ()                   # LIFECYCLE_KEYS counted if (and only if) the observation is emitted
    t_queued_ns: int | None = None     # Phase 3D.5B: monotonic time the observation entered the output queue


PERF_ARCHITECTURE = "3d4-single-lock"   # lock layout measured by this build (see perf_snapshot)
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
    "poll_lock_wait", "poll_lock_hold",
    "parent_lookup_poll",           # parent lookups for fork-only grace emissions made inside poll()
    "queue_residence",              # observation queued -> removed from the queue by poll()
    "poll_total",                   # whole _poll() duration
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
                 clock: Callable[[], float] = time.monotonic, instrument: bool = True) -> None:
        super().__init__()
        self.health = ProcessEventHealth(self.name)
        self.health.diagnostics = self.diagnostics
        self.proc = ProcessCollector(proc_root, emit_baseline=False)  # reused for inspect()/_data() only
        self.registry = registry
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
        # Diagnostics lock (Phase 3D.4A audit): guards ONLY the metadata-diagnostic counters below plus the legacy
        # enrichment_ok / enrichment_failed / emitted, so a snapshot is internally consistent. Held for a few
        # increments or one copy, never across I/O. Acquisition order: _lock -> _diag_lock (listener); _poll() and
        # diagnostics() take _diag_lock alone; nothing acquires _lock while holding _diag_lock.
        self._diag_lock = threading.Lock()
        self._tracks: dict[int, _Track] = {}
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

    # ------------------------------------------------------------------ availability / namespace self-test
    def availability(self) -> tuple[bool, str]:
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
    def _start(self) -> None:
        self._stop_evt.clear()
        self._thread = threading.Thread(target=self._listen, name="sentinel-cn-proc", daemon=True)
        self._thread.start()

    def _stop(self) -> None:
        t0 = now_ns()
        self._stop_evt.set()
        alive = False
        if self._thread is not None:
            self._thread.join(timeout=2)
            alive = self._thread.is_alive()    # join timed out (e.g. listener inside a slow /proc read)
            self._thread = None
        if self._sock is not None:
            self._sock.close()
            self._sock = None
        if self._perf is not None:
            # observations still queued are NOT delivered by stop(); a later poll() would return them (the
            # runtime does not poll a stopped collector). Reported, never assumed drained.
            self._perf.stop = {"duration_ns": now_ns() - t0, "listener_alive_after_join": alive,
                               "queued_observations_at_stop": len(self._out)}

    def _listen(self) -> None:
        backoff = 0.2
        while not self._stop_evt.is_set():
            try:
                if self._sock is None:
                    self.c.reconnect_attempts += 1
                    sock = self._socket_factory()
                    sock.open()
                    self._sock = sock
                    self.c.reconnects += 1
                    backoff = 0.2
                t0 = now_ns()
                data = self._sock.recv(0.2)
                t1 = now_ns()
                if self._perf is not None:
                    self._perf.h["recv_call"].record(t1 - t0)
                if data:
                    self._recv_return_ns = t1     # listener-owned; consumed by ingest() (signature unchanged)
                    self.ingest(data)
            except ConnectorOverflow:
                self._mark_loss("kernel receive buffer overflow (ENOBUFS)")
            except OSError as exc:
                self.last_error = f"socket failure: {exc}"
                self._mark_loss(f"connector socket failure: {exc}")
                try:
                    if self._sock is not None:
                        self._sock.close()
                except OSError:
                    pass
                self._sock = None
                self._stop_evt.wait(backoff)
                backoff = min(backoff * 2, 5.0)
            except Exception as exc:  # never let the listener die silently
                self.c.listener_errors += 1
                self.last_error = f"{type(exc).__name__}: {exc}"
                self.log.exception("process event listener error")
                self._stop_evt.wait(0.1)

    def _mark_loss(self, reason: str) -> None:
        with self._lock:
            self.c.loss_events += 1
            self._loss_pending = reason

    # ------------------------------------------------------------------ event handling (listener thread)
    def ingest(self, data: bytes, receipt_ns: int | None = None) -> None:
        """Decode one datagram and process its events (public for tests / recorded-data replay). receipt_ns: the
        monotonic_ns time recv() returned (defaults to now)."""
        perf = self._perf
        if receipt_ns is None:
            receipt_ns, self._recv_return_ns = self._recv_return_ns, None
        receipt = receipt_ns if receipt_ns is not None else now_ns()
        now = self.clock()
        t0 = now_ns()
        events, problems = decode(data)
        t1 = now_ns()
        with self._lock:
            t2 = now_ns()
            self.c.datagrams += 1
            for k, v in problems.items():
                self.c.decode_problems[k] = self.c.decode_problems.get(k, 0) + v
            # within a datagram, order by kernel timestamp (stable for missing timestamps)
            order = sorted(range(len(events)), key=lambda i: (events[i].timestamp_ns or 0, i)
                           if not isinstance(events[i], AckEvent) else (0, i))
            self._cur_receipt_ns = receipt
            for i in order:
                self._timed_handle(events[i], now, receipt)
            self._cur_receipt_ns = None
            if perf is not None:
                perf.h["ingest_lock_hold"].record(now_ns() - t2)
        if perf is not None:
            perf.h["decode"].record(t1 - t0)
            perf.h["ingest_lock_wait"].record(t2 - t1)

    def _timed_handle(self, ev, now: float, receipt: int) -> None:
        perf = self._perf
        if perf is None:
            self._handle(ev, now)
            return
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

    def _enrich(self, pid: int, phase: str, expected_starttime: int | None = None, accept=None
                ) -> tuple[ProcInfo | None, dict[str, str], "InspectResult"]:
        """One identity-bound enrichment attempt; returns (info, field outcomes, bound starttime). The starttime is
        returned even when the metadata snapshot was discarded (info None) because it was read from the same process
        instance (see ProcessCollector.inspect_identity); it is the identity of whatever process holds the PID now,
        verified against an earlier event only when expected_starttime is given. Legacy counters keep their meaning:
        enrichment_ok / enrichment_failed["<phase>:<reason>"] count ATTEMPTS by whole-read outcome."""
        t0 = now_ns()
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
            tg = ev.child_tgid
            if tg in self._recent_exit and (ev.timestamp_ns is None or self._recent_exit[tg] is None
                                            or ev.timestamp_ns <= self._recent_exit[tg]):
                self.c.late_fork_after_exit += 1
                return
            old = self._tracks.get(tg)
            parent = ev.parent_tgid

            def accept(start: int, ppid: int, state: str) -> bool:
                # Phase 3D.4D: stop after stat when the FORK's metadata would be discarded anyway — parent exclusion
                # (below) or a duplicate kernel FORK of the already tracked instance. Decisions are unchanged.
                return ppid == parent and not (old is not None and old.starttime == start)
            info, fields, r = self._enrich(tg, "fork", accept=accept)
            st = r.starttime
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
                                      loss_epoch=self.c.loss_events)
            self._bound_tracks()
        elif isinstance(ev, ExecEvent):
            self.c.exec += 1
            tg = ev.tgid
            t = self._tracks.get(tg)
            info, fields, r = self._enrich(tg, "exec", t.starttime if t is not None else None)
            st = r.starttime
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
                           loss_epoch=self.c.loss_events)
                self._tracks[tg] = t
                self._bound_tracks()
                identity_from_this_attempt = st is not None
            elif t.starttime is None and st is not None:
                t.starttime, identity_from_this_attempt = st, True        # identity retained from this attempt
            t.execs += 1
            # previous image name only if the last snapshot still described the image (unknown after a failed EXEC)
            previous = t.info.name if (t.info is not None and t.image_known) else None
            if info is not None:
                if t.created:
                    self._emit_transition(t, info, previous, fields)
                else:
                    t.info, t.created = info, True
                    self._emit_create(t, info, "complete", fields)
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
                                      tags=("transition_image_unknown",))
                else:
                    self._emit_transition(t, None, previous, historical=historical, previous_image=prev_image,
                                          tags=("transition_image_unknown",))
                t.image_known = False
        elif isinstance(ev, ExitEvent):
            self.c.exit += 1
            if ev.is_thread:
                self.c.threads_ignored += 1
                return
            tg = ev.tgid
            self._recent_exit[tg] = ev.timestamp_ns
            if len(self._recent_exit) > 10_000:
                for k in list(self._recent_exit)[:5_000]:
                    del self._recent_exit[k]
            t = self._tracks.pop(tg, None)
            exit_info = None                  # metadata obtained by THIS exit's own attempt (current, not historical)
            exit_identity = False             # starttime obtained by THIS exit's own attempt
            if t is None:
                info, fields, r = self._enrich(tg, "exit")  # zombie: stat still readable until reaped
                info, fields, st = self._exit_subject(info, fields, r)
                t = _Track(tg, st, None, info, now, ev.timestamp_ns, created=True, info_fields=fields)
                exit_info, exit_identity = info, st is not None
            elif t.starttime is None:
                # identity still unknown (vanished at FORK/EXEC): the zombie's stat may be readable now
                info, fields, r = self._enrich(tg, "exit")
                info, fields, st = self._exit_subject(info, fields, r)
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
    def _data(self, t: _Track, info: ProcInfo | None, enrichment: str, **extra) -> dict:
        if info is not None:
            d = self.proc._data(info)
        else:
            d = {"pid": t.tgid, "ppid": None, "name": None, "starttime": t.starttime,
                 "start_time": self.proc.start_time_iso(t.starttime) if t.starttime is not None else None,
                 "ruid": None, "euid": None, "rgid": None, "egid": None, "cmdline": None, "exe": None,
                 "state": None, "self": t.tgid == os.getpid()}
        d.update(source=SOURCE, enrichment=enrichment, kernel_timestamp_ns=t.kernel_ts,
                 identity="pid+starttime" if d.get("starttime") is not None else "pid_only")
        d.update(extra)
        return d

    def _parent_name(self, info: ProcInfo | None) -> str | None:
        """Name of the child's CURRENT parent (``info.ppid`` from the child's latest read), from a fresh
        descriptor-bound stat-only read of /proc/<ppid> (Phase 3D.4E; previously a full inspection, or the tracked
        parent's snapshot, which could be a stale pre-exec image after a failed parent EXEC).

        Exclusion only: a process at that PID that started after the child cannot be its parent (current parents
        are older ancestors, also after reparenting to init or a subreaper), so its name is not used; equal
        starttimes are allowed (clock-tick granularity). A compatible (older) process is NOT verified to be the
        parent: a reused parent PID held by an older unrelated process cannot be excluded."""
        if info is None:
            return None
        t0 = now_ns()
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
        return r.name if key == "name_available" else None

    def _queue(self, claim: tuple, kind: str, data: dict, availability: str = "unavailable",
               historical: bool = False, tags: tuple = ()) -> None:
        if len(self._out) >= self.max_queue:
            self.c.queue_dropped += 1
            self._loss_pending = "internal queue full"
            self.c.loss_events += 1
            return
        perf = self._perf
        if perf is None:
            self._out.append(_Pending(claim, RawObservation(kind, data), availability, historical, tags))
            return
        t = now_ns()
        self._out.append(_Pending(claim, RawObservation(kind, data), availability, historical, tags, t))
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
                     **extra) -> None:
        d = self._data(t, info, enrichment, parent_name=self._parent_name(info), **extra)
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
                         previous_image: dict | None = None, tags: tuple = ()) -> None:
        d = self._data(t, info, "complete" if info else "exec_unavailable", exec_transition=True,
                       previous_name=previous_name, parent_name=self._parent_name(info))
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
        d = self._data(t, info, label, exit_code=ev.exit_code, exit_signal=ev.killed_by_signal)
        d.update(self._historical(t, d, previous_image))
        # historical unless the metadata (or, without metadata, the starttime) came from this exit's own attempt
        historical = (info is not None and info is not exit_info) or (info is None and t.starttime is not None
                                                                        and not exit_identity)
        self._queue(("exit", t.tgid, d["starttime"]), "proc.exit", d,
                    observation_availability(info, fields, d["starttime"]), historical, tags)

    # ------------------------------------------------------------------ poll (runtime thread)
    def _poll(self) -> list[RawObservation]:
        perf = self._perf
        tp0 = now_ns()
        now = self.clock()
        out: list[RawObservation] = []
        with self._lock:
            tl = now_ns()
            self._ctx = "poll"
            # fork-only children past the grace period
            for t in list(self._tracks.values()):
                if not t.created and now - t.received_at >= self.fork_grace_s:
                    if t.fork_info is None:
                        continue  # nothing known yet; reported at EXIT (or pruned)
                    t.created = True
                    self._emit_fork_only(t, True)
                elif now - t.received_at > self.track_ttl_s and t.created:
                    del self._tracks[t.tgid]  # long-lived and fully reported; exit will be enriched from /proc
                    self.c.tracks_pruned += 1
            self._ctx = "listener"
            pending, self._out = list(self._out), deque()
            loss, self._loss_pending = self._loss_pending, None
            if perf is not None:
                td = now_ns()
                perf.queue_removed += len(pending)
                perf.queue_depth.set(0)
                perf.h["poll_lock_hold"].record(td - tl)
        if perf is not None:
            perf.h["poll_lock_wait"].record(tl - tp0)
            for p in pending:
                if p.t_queued_ns is not None:
                    perf.h["queue_residence"].record(td - p.t_queued_ns)
        for p in pending:
            kind, pid, st, *rest = p.claim
            if self.registry is not None and not self.registry.claim(kind, pid, st, *rest, source=SOURCE):
                self.c.duplicates_suppressed += 1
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
        if loss:
            self._last_loss = now
            self.c.reconciliations += 1
            self.health.status = CollectorStatus.DEGRADED
            self.warn(f"event loss: {loss}; the /proc poller reconciles running processes, processes that lived "
                      "only during the gap cannot be recovered")
        elif (self.health.status == CollectorStatus.DEGRADED and self._last_loss is not None
              and now - self._last_loss >= self.recovery_s and self._sock is not None):
            self.health.status = CollectorStatus.RUNNING
        if perf is not None:
            perf.h["poll_total"].record(now_ns() - tp0)
        return out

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
                "rcvbuf": self._sock.effective_rcvbuf() if self._sock is not None and hasattr(
                    self._sock, "effective_rcvbuf") else None,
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
                "perf": self.perf_snapshot()}

    def perf_snapshot(self) -> dict[str, Any]:
        """Lock-free snapshot of the Phase 3D.5B instrumentation. Durations are userspace monotonic_ns; nothing here
        is kernel delivery latency or end-to-end detection latency. Disabled -> status "unavailable" (not zeros)."""
        perf = self._perf
        if perf is None:
            return {"enabled": False, "status": "unavailable"}
        c = self.c
        hs = {k: v.snapshot(buckets=True) for k, v in perf.h.items()}   # v2: buckets for epoch deltas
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
            "queue": {"depth": perf.queue_depth.value, "high_water": perf.queue_depth.high_water,
                      "capacity": self.max_queue, "inserted": perf.queue_inserted, "removed": perf.queue_removed,
                      "overflow": c.queue_dropped},
            "throughput": {"notifications_handled": handled, "handling_busy_ns": busy,
                           "per_busy_second": handled / (busy / 1e9) if busy else None,
                           "processing_span_ns": span,
                           "per_span_second": handled / (span / 1e9) if span else None},
            "grace_scans_deferred": perf.grace_scans_deferred,
            "procfs_ns_inside_state_lock": hs["procfs_child"]["sum_ns"] + hs["parent_lookup_listener"]["sum_ns"]
            + hs["parent_lookup_poll"]["sum_ns"],
            "stop": perf.stop,
            "durations": hs}
