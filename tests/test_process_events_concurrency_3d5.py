"""Phase 3D.5 Batch 2: interleavings introduced by per-notification state locking, fork-grace fairness, shutdown /
restart lifecycle, and snapshot integrity. Interleavings are forced with a gated lock wrapper (deterministic
barrier between two notifications of one datagram), never with sleeps; timeouts are only upper bounds."""
import shutil
import sys
import threading
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import process_events as pe
from sentinel.collectors import proc_connector as pc
from sentinel.collectors.perf_stats import NBUCKETS, DurationHist, bucket_of, bucket_upper, delta

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "native_validation"))
import phase3d5_synthetic_probes as probes  # noqa: E402

make_proc = probes.make_proc


@pytest.fixture
def proc(tmp_path):
    return probes.proc_tree(tmp_path, "proc")


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def collector(root, registry=None, **kw):
    c = ProcessEventCollector(root, registry=registry, socket_factory=probes.FakeSock, spawn_probe=probes.Child,
                              self_test_timeout_s=0.5, **kw)
    assert c.availability()[0]
    c.health.status = CollectorStatus.RUNNING
    return c


class GateLock:
    """Wraps the collector's state lock. The listener thread's N-th acquisition waits at a barrier (before taking the
    lock), so another thread can run between two notifications of one datagram."""

    def __init__(self, n):
        self._l = threading.Lock()
        self.n, self.count, self.listener = n, 0, None
        self.at_gate, self.go = threading.Event(), threading.Event()

    def acquire(self, blocking=True, timeout=-1):
        if threading.get_ident() == self.listener:
            self.count += 1
            if self.count == self.n:
                self.at_gate.set()
                self.go.wait(10)
        return self._l.acquire(blocking, timeout)

    def release(self):
        self._l.release()

    def locked(self):
        return self._l.locked()

    def __enter__(self):
        self.acquire()
        return self

    def __exit__(self, *exc):
        self.release()


def interleave(c, datagram, between, n):
    """Ingest `datagram` on a listener thread; run `between()` on this thread while the listener is stopped before
    its n-th state-lock acquisition (1 = datagram counters, 2 = first notification, 3 = second, ...)."""
    g = GateLock(n)
    c._lock = g
    box = {}

    def listener():
        g.listener = threading.get_ident()
        c.ingest(datagram)
    t = threading.Thread(target=listener)
    t.start()
    assert g.at_gate.wait(5), "listener did not reach the barrier"
    box["between"] = between()
    g.go.set()
    t.join(5)
    assert not t.is_alive()
    return box["between"]


def kinds(obs):
    return [(o.kind, o.data["pid"], o.data.get("enrichment"), bool(o.data.get("exec_transition"))) for o in obs]


# ------------------------------------------------------------------------------------------ ordering / lifecycle
def test_grace_scan_between_fork_and_exec_of_one_datagram_does_not_fabricate_fork_only(proc):
    """D1: with per-notification locking a poll can run between FORK and EXEC of the same datagram. Even when the
    grace period has elapsed (slow listener), the FORK of the in-flight datagram must not be reported fork-only."""
    clk = Clock()
    c = collector(proc, clock=clk)
    make_proc(proc, 500, 100, "child", 500, "/bin/child")

    def between():
        clk.t += 10                                   # grace period long elapsed while the listener is mid-datagram
        return c.poll()
    first = interleave(c, pc.encode_fork(100, 500, 10) + pc.encode_exec(500, 11), between, 3)
    obs = first + c.poll()
    assert first == []
    assert kinds(obs) == [("proc.exec", 500, "complete", False)]


@pytest.mark.parametrize("second,expected", [
    (lambda p: pc.encode_exit(p, 11), [("proc.exec", "create"), ("proc.exit", None)]),
    (lambda p: pc.encode_exec(p, 11) + pc.encode_exit(p, 12), [("proc.exec", "create"), ("proc.exit", None)]),
])
def test_poll_between_notifications_keeps_single_creation_and_order(proc, second, expected):
    clk = Clock()
    c = collector(proc, clock=clk)
    make_proc(proc, 510, 100, "child", 510, "/bin/child")

    def between():
        clk.t += 10
        return c.poll()
    first = interleave(c, pc.encode_fork(100, 510, 10) + second(510), between, 3)
    obs = first + c.poll()
    got = [(o.kind, "create" if o.kind == "proc.exec" and not o.data.get("exec_transition") else None) for o in obs]
    assert got == expected


def test_poll_delivers_earlier_observation_while_listener_handles_later_notification(proc):
    c = collector(proc)
    make_proc(proc, 520, 100, "a", 520, "/bin/a")
    make_proc(proc, 521, 100, "b", 521, "/bin/b")
    dg = pc.encode_fork(100, 520, 10) + pc.encode_exec(520, 11) + pc.encode_fork(100, 521, 12) + \
        pc.encode_exec(521, 13)
    first = interleave(c, dg, c.poll, 4)          # after FORK+EXEC of 520, before FORK of 521
    assert [o.data["pid"] for o in first] == [520]
    assert [o.data["pid"] for o in c.poll()] == [521]


def test_equal_valid_timestamps_keep_datagram_order(proc):
    c = collector(proc)
    make_proc(proc, 530, 100, "c", 530, "/bin/c")
    c.ingest(pc.encode_fork(100, 530, 7) + pc.encode_exec(530, 7) + pc.encode_exit(530, 7))
    rows = c.poll()
    assert [(o.kind, o.data["kernel_timestamp_ns"]) for o in rows] == [("proc.exec", 7), ("proc.exit", 7)]
    assert rows[0].data["enrichment"] == "complete" and 530 not in c._tracks
    assert rows[0].data.get("fork_observed", True) is True


@pytest.mark.parametrize("tracked", [False, True], ids=["untracked", "tracked"])
def test_zero_timestamps_cannot_create_mutate_or_retire_track(proc, tracked):
    c = collector(proc)
    make_proc(proc, 530, 100, "c", 530, "/bin/c")
    if tracked:
        c.ingest(pc.encode_exec(530, 7))
        assert [o.kind for o in c.poll()] == ["proc.exec"]
    track = c._tracks.get(530)
    version = track.version if track is not None else None

    c.ingest(pc.encode_fork(100, 530, 0) + pc.encode_exec(530, 0) + pc.encode_exit(530, 0))
    assert c.poll() == []
    assert c._tracks.get(530) is track and 530 not in c._recent_exit
    assert c.diagnostics()["attribution"]["invalid_event_timestamp"] == 3
    if track is not None:
        assert (track.starttime, track.version, track.last_event_ts) == (530, version, 7)
        c.ingest(pc.encode_exit(530, 8))
        assert [(o.kind, o.data["starttime"]) for o in c.poll()] == [("proc.exit", 530)]


def test_multiple_execs_one_creation_then_transitions(proc):
    c = collector(proc)
    make_proc(proc, 540, 100, "a", 540, "/bin/a")
    c.ingest(pc.encode_fork(100, 540, 10) + pc.encode_exec(540, 11))
    make_proc(proc, 540, 100, "b", 540, "/bin/b")
    c.ingest(pc.encode_exec(540, 12))
    make_proc(proc, 540, 100, "d", 540, "/bin/d")
    c.ingest(pc.encode_exec(540, 13))
    obs = c.poll()
    assert [(o.data["name"], bool(o.data.get("exec_transition"))) for o in obs] == [
        ("a", False), ("b", True), ("d", True)]
    assert obs[2].data["previous_name"] == "b"


def test_delayed_exit_against_newer_pid_holder_and_backlog(proc):
    """PID reused while observations are still queued; a delayed EXIT of the old instance must not be attributed to
    the new holder's identity (the new holder is not a zombie: exit_not_zombie exclusion)."""
    reg = ProcessIdentityRegistry()
    c = collector(proc, registry=reg)
    make_proc(proc, 550, 100, "old", 550, "/bin/old")
    c.ingest(pc.encode_fork(100, 550, 10) + pc.encode_exec(550, 11))
    c.poll()                                        # old instance reported; track pruned only via EXIT
    c._tracks.clear()                               # its EXIT notification was lost; tracking gone
    shutil.rmtree(proc / "550")
    make_proc(proc, 550, 100, "new", 990, "/bin/new")
    c.ingest(pc.encode_exit(550, 20))               # delayed EXIT of the OLD instance arrives now
    (o,) = c.poll()
    assert o.kind == "proc.exit" and o.data["starttime"] is None and o.data["name"] is None
    assert c.c.attribution["exit_not_zombie"] == 1


def test_registry_suppression_with_overlapping_poll_and_processing(proc):
    reg = ProcessIdentityRegistry()
    c = collector(proc, registry=reg)
    make_proc(proc, 560, 100, "h", 560, "/bin/h")
    assert reg.claim("create", 560, 560, source="process")        # poller reported it first (hybrid)

    def between():
        return c.poll()
    first = interleave(c, pc.encode_fork(100, 560, 10) + pc.encode_exec(560, 11) + pc.encode_exit(560, 12),
                       between, 4)                                  # between EXEC and EXIT
    obs = first + c.poll()
    assert [o.kind for o in obs] == ["proc.exit"] and c.c.duplicates_suppressed == 1


def test_loss_indication_while_lifecycle_incomplete(proc):
    c = collector(proc)
    make_proc(proc, 570, 100, "l", 570, "/bin/l")
    c.ingest(pc.encode_fork(100, 570, 10))                         # FORK only: lifecycle incomplete
    c._mark_loss("simulated")
    assert c.poll() == [] and c.health.status is CollectorStatus.DEGRADED
    c.ingest(pc.encode_exec(570, 11) + pc.encode_exit(570, 12))
    assert [o.kind for o in c.poll()] == ["proc.exec", "proc.exit"]


def test_queue_overflow_between_creation_and_exit(proc):
    c = collector(proc, max_queue=1)
    make_proc(proc, 580, 100, "o", 580, "/bin/o")
    c.ingest(pc.encode_fork(100, 580, 10) + pc.encode_exec(580, 11) + pc.encode_exit(580, 12))
    obs = c.poll()
    assert [o.kind for o in obs] == ["proc.exec"]                  # exit dropped, counted, loss reported
    assert c.c.queue_dropped == 1 and c.health.status is CollectorStatus.DEGRADED
    assert c.perf_snapshot()["queue"]["overflow"] == 1


# ------------------------------------------------------------------------------------------ fork-grace fairness
def test_grace_deferral_counter_metrics_and_forced_acquisition(proc):
    clk = Clock()
    c = collector(proc, clock=clk)
    make_proc(proc, 590, 100, "bash", 590, "/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 590, 10))
    clk.t += 10
    held, release = threading.Event(), threading.Event()

    def holder():
        with c._lock:
            held.set()
            release.wait(10)
    h = threading.Thread(target=holder)
    h.start()
    assert held.wait(5)
    for i in range(pe.GRACE_MAX_DEFERRALS):
        assert c.poll() == [] and c._grace_deferrals == i + 1
    box = {}
    t = threading.Thread(target=lambda: box.setdefault("o", c.poll()))
    t.start()
    t.join(0.3)
    assert t.is_alive()                              # the (N+1)-th poll performs a blocking acquisition
    release.set()
    t.join(5)
    h.join(5)
    assert [o.data["enrichment"] for o in box["o"]] == ["fork_only"] and c._grace_deferrals == 0
    g = c.perf_snapshot()["grace"]
    assert g["deferred"] == pe.GRACE_MAX_DEFERRALS and g["forced_acquisitions"] == 1
    assert g["deferral_span"]["count"] == 1 and g["scan"]["count"] >= 1
    assert c.poll() == []                            # not reported twice


# ------------------------------------------------------------------------------------------ shutdown / restart
def started(proc, **kw):
    c = ProcessEventCollector(proc, socket_factory=probes.FakeSock, spawn_probe=probes.Child, self_test_timeout_s=0.5,
                              stop_join_timeout_s=0.3, **kw)
    c.start()
    assert c.health.status is CollectorStatus.RUNNING
    return c


def block_listener(c, proc, pid=600):
    make_proc(proc, pid, 100, "slow", pid, "/bin/slow")
    g, entered = threading.Event(), threading.Event()
    real = c.proc.inspect_identity

    def slow(p, *a, **kw):
        if p == pid:
            entered.set()
            g.wait(10)
        return real(p, *a, **kw)
    c.proc.inspect_identity = slow
    c._sock.items.append(pc.encode_fork(100, pid, 10) + pc.encode_exec(pid, 11))
    assert entered.wait(5)
    return g


def listeners():
    return [t for t in threading.enumerate() if t.name == "sentinel-cn-proc" and t.is_alive()]


def test_timed_out_stop_is_reported_restart_refused_late_completion_not_published(proc):
    before = len(listeners())
    c = started(proc)
    make_proc(proc, 610, 100, "q", 610, "/bin/q")
    c.ingest(pc.encode_fork(100, 610, 5) + pc.encode_exec(610, 6))      # queued, never polled in this session
    g = block_listener(c, proc)
    sock = c._sock
    c.stop()
    s = c.diagnostics()["shutdown"]
    last = s["last_stop"]
    assert last["listener_alive"] and last["in_flight"] and last["queued_observations"] == 1
    assert last["socket"] == "close_deferred_to_listener" and not sock.closed
    assert "incomplete" in c.health.detail
    c.start()                                                            # restart while old listener alive
    assert c.health.status is CollectorStatus.UNAVAILABLE and c.diagnostics()["shutdown"]["restart_refused"] == 1
    assert len(listeners()) == before + 1                                # no second listener
    g.set()                                                              # late completion of the old enrichment
    c._thread.join(5)
    assert not c._thread.is_alive() and sock.closed                      # listener closed the socket it owned
    assert c.diagnostics()["shutdown"]["late_completions_after_stop"] == 1
    assert c.c.loss_events == 0                                          # closing was not reported as loss
    c.stop()                                                             # repeated stop: safe, now complete
    assert c.diagnostics()["shutdown"]["last_stop"]["listener_alive"] is False
    c.start()                                                            # restart now allowed
    assert c.health.status is CollectorStatus.RUNNING
    assert c.poll() == []                                                # old-session observations not published
    sd = c.diagnostics()["shutdown"]
    assert sd["stale_session_observations_discarded"] == 2                 # queued 610 + late-completed 600
    assert sd["previous_session_tracks_dropped"] == 2                       # 610 and 600: tracked until their EXIT
    c.stop()
    assert len(listeners()) == before


def test_stop_after_listener_error_and_restart_after_clean_stop(proc, monkeypatch):
    c = started(proc)

    def boom(data):
        raise RuntimeError("bug")
    monkeypatch.setattr(c, "ingest", boom)
    c._sock.items.append(b"\x00" * 60)
    for _ in range(200):
        if c.c.listener_errors:
            break
        threading.Event().wait(0.01)
    c.stop()
    assert c.c.listener_errors >= 1 and c.diagnostics()["shutdown"]["last_stop"]["listener_alive"] is False
    monkeypatch.undo()
    for _ in range(3):
        c.start()
        assert c.health.status is CollectorStatus.RUNNING
        c.stop()
        assert c._thread is None and c.diagnostics()["shutdown"]["last_stop"]["socket"] in ("closed_by_listener",
                                                                                             "closed")
    assert c.diagnostics()["shutdown"]["stop_requests"] == 4


def test_stop_during_blocked_receive_closes_without_loss(proc):
    c = started(proc)                     # FakeSock.recv blocks briefly in a loop: a "blocked receive"
    c.stop()
    assert c.diagnostics()["shutdown"]["last_stop"]["listener_alive"] is False and c.c.loss_events == 0


def test_stop_never_started_and_double_stop(proc):
    c = collector(proc)
    c.stop()
    c.stop()
    assert c.diagnostics()["shutdown"]["stop_requests"] == 2


# ------------------------------------------------------------------------------------------ instrumentation integrity
def test_bucket_boundaries_zero_and_saturation():
    assert bucket_of(0) == 0 and bucket_of(1) == 1 and bucket_of(2) == 2 and bucket_of(3) == 2
    assert bucket_of(4) == 3 and bucket_of(1023) == 10 and bucket_of(1024) == 11
    assert bucket_of(1 << 200) == NBUCKETS - 1 and bucket_upper(0) == 0 and bucket_upper(3) == 7
    h = DurationHist()
    for v in (0, 0, 1 << 70):
        h.record(v)
    s = h.snapshot(buckets=True)
    assert s["buckets"][0] == 2 and s["buckets"][63] == 1 and s["max_ns"] == 1 << 70 and s["p50_ns"] == 0
    assert s["consistent"]


def test_snapshot_detects_in_progress_write():
    h = DurationHist()
    h.record(5)
    h.seq += 1                                   # simulate a writer stopped mid-record
    assert h.snapshot()["consistent"] is False
    h.seq += 1
    assert h.snapshot()["consistent"] is True


def test_concurrent_writer_and_snapshots_are_consistent_when_validated():
    h = DurationHist()
    stop = threading.Event()

    def writer():
        i = 0
        while not stop.is_set():
            h.record(i % 5000)
            i += 1
    t = threading.Thread(target=writer)
    t.start()
    bad = validated = 0
    for _ in range(3000):
        s = h.snapshot(buckets=True)
        if s["consistent"]:
            validated += 1
            if sum(s["buckets"]) != s["count"] or (s["count"] and not s["min_ns"] <= s["mean_ns"] <= s["max_ns"]):
                bad += 1
    stop.set()
    t.join(5)
    assert validated > 0 and bad == 0


def test_interval_delta_uses_bucket_counts():
    h = DurationHist()
    for v in (10, 20):
        h.record(v)
    a = h.snapshot(buckets=True)
    for v in (1000, 3000, 5000):
        h.record(v)
    b = h.snapshot(buckets=True)
    d = delta(a, b)
    assert d["count"] == 3 and d["sum_ns"] == 9000 and d["min_ns"] is None and d["max_ns"] is None
    assert 3000 <= d["p50_ns"] <= 6000 and d["interval"]
    with pytest.raises(ValueError):
        delta(b, a)


def test_denominators_distinguish_filtered_and_lifecycle_notifications(proc):
    c = collector(proc)
    make_proc(proc, 620, 100, "d", 620, "/bin/d")
    c.ingest(pc.encode_fork(100, 620, 10) + pc.encode_exec(620, 11))
    c.ingest(pc.encode_fork(100, 620, 12, child_pid=6201))          # thread clone (filtered)
    t = c.perf_snapshot()["throughput"]
    assert t["notifications_handled"] == 3 and t["lifecycle_notifications_handled"] == 2
    assert t["filtered_notifications_handled"] == 1
    assert c.perf_snapshot()["queue"]["consistent"] is True


def test_disabled_instrumentation_takes_no_timestamps(proc, monkeypatch):
    c = collector(proc, instrument=False)
    make_proc(proc, 630, 100, "e", 630, "/bin/e")
    calls = []
    monkeypatch.setattr(pe, "now_ns", lambda: calls.append(1) or 0)
    c.ingest(pc.encode_fork(100, 630, 10) + pc.encode_exec(630, 11) + pc.encode_exit(630, 12))
    assert len(c.poll()) == 2
    assert calls == [] and c.diagnostics()["perf"] == {"enabled": False, "status": "unavailable"}


def _race_stop_into_read(c, obj, attr):
    """Arm `obj` so that the poll thread's first read of `attr` (inside _deliver's check) returns the PRE-stop value
    after starting a concurrent stop() and giving it up to 0.5 s to complete: the write that follows the check is
    then based on a stale read (forced check-then-write interleaving). With the status lock, stop() blocks."""
    state = {"armed": True, "stopper": None}
    poll_thread = threading.current_thread()

    class Racing(type(obj)):
        def __getattribute__(self, name):
            if name == attr and state["armed"] and threading.current_thread() is poll_thread:
                state["armed"] = False
                value = object.__getattribute__(self, name)
                t = threading.Thread(target=c.stop)
                state["stopper"] = t
                t.start()
                t.join(0.5)
                return value
            return object.__getattribute__(self, name)
    obj.__class__ = Racing
    return state


def test_loss_degradation_racing_stop_cannot_overwrite_stopped(proc):
    c = collector(proc)
    c._mark_loss("simulated")
    state = _race_stop_into_read(c, c.health, "status")       # loss branch: the status check
    c._poll()                                           # _deliver: loss branch reads status, stop() races in
    state["stopper"].join(5)
    assert not state["stopper"].is_alive()
    assert c.health.status is CollectorStatus.STOPPED


def test_recovery_to_running_racing_stop_cannot_overwrite_stopped(proc):
    clk = Clock()
    c = collector(proc, clock=clk)
    c.health.status = CollectorStatus.DEGRADED
    c._last_loss = clk.t - 100                          # recovery_s elapsed, socket present: recovery branch
    state = _race_stop_into_read(c, c, "_sock")         # last operand of the recovery check
    c._poll()
    state["stopper"].join(5)
    assert c.health.status is CollectorStatus.STOPPED


def test_recovery_and_degradation_still_work_without_stop(proc):
    clk = Clock()
    c = collector(proc, clock=clk)
    c._mark_loss("simulated")
    c.poll()
    assert c.health.status is CollectorStatus.DEGRADED
    clk.t += 100
    c.poll()
    assert c.health.status is CollectorStatus.RUNNING
