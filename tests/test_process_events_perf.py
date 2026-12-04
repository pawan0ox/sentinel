"""Phase 3D.5B/C/D: bounded performance instrumentation, the split state/queue lock layout, and the ordering,
lifecycle and shutdown properties that layout must preserve. Synchronization is established with gates
(threading.Event), not timing thresholds; the only timeouts are generous upper bounds for "did not complete"."""
import json
import shutil
import sys
import threading
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import process_events as pe
from sentinel.collectors import proc_connector as pc
from sentinel.collectors.perf_stats import NBUCKETS, DurationHist, Gauge

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "native_validation"))
import phase3d5_synthetic_probes as probes  # noqa: E402

ME = probes.ME
make_proc = probes.make_proc
FakeSocket = probes.FakeSock
FakeChild = probes.Child


@pytest.fixture
def proc(tmp_path):
    return probes.proc_tree(tmp_path, "proc")


def collector(root, registry=None, **kw):
    c = ProcessEventCollector(root, registry=registry, socket_factory=FakeSocket, spawn_probe=FakeChild,
                              self_test_timeout_s=0.5, **kw)
    assert c.availability()[0]
    c.health.status = CollectorStatus.RUNNING
    return c


def lifecycle(c, pid, ts, exit_=True):
    c.ingest(pc.encode_fork(100, pid, ts) + pc.encode_exec(pid, ts + 1))
    if exit_:
        c.ingest(pc.encode_exit(pid, ts + 2))


def gate(c, attr, pid):
    real = getattr(c.proc, attr)
    g, entered = threading.Event(), threading.Event()

    def slow(p, *a, **kw):
        if p == pid:
            entered.set()
            g.wait(10)
        return real(p, *a, **kw)
    setattr(c.proc, attr, slow)
    return g, entered


# ------------------------------------------------------------------------------------------ instrumentation
def test_histogram_exact_stats_approximate_percentiles_and_empty():
    h = DurationHist()
    e = h.snapshot()
    assert e["count"] == 0 and all(e[k] is None for k in ("min_ns", "mean_ns", "max_ns", "p50_ns", "p99_ns"))
    vals = [1, 10, 100, 1000, 10_000, 100_000, 1_000_000, 3, 7, 70]
    for v in vals:
        h.record(v)
    s = h.snapshot()
    assert (s["count"], s["sum_ns"], s["min_ns"], s["max_ns"]) == (10, sum(vals), 1, 1_000_000)
    assert s["mean_ns"] == sum(vals) / 10
    true = sorted(vals)
    for p in (50, 90, 95, 99):
        exact = true[-(-10 * p // 100) - 1]
        assert exact <= s[f"p{p}_ns"] <= 2 * exact          # log2 bucket upper bound: within a factor of 2
    assert s["percentile_method"] == "approx_log2_bucket_upper_bound"


def test_histogram_and_gauge_memory_is_bounded():
    h = DurationHist()
    for i in range(100_000):
        h.record(i * 7919)
    h.record(1 << 80)                                       # beyond the last bucket: clamped, not an index error
    h.record(-5)                                            # impossible on a monotonic clock: clamped to 0
    assert len(h.buckets) == NBUCKETS and h.count == 100_002 and h.min == 0
    g = Gauge()
    for v in (3, 9, 2):
        g.set(v)
    assert (g.value, g.high_water) == (2, 9)


def test_perf_counters_queue_and_residence(proc):
    c = collector(proc)
    for i in range(5):
        make_proc(proc, 700 + i, 100, f"w{i}", 900 + i, exe=f"/bin/w{i}")
        lifecycle(c, 700 + i, 10 * i + 10)
    c.ingest(pc.encode_fork(100, 701, 5, child_pid=7777))   # thread clone: received, filtered, not queued
    p = c.perf_snapshot()
    assert p["enabled"] and p["architecture"] == "3d5-split-queue-lock"
    q = p["queue"]
    assert (q["inserted"], q["removed"], q["depth"], q["high_water"], q["overflow"]) == (10, 0, 10, 10, 0)
    d = p["durations"]
    assert d["handle_exec"]["count"] == 5 and d["handle_exit"]["count"] == 5
    assert d["procfs_child"]["count"] >= 5 and d["receipt_to_queued"]["count"] == 10
    obs = c.poll()
    p = c.perf_snapshot()
    assert len(obs) == 10 and (p["queue"]["removed"], p["queue"]["depth"], p["queue"]["high_water"]) == (10, 0, 10)
    assert p["durations"]["queue_residence"]["count"] == 10
    n = p["notifications"]
    assert n["accepted"] == n["received"] - n["filtered_threads"] and n["received"] == c.c.events
    assert n["filtered_threads"] == 1 and p["throughput"]["notifications_handled"] == c.c.events == 16
    assert c.diagnostics()["perf"]["queue"]["inserted"] == 10    # exposed through diagnostics (additive key)


def test_disabled_instrumentation_is_unavailable_and_behaviour_identical(proc):
    a, b = collector(proc), collector(proc, instrument=False)
    for c in (a, b):
        for i in range(3):
            make_proc(proc, 720 + i, 100, f"x{i}", 920 + i, exe=f"/bin/x{i}")
            lifecycle(c, 720 + i, 10 * i + 10)
    oa, ob = a.poll(), b.poll()
    assert [o.data for o in oa] == [o.data for o in ob]
    assert b.perf_snapshot() == {"enabled": False, "status": "unavailable"}
    assert b.diagnostics()["perf"]["status"] == "unavailable"


def test_overflow_accounting_unchanged(proc):
    c = collector(proc, max_queue=2)
    for i in range(3):
        make_proc(proc, 730 + i, 100, f"y{i}", 930 + i, exe=f"/bin/y{i}")
        lifecycle(c, 730 + i, 10 * i + 10, exit_=False)
    p = c.perf_snapshot()
    assert (c.c.queue_dropped, c.c.loss_events, p["queue"]["inserted"], p["queue"]["overflow"]) == (1, 1, 2, 1)
    assert len(c.poll()) == 2 and c.health.status is CollectorStatus.DEGRADED


# ------------------------------------------------------------------------------------------ concurrency
def test_poll_delivers_queued_observations_while_enrichment_blocked(proc):
    c = collector(proc)
    make_proc(proc, 500, 100, "ready", 500, exe="/bin/ready")
    lifecycle(c, 500, 10, exit_=False)
    make_proc(proc, 600, 100, "slow", 600, exe="/bin/slow")
    g, entered = gate(c, "inspect_identity", 600)
    t = threading.Thread(target=c.ingest, args=(pc.encode_fork(100, 600, 20) + pc.encode_exec(600, 21),))
    t.start()
    assert entered.wait(5)
    box = {}
    pt = threading.Thread(target=lambda: box.setdefault("o", c.poll()))
    pt.start()
    pt.join(5)
    assert not pt.is_alive(), "poll() waited for the in-flight /proc read"
    assert [o.data["pid"] for o in box["o"]] == [500]
    assert c.perf_snapshot()["grace_scans_deferred"] == 1
    g.set()
    t.join(5)
    assert [(o.data["pid"], o.data["name"]) for o in c.poll()] == [(600, "slow")]


def test_grace_scan_deferral_is_bounded_and_state_untouched_while_listener_holds_lock(proc):
    """A fork-only child past its grace period: while the state lock is held (in-flight enrichment) poll() skips the
    scan GRACE_MAX_DEFERRALS times without touching the track, then waits for the lock (no starvation)."""
    clock = [1000.0]
    c = collector(proc, clock=lambda: clock[0])
    make_proc(proc, 740, 100, "bash", 940, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 740, 10))
    clock[0] += 10
    held, release = threading.Event(), threading.Event()

    def holder():
        with c._lock:
            held.set()
            release.wait(10)
    h = threading.Thread(target=holder)
    h.start()
    assert held.wait(5)
    for _ in range(pe.GRACE_MAX_DEFERRALS):
        assert c.poll() == [] and not c._tracks[740].created       # deferred, state untouched
    box = {}
    pt = threading.Thread(target=lambda: box.setdefault("o", c.poll()))
    pt.start()
    pt.join(0.3)
    assert pt.is_alive(), "after the bound, poll() must wait for the state lock"
    release.set()
    pt.join(5)
    h.join(5)
    assert [o.data["enrichment"] for o in box["o"]] == ["fork_only"]
    assert c.perf_snapshot()["grace_scans_deferred"] == pe.GRACE_MAX_DEFERRALS


def _s4_require(condition, result, explanation):
    if not condition:
        pytest.fail(f"{explanation}\n{json.dumps(result, indent=2, default=str)}", pytrace=False)


def _assert_s4_correct(r, instrumented=True):
    _s4_require(r["completed"] and r["outcome"] == "completed" and not r["errors"], r, "S4 did not complete")
    _s4_require(r["unfinished_threads"] == [] and r["progress"]["feeder_notifications"] == r["expected"],
                r, "S4 workers or input count differ")
    _s4_require(r["observations"] == r["expected"] and r["duplicates"] == 0 and r["ordering_violations"] == 0,
                r, "S4 observed count, uniqueness or ordering differs")
    _s4_require(r["emitted_total_equals_delivered"] and r["delivery_accounting_consistent"] is True
                and r["queue_counters_consistent"] is (True if instrumented else None),
                r, "S4 queue or emission accounting differs")


@pytest.mark.parametrize("instrument", [True, False])
def test_s4_lockstep_correctness_isolated(instrument):
    """S4A in a child interpreter (hard timeout + faulthandler): every round overlaps ingest, poll() and two
    diagnostic readers; every intended operation runs; delivery, ordering, de-dup and queue accounting are exact."""
    r = probes.run_isolated("correctness", timeout_s=120, instrument=instrument, n=60, chunk=5)
    _assert_s4_correct(r, instrument)
    assert r["rounds_completed_by_every_worker"] == r["rounds"] == 12
    assert all(v > 0 for v in r["overlapping_rounds"].values()), r["overlapping_rounds"]


def test_s4_paced_stress_isolated():
    r = probes.run_isolated("stress", timeout_s=120, n=60)
    _assert_s4_correct(r)
    _s4_require(all(r["ready"].values()) and r["checkpoint_released"] and all(r["overlap_by_worker"].values()),
                r, "S4 paced roles did not all complete work during feed")


def test_s4_lockstep_slow_enrichment(proc):
    mod = probes.load_impl("t_revised", pe.__file__)
    r = probes.s4_concurrent(mod, proc, n=20, chunk=4, slow_enrichment_s=0.002)
    _assert_s4_correct(r)
    assert all(v > 0 for v in r["overlapping_rounds"].values())


def _join_s4_threads():
    for t in threading.enumerate():
        if t.name.startswith("s4-"):
            t.join(10)
            assert not t.is_alive(), f"{t.name} did not finish after cleanup"


def test_s4_worker_failure_is_reported_not_success(proc):
    mod = probes.load_impl("t_revised", pe.__file__)
    r = probes.s4_concurrent(mod, proc, n=20, chunk=4, deadline_s=20, fail_reader_at_round=2)
    assert not r["completed"] and r["outcome"] != "completed"
    assert any("deliberate diagnostic reader failure" in e for e in r["errors"])
    _join_s4_threads()


def test_s4_deadline_is_not_a_deadlock_and_cleanup_is_safe(proc):
    """A stuck enrichment (gate never opened before the deadline): bounded report, unfinished threads named with
    stacks, classified as a stall SUSPECT (never a confirmed deadlock), no extra poll() and no collector lock taken
    for the report; opening the gate afterwards lets every worker exit."""
    mod = probes.load_impl("t_revised", pe.__file__)
    gate = threading.Event()
    try:
        r = probes.s4_concurrent(mod, proc, n=20, chunk=4, deadline_s=1.5, stall_gate=gate)
    finally:
        gate.set()
    assert not r["completed"] and not r["completed_without_deadlock"] and r["deadlock_confirmed"] is False
    assert r["outcome"] == "stalled_no_progress" and "s4-feeder" in r["unfinished_threads"]
    assert "inspect_identity" in r["stacks"]["s4-feeder"] or "<lambda>" in r["stacks"]["s4-feeder"]
    assert r["progress"]["feeder_notifications"] < r["expected"]
    assert "emitted_total_equals_delivered" not in r          # nothing read through collector locks
    _join_s4_threads()


def test_s4_isolated_child_deadline_and_hard_timeout():
    r = probes.run_isolated("correctness", timeout_s=60, n=20, chunk=4, deadline_s=1.5, stall=True)
    assert r["outcome"] == "stalled_no_progress" and not r["completed"] and r["unfinished_threads"]
    h = probes.run_isolated("correctness", timeout_s=4, n=20, chunk=4, deadline_s=60, stall=True)
    assert h["outcome"] == "subprocess_hard_timeout" and not h["completed"] and h["deadlock_confirmed"] is False
    assert "Thread" in h["stderr_tail"]                        # faulthandler stack evidence preserved


@pytest.mark.parametrize("hook,role", [("ready", "diag_1"), ("operation", "poller"),
                                      ("operation", "diag_0"), ("operation", "diag_1")])
def test_s4_paced_waits_for_delayed_workers(proc, hook, role):
    mod = probes.load_impl("t_revised", pe.__file__)
    reached, release = threading.Event(), threading.Event()
    first_operation = threading.Event()
    result = {}

    def delay(worker):
        if worker == role:
            reached.set()
            assert release.wait(5)

    def operation(worker):
        first_operation.set()
        if hook == "operation":
            delay(worker)

    kw = {"on_worker_ready": delay} if hook == "ready" else {}
    controller = threading.Thread(target=lambda: result.update(probes.s4_stress(
        mod, proc, n=12, deadline_s=10, before_first_operation=operation, **kw)))
    controller.start()
    try:
        assert reached.wait(3) and controller.is_alive()
        if hook == "ready":
            assert not first_operation.is_set()
    finally:
        release.set()
        controller.join(12)
    assert not controller.is_alive()
    _assert_s4_correct(result)
    assert result["checkpoint_released"] and result["overlap_by_worker"][role] > 0


def test_s4_paced_worker_startup_failure_is_reported(proc, monkeypatch):
    mod = probes.load_impl("t_revised", pe.__file__)
    start = threading.Thread.start

    def broken(thread):
        if thread.name == "s4-diag-1":
            raise RuntimeError("injected startup failure")
        return start(thread)

    monkeypatch.setattr(threading.Thread, "start", broken)
    r = probes.s4_stress(mod, proc, n=6)
    assert not r["completed"] and r["outcome"] == "worker_start_failed"
    assert "injected startup failure" in r["errors"][0] and r["progress"]["feeder_notifications"] == 0
    _join_s4_threads()


def test_s4_paced_worker_error_releases_checkpoint(proc):
    mod = probes.load_impl("t_revised", pe.__file__)

    def fail(role):
        if role == "diag_1":
            raise RuntimeError("injected worker operation error")

    r = probes.s4_stress(mod, proc, n=10, before_first_operation=fail)
    assert not r["completed"] and not r["checkpoint_released"]
    assert "injected worker operation error" in r["errors"][0]
    _join_s4_threads()


def test_s4_paced_midfeed_deadline_preserves_unfinished_worker(proc):
    mod = probes.load_impl("t_revised", pe.__file__)
    release = threading.Event()

    def stall(role):
        if role == "diag_1":
            release.wait()

    try:
        r = probes.s4_stress(mod, proc, n=10, deadline_s=1.5, before_first_operation=stall)
    finally:
        release.set()
    assert not r["completed"] and not r["checkpoint_released"] and not r["deadlock_confirmed"]
    assert r["checkpoint_reached"] and r["progress"]["feeder_notifications"] < r["expected"]
    assert "s4-diag-1" in r["unfinished_threads"] and r["stacks"]["s4-diag-1"]
    assert "queue_accounting" not in r
    _join_s4_threads()


@pytest.mark.parametrize("defect", ["duplicate", "ordering", "queue"])
def test_s4_paced_rejects_accounting_defects(proc, monkeypatch, defect):
    mod = probes.load_impl("t_revised", pe.__file__)
    if defect == "queue":
        original = mod.ProcessEventCollector.diagnostics

        def diagnostics(c):
            result = original(c)
            result["queue"]["consistent"] = False
            return result
        monkeypatch.setattr(mod.ProcessEventCollector, "diagnostics", diagnostics)
    else:
        monkeypatch.setattr(probes, "ordering_violations",
                            lambda _: (int(defect == "ordering"), int(defect == "duplicate"), []))
    r = probes.s4_stress(mod, proc, n=6)
    assert not r["completed"] and r["outcome"] == "accounting_failed"
    with pytest.raises(pytest.fail.Exception, match='"queue_accounting"'):
        _assert_s4_correct(r)
    _join_s4_threads()


def test_lock_order_is_state_then_queue(proc):
    """_queue() runs with _lock held and takes _qlock; poll's drain holds _qlock alone. Holding _qlock must never
    be followed by taking _lock: a drain proceeds while _lock is held elsewhere."""
    c = collector(proc)
    make_proc(proc, 750, 100, "z", 950, exe="/bin/z")
    lifecycle(c, 750, 10, exit_=False)
    with c._lock:                                   # another thread's in-flight notification
        c._grace_deferrals = 0
        box = {}
        pt = threading.Thread(target=lambda: box.setdefault("o", c.poll()))
        pt.start()
        pt.join(5)
        assert not pt.is_alive() and len(box["o"]) == 1


# ------------------------------------------------------------------------------------------ lifecycle / ordering
def test_loss_indication_with_observations_still_queued(proc):
    c = collector(proc)
    make_proc(proc, 760, 100, "q", 960, exe="/bin/q")
    lifecycle(c, 760, 10)
    c._mark_loss("simulated ENOBUFS")
    obs = c.poll()
    assert [o.kind for o in obs] == ["proc.exec", "proc.exit"]
    assert c.health.status is CollectorStatus.DEGRADED and c.c.loss_events == 1


def test_queue_backlog_during_pid_reuse_keeps_instances_distinct(proc):
    reg = ProcessIdentityRegistry()
    c = collector(proc, registry=reg)
    make_proc(proc, 770, 100, "first", 970, exe="/bin/first")
    lifecycle(c, 770, 10)
    shutil.rmtree(proc / "770")
    make_proc(proc, 770, 100, "second", 990, exe="/bin/second")
    lifecycle(c, 770, 20, exit_=False)               # all queued before any poll
    obs = c.poll()
    assert [(o.kind, o.data["starttime"], o.data["name"]) for o in obs] == [
        ("proc.exec", 970, "first"), ("proc.exit", 970, "first"), ("proc.exec", 990, "second")]
    assert c.c.duplicates_suppressed == 0


def test_burst_ordering_and_no_duplicates_across_interleaved_polls(proc):
    mod = probes.load_impl("t_revised2", pe.__file__)
    r = probes.s2_burst(mod, proc, n=30, read_delay=0.0005, parent_delay=0.0)
    assert r["observations"] == 60 and r["ordering_violations"] == 0 and r["duplicates"] == 0
    assert r["queue_dropped"] == 0 and r["loss_events"] == 0


# ------------------------------------------------------------------------------------------ shutdown
def test_shutdown_under_backlog_is_bounded_and_reported(proc):
    mod = probes.load_impl("t_revised3", pe.__file__)
    r = probes.s5_shutdown_backlog(mod, proc)
    assert r["stop_duration_s"] < 5                                # join(timeout=2) bound
    assert r["listener_alive_after_stop"] and r["reported_stop"]["listener_alive_after_join"]
    assert r["reported_stop"]["queued_observations_at_stop"] == 1  # undelivered work is reported, not assumed drained
    assert r["listener_terminated_after_gate_release"] and r["socket_closed"]


def test_repeated_start_stop_leaves_no_threads(proc):
    c = collector(proc)
    threads = []
    for _ in range(5):
        c._sock = c._sock or FakeSocket()
        c._start()
        threads.append(c._thread)
        c.stop()
        assert c._thread is None and c._sock is None
        assert c.perf_snapshot()["stop"]["listener_alive_after_join"] is False
    assert not any(t.is_alive() for t in threads)
