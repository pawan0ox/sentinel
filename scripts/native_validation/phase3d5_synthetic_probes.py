"""Phase 3D.5 deterministic synthetic probes S1-S5 (+ before/after comparison).

Each probe runs against one or more ProcessEventCollector IMPLEMENTATIONS loaded from a file, so the same workload
can exercise the original (pre-3D.5) collector, the instrumentation-only snapshot and the revised collector:

    python scripts/native_validation/phase3d5_synthetic_probes.py \\
        --impl original=/path/to/process_events.py.orig \\
        --impl instrumented=scripts/native_validation/phase3d5_baseline/process_events_instrumentation_only.py \\
        --impl revised=sentinel/collectors/process_events.py --reps 5 --json OUT.json

Synthetic only: fake /proc tree in a temporary directory, synthetic CN_PROC datagrams fed through ingest() (or a
fake socket for S5), delays injected into ProcessCollector.inspect_identity / inspect_stat. Blocking is established
with synchronization gates (threading.Event); a thread is classified "blocked" when it has not completed while the
gate is closed and completes after it opens. Timings are machine-dependent and say nothing about native performance.
Measurements an implementation cannot provide (no perf_snapshot in the original) are reported as None.
"""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
import statistics
import sys
import tempfile
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sentinel.collectors import CollectorStatus, ProcessIdentityRegistry  # noqa: E402
from sentinel.collectors import proc_connector as pc  # noqa: E402

ME = os.getpid()
BLOCK_S = 0.5          # how long a gated thread must stay incomplete to be classified "blocked"


def load_impl(name: str, path: str):
    spec = importlib.util.spec_from_file_location(f"sentinel.collectors._pe_variant_{name}", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def make_proc(root: Path, pid: int, ppid: int, comm: str, start: int, exe: str | None = None) -> None:
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text(f"{pid} ({comm}) S {ppid} " + " ".join(["0"] * 17) + f" {start} " + " ".join(["0"] * 10))
    (d / "status").write_text("Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n")
    (d / "cmdline").write_bytes(comm.encode() + b"\x00")
    if exe:
        if (d / "exe").is_symlink():          # dangling links (fake targets) are "not exists()" but present
            (d / "exe").unlink()
        os.symlink(exe, d / "exe")


def proc_tree(td: Path, tag: str) -> Path:
    root = td / tag
    root.mkdir()
    (root / "stat").write_text("btime 1700000000\n")
    (root / "uptime").write_text("1.00 0.50\n")
    make_proc(root, 1, 0, "init", 1, "/sbin/init")
    make_proc(root, 100, 1, "bash", 50, "/usr/bin/bash")
    return root


class FakeSock:
    def __init__(self):
        self.items = [pc.encode_fork(ME, 4242, 1) + pc.encode_exit(4242, 2, status=37 << 8, ppid=ME)]
        self.closed = False

    def open(self):
        pass

    def recv(self, timeout):
        if self.items:
            return self.items.pop(0)
        time.sleep(min(timeout, 0.005))
        return None

    def close(self):
        self.closed = True


class Child:
    pid = 4242

    def wait(self, timeout=None):
        return 0


CTOR_KW: dict = {}     # per-configuration constructor options (e.g. instrument=False), set by run_all()


def build(mod, root: Path, registry=None, **kw):
    socks = []

    def factory():
        s = FakeSock()
        socks.append(s)
        return s
    c = mod.ProcessEventCollector(root, registry=registry, socket_factory=factory, spawn_probe=Child,
                                  self_test_timeout_s=0.5, **CTOR_KW, **kw)
    ok, why = c.availability()
    assert ok, why
    c.health.status = CollectorStatus.RUNNING
    return c, socks


def perf(c):
    """Collected instrumentation snapshot, or None (unsupported or disabled: measurements unavailable)."""
    p = c.perf_snapshot() if hasattr(c, "perf_snapshot") else None
    return p if p and p.get("enabled") else None


def run_with_timeout(fn, timeout):
    """Run fn in a thread; return (completed_within_timeout, thread, result_box)."""
    box = {}
    th = threading.Thread(target=lambda: box.setdefault("r", fn()), daemon=True)
    th.start()
    th.join(timeout)
    return not th.is_alive(), th, box


def gate_reads(c, attr: str, pid_match):
    real = getattr(c.proc, attr)
    gate, entered = threading.Event(), threading.Event()

    def slow(pid, *a, **kw):
        if pid_match(pid):
            entered.set()
            gate.wait(10)
        return real(pid, *a, **kw)
    setattr(c.proc, attr, slow)
    return gate, entered


def ordering_violations(obs) -> tuple[int, int, dict]:
    """Per pid: creation must precede exit and at most one creation / exit. Returns (violations, duplicates, counts)."""
    seen: dict[int, list[str]] = {}
    for o in obs:
        k = "exit" if o.kind == "proc.exit" else ("transition" if o.data.get("exec_transition") else "create")
        seen.setdefault(o.data["pid"], []).append(k)
    viol = dup = 0
    for seq in seen.values():
        cr, ex = seq.count("create"), seq.count("exit")
        dup += max(cr - 1, 0) + max(ex - 1, 0)
        if "exit" in seq and "create" in seq and seq.index("exit") < seq.index("create"):
            viol += 1
    return viol, dup, {"pids": len(seen)}


# ---------------------------------------------------------------------------------------------------------- S1
def s1_slow_procfs(mod, root: Path) -> dict:
    """An observation is already queued; enrichment of the next notification is blocked inside /proc."""
    c, _ = build(mod, root)
    make_proc(root, 500, 100, "ready", 500, "/bin/ready")
    c.ingest(pc.encode_fork(100, 500, 10) + pc.encode_exec(500, 11))        # queued, not yet polled
    make_proc(root, 600, 100, "slow", 600, "/bin/slow")
    make_proc(root, 700, 100, "next", 700, "/bin/next")
    gate, entered = gate_reads(c, "inspect_identity", lambda p: p == 600)
    a = threading.Thread(target=c.ingest, args=(pc.encode_fork(100, 600, 20) + pc.encode_exec(600, 21),), daemon=True)
    a.start()
    assert entered.wait(5), "gate not reached"
    t0 = time.perf_counter()
    poll_done, pth, pbox = run_with_timeout(c.poll, BLOCK_S)
    poll_ms = (time.perf_counter() - t0) * 1e3
    ing_done, ith, _ = run_with_timeout(lambda: c.ingest(pc.encode_fork(100, 700, 30)), BLOCK_S)
    diag_done, dth, _ = run_with_timeout(c.diagnostics, BLOCK_S)
    gate.set()
    for th in (a, pth, ith, dth):
        th.join(10)
    first = pbox.get("r") or []
    rest = c.poll()
    obs = first + rest
    viol, dup, _ = ordering_violations(obs)
    p = perf(c)
    return {"poll_returned_while_enrichment_blocked": poll_done,
            "poll_ms_while_blocked": round(poll_ms, 2) if poll_done else None,
            "queued_observation_delivered_during_block": any(o.data["pid"] == 500 for o in (first if poll_done else [])),
            "second_datagram_ingested_while_blocked": ing_done,
            "diagnostics_returned_while_blocked": diag_done,
            "observations_total": len(obs), "ordering_violations": viol, "duplicates": dup,
            "ingest_lock_wait_max_ns": p["durations"]["ingest_lock_wait"]["max_ns"] if p else None,
            "queue_high_water": p["queue"]["high_water"] if p else None}


# ---------------------------------------------------------------------------------------------------------- S2
def s2_burst(mod, root: Path, n: int = 60, read_delay: float = 0.002, parent_delay: float = 0.001,
             poll_interval: float = 0.005) -> dict:
    c, _ = build(mod, root)
    for i in range(n):
        make_proc(root, 1000 + i, 100, f"p{i}", 1000 + i, f"/bin/p{i}")
    ri, rs = c.proc.inspect_identity, c.proc.inspect_stat
    c.proc.inspect_identity = lambda pid, *a, **kw: (time.sleep(read_delay), ri(pid, *a, **kw))[1]
    c.proc.inspect_stat = lambda pid, *a, **kw: (time.sleep(parent_delay), rs(pid, *a, **kw))[1]
    datagrams = []
    for i in range(n):
        pid, ts = 1000 + i, 100 + 3 * i
        datagrams += [pc.encode_fork(100, pid, ts), pc.encode_exec(pid, ts + 1), pc.encode_exit(pid, ts + 2)]
    obs, poll_ms, done = [], [], threading.Event()

    def poller():
        while not done.is_set():
            t = time.perf_counter()
            obs.extend(c.poll())
            poll_ms.append((time.perf_counter() - t) * 1e3)
            time.sleep(poll_interval)
    pt = threading.Thread(target=poller, daemon=True)
    t0 = time.perf_counter()
    pt.start()
    for d in datagrams:
        c.ingest(d)
    feed_s = time.perf_counter() - t0
    done.set()
    pt.join(10)
    obs.extend(c.poll())
    wall_s = time.perf_counter() - t0
    viol, dup, _ = ordering_violations(obs)
    p = perf(c)
    pm = sorted(poll_ms)
    return {"notifications": len(datagrams), "observations": len(obs), "ordering_violations": viol,
            "duplicates": dup, "queue_dropped": c.c.queue_dropped, "loss_events": c.c.loss_events,
            "ingest_wall_s": round(feed_s, 4), "throughput_notifications_per_s": round(len(datagrams) / feed_s, 1),
            "polls": len(pm), "poll_ms_median": round(statistics.median(pm), 3) if pm else None,
            "poll_ms_p95": round(pm[max(0, -(-len(pm) * 95 // 100) - 1)], 3) if pm else None,
            "poll_ms_max": round(pm[-1], 3) if pm else None,
            "queue_high_water": p["queue"]["high_water"] if p else None,
            "queue_residence_p50_ns": p["durations"]["queue_residence"]["p50_ns"] if p else None,
            "queue_residence_max_ns": p["durations"]["queue_residence"]["max_ns"] if p else None,
            "ingest_lock_hold_max_ns": p["durations"]["ingest_lock_hold"]["max_ns"] if p else None,
            "ingest_lock_wait_max_ns": p["durations"]["ingest_lock_wait"]["max_ns"] if p else None,
            "poll_lock_wait_max_ns": max(p["durations"][k]["max_ns"] or 0 for k in p["durations"]
                                         if k.startswith("poll_") and k.endswith("_wait")) if p else None,
            "procfs_child_mean_ns": p["durations"]["procfs_child"]["mean_ns"] if p else None,
            "parent_lookup_mean_ns": p["durations"]["parent_lookup_listener"]["mean_ns"] if p else None,
            "grace_scans_deferred": p["grace_scans_deferred"] if p else None}


# ---------------------------------------------------------------------------------------------------------- S3
def s3_parent_delay(mod, root: Path) -> dict:
    c, _ = build(mod, root)
    make_proc(root, 500, 100, "ready", 500, "/bin/ready")
    c.ingest(pc.encode_fork(100, 500, 10) + pc.encode_exec(500, 11))
    make_proc(root, 800, 100, "child", 800, "/bin/child")
    gate, entered = gate_reads(c, "inspect_stat", lambda p: p == 100)
    a = threading.Thread(target=c.ingest, args=(pc.encode_fork(100, 800, 20) + pc.encode_exec(800, 21),), daemon=True)
    a.start()
    assert entered.wait(5), "gate not reached"
    poll_done, pth, pbox = run_with_timeout(c.poll, BLOCK_S)
    make_proc(root, 900, 100, "other", 900, "/bin/other")
    ing_done, ith, _ = run_with_timeout(lambda: c.ingest(pc.encode_fork(100, 900, 30)), BLOCK_S)
    gate.set()
    for th in (a, pth, ith):
        th.join(10)
    first = pbox.get("r") or []
    obs = first + c.poll()
    return {"poll_returned_during_parent_lookup": poll_done,
            "queued_observation_delivered_during_lookup": poll_done and any(o.data["pid"] == 500 for o in first),
            "unrelated_ingest_progress_during_lookup": ing_done,
            "observations_total": len(obs), "child_parent_name": next(
                (o.data.get("parent_name") for o in obs if o.data["pid"] == 800), None)}


# ---------------------------------------------------------------------------------------------------------- S4
# Phase 3D.5 native S4 recovery. The original S4 ran three unpaced busy-spin threads (poll / diagnostics x2) against
# one feeder, equated "feeder not finished within 60 s" with a deadlock, then called poll() from the main thread even
# if the polling thread was still alive (two concurrent poll() callers: outside the collector's single-poller
# contract) and built its report with diagnostics() (collector locks) after a possible hang. S4 is now two probes:
#   s4_concurrent  (A, correctness): lock-step rounds. A Barrier releases feeder, poller and two diagnostic readers
#                  together every round, so every round overlaps ingestion, poll() and diagnostics; each thread does
#                  a bounded unit of work per round, there is no spinning, and every intended operation is counted.
#   s4_stress      (B, contention): free-running workers with explicit cooperative pacing (sleep releases the GIL)
#                  and an explicit completion criterion (feeder finished all notifications before the deadline, every
#                  worker exited, every worker type ran while the feeder was active).
# Both share _s4_finish(): on a missed deadline nothing takes a collector lock, no extra poll() runs, the unfinished
# threads are named, their stacks are captured (sys._current_frames, no locks), and the outcome is classified from
# lock-free progress counters as "deadline_expired_progressing" or "stalled_no_progress" (a stall is a deadlock
# SUSPECT, never a confirmed deadlock). The final drain poll() runs only after the polling thread has exited.
# run_isolated() runs either probe in a child interpreter with a hard timeout and faulthandler stack dumps, so a
# genuinely stuck thread cannot hang the caller.
S4_STALL_WINDOW_S = 1.0


def _s4_setup(mod, root: Path, n: int, slow_enrichment_s: float):
    reg = ProcessIdentityRegistry()
    c, _ = build(mod, root, registry=reg)
    for i in range(n):
        make_proc(root, 2000 + i, 100, f"q{i}", 2000 + i, f"/bin/q{i}")
    if slow_enrichment_s:
        ri = c.proc.inspect_identity
        c.proc.inspect_identity = lambda pid, *a, **kw: (time.sleep(slow_enrichment_s), ri(pid, *a, **kw))[1]
    return c, reg


def _s4_datagrams(i: int):
    pid, ts = 2000 + i, 10 + 3 * i
    return pc.encode_fork(100, pid, ts) + pc.encode_exec(pid, ts + 1), pc.encode_exit(pid, ts + 2)


def _stacks(threads) -> dict:
    frames = sys._current_frames()
    import traceback
    return {t.name: "".join(traceback.format_stack(frames[t.ident])[-8:]) if t.ident in frames else None
            for t in threads if t.is_alive()}


def _s4_finish(c, threads, obs, errors, progress, deadline_t, n, t0, extra) -> dict:
    """Join with the remaining deadline; build a bounded report that takes no collector lock unless all exited."""
    for t in threads:
        t.join(max(0.0, deadline_t - time.monotonic()))
    alive = [t for t in threads if t.is_alive()]
    base = {"expected": 2 * n, "errors": list(errors), "progress": dict(progress), **extra}
    if alive:
        before = dict(progress)
        time.sleep(S4_STALL_WINDOW_S)                       # lock-free progress sample; no collector call
        moved = {k: progress[k] - before[k] for k in progress if progress[k] != before[k]}
        return {**base, "completed": False, "completed_without_deadlock": False,
                "outcome": "deadline_expired_progressing" if moved else "stalled_no_progress",
                "deadlock_confirmed": False, "progress_during_stall_window": moved,
                "unfinished_threads": [t.name for t in alive], "stacks": _stacks(alive),
                "observations": len(obs), "elapsed_s_not_performance": round(time.perf_counter() - t0, 3)}
    try:
        obs.extend(c.poll())  # Final drain after all workers have exited.
        d = c.diagnostics()
    except Exception as exc:
        return {**base, "errors": [*base["errors"], f"final drain: {exc!r}"], "completed": False,
                "completed_without_deadlock": False, "outcome": "final_drain_failed",
                "deadlock_confirmed": False, "unfinished_threads": [], "observations": len(obs)}
    if c.health.errors:
        errors.append(f"collector poll errors: {c.health.errors}: {c.health.last_error}")
        base["errors"] = list(errors)
    em = d["emitted_observations"]
    viol, dup, _ = ordering_violations(obs)
    p = perf(c)
    qok = (p["queue"]["inserted"] == p["queue"]["removed"] + p["queue"]["depth"]) if p else None
    emitted = sum(v["total"] for v in em.values())
    queue = d.get("queue")
    delivery_ok = None if queue is None else (
        queue["consistent"] and queue["depth"] == queue["dropped"] == 0
        and queue["after_drain"]["delivered"] == len(obs)
        and queue["after_drain"]["in_delivery_or_failed"] == 0)
    workers_ok = not errors and progress["feeder_notifications"] == 2 * n
    accounting_ok = len(obs) == emitted == 2 * n and not dup and not viol and qok is not False and delivery_ok is not False
    ok = workers_ok and accounting_ok
    outcome = "completed" if ok else "accounting_failed" if workers_ok else "worker_error_or_incomplete_feed"
    return {**base, "completed": ok, "completed_without_deadlock": ok,
            "outcome": outcome, "deadlock_confirmed": False,
            "unfinished_threads": [], "elapsed_s_not_performance": round(time.perf_counter() - t0, 3),
            "observations": len(obs), "emitted": emitted, "emitted_total_equals_delivered": emitted == len(obs),
            "ordering_violations": viol, "duplicates": dup, "queue_counters_consistent": qok,
            "delivery_accounting_consistent": delivery_ok, "queue_accounting": queue, "stacks": {}}


def _guard(fn, errors, name):
    def run():
        try:
            fn()
        except Exception as exc:
            errors.append(f"{name}: {exc!r}")
    return run


def s4_concurrent(mod, root: Path, n: int = 200, chunk: int = 5, deadline_s: float = 60.0,
                  slow_enrichment_s: float = 0.0, fail_reader_at_round: int | None = None,
                  stall_gate: threading.Event | None = None) -> dict:
    """Correctness probe (A): lock-step rounds, every round overlaps ingest / poll / diagnostics x2."""
    c, reg = _s4_setup(mod, root, n, slow_enrichment_s)
    if stall_gate is not None:                              # deliberate hang inside enrichment (timeout tests)
        ri = c.proc.inspect_identity
        c.proc.inspect_identity = lambda pid, *a, **kw: (stall_gate.wait(), ri(pid, *a, **kw))[1]
    rounds = -(-n // chunk)
    barrier = threading.Barrier(4)
    obs, errors = [], []
    progress = {"feeder_notifications": 0, "feeder_rounds": 0, "polls": 0, "diag_0": 0, "diag_1": 0}
    spans: dict[str, list] = {"feed": [], "poll": [], "diag_0": [], "diag_1": []}
    deadline_t = time.monotonic() + deadline_s

    def wait():
        barrier.wait(max(0.001, deadline_t - time.monotonic()))

    def feed():
        for r in range(rounds):
            wait()
            s = time.perf_counter()
            for i in range(r * chunk, min(n, (r + 1) * chunk)):
                a, b = _s4_datagrams(i)
                c.ingest(a)
                c.ingest(b)
                progress["feeder_notifications"] += 2
            spans["feed"].append((s, time.perf_counter()))
            progress["feeder_rounds"] += 1

    def polls():
        for _ in range(rounds):
            wait()
            s = time.perf_counter()
            obs.extend(c.poll())
            spans["poll"].append((s, time.perf_counter()))
            progress["polls"] += 1

    def diags(k):
        def run():
            for r in range(rounds):
                wait()
                if fail_reader_at_round is not None and k == 0 and r == fail_reader_at_round:
                    barrier.abort()                         # release the others: deliberate worker failure
                    raise RuntimeError("deliberate diagnostic reader failure")
                s = time.perf_counter()
                d = c.diagnostics()
                assert d["emitted_observations"]["create"]["total"] >= 0
                reg.snapshot()
                spans[f"diag_{k}"].append((s, time.perf_counter()))
                progress[f"diag_{k}"] += 1
        return run
    poller = threading.Thread(target=_guard(polls, errors, "poller"), name="s4-poller", daemon=True)
    threads = [threading.Thread(target=_guard(feed, errors, "feeder"), name="s4-feeder", daemon=True), poller,
               threading.Thread(target=_guard(diags(0), errors, "diag_0"), name="s4-diag-0", daemon=True),
               threading.Thread(target=_guard(diags(1), errors, "diag_1"), name="s4-diag-1", daemon=True)]
    t0 = time.perf_counter()
    for t in threads:
        t.start()

    def overlaps(key):
        return sum(1 for (fs, fe), (s, e) in zip(spans["feed"], spans[key]) if s < fe and fs < e)
    res = _s4_finish(c, threads, obs, errors, progress, deadline_t, n, t0,
                     {"probe": "S4A_lockstep", "rounds": rounds})
    res["rounds_completed_by_every_worker"] = min(progress[k] for k in ("feeder_rounds", "polls", "diag_0", "diag_1"))
    res["overlapping_rounds"] = {k: overlaps(k) for k in ("poll", "diag_0", "diag_1")}
    if res["completed"] and res["rounds_completed_by_every_worker"] != rounds:
        res.update(completed=False, completed_without_deadlock=False, outcome="worker_operations_missing")
    return res


def s4_stress(mod, root: Path, n: int = 200, deadline_s: float = 60.0, poll_pace_s: float = 0.0005,
              diag_pace_s: float = 0.002, slow_enrichment_s: float = 0.0, *,
              on_worker_ready=None, before_first_operation=None) -> dict:
    """Run four paced workers with a startup rendezvous and one mid-feed progress checkpoint."""
    if n < 1:
        raise ValueError("stress requires at least one lifecycle")
    c, reg = _s4_setup(mod, root, n, slow_enrichment_s)
    obs, errors = [], []
    stop = threading.Event()
    state = threading.Condition()
    ready = set()
    roles = ("poller", "diag_0", "diag_1")
    overlap = dict.fromkeys(roles, 0)
    feeding = False
    checkpoint_reached = False
    checkpoint_released = False
    progress = dict(feeder_notifications=0, polls=0, polls_during_feed=0,
                    diag_0=0, diag_1=0, diags_during_feed=0)
    deadline_t = time.monotonic() + deadline_s

    def wait_for(predicate, description):
        remaining = max(0, deadline_t - time.monotonic())
        if not state.wait_for(lambda: predicate() or stop.is_set(), remaining):
            raise TimeoutError(description)
        return not stop.is_set()

    def feed():
        nonlocal feeding, checkpoint_reached, checkpoint_released
        with state:
            if not wait_for(lambda: all(role in ready for role in roles), "worker readiness deadline expired"):
                return
            feeding = True
            state.notify_all()
        for i in range(n):
            if stop.is_set():
                return
            if time.monotonic() >= deadline_t:
                raise TimeoutError("feeding deadline expired")
            a, b = _s4_datagrams(i)
            c.ingest(a)
            progress["feeder_notifications"] += 1
            if i == n // 2:
                # The first portion has executed and a real notification remains. No collector lock is held.
                with state:
                    checkpoint_reached = True
                    if not wait_for(lambda: all(overlap.values()), "mid-feed worker progress deadline expired"):
                        return
                    checkpoint_released = True
            c.ingest(b)
            progress["feeder_notifications"] += 1
        if time.monotonic() >= deadline_t:
            raise TimeoutError("feeding deadline expired")

    def worker(role, operation, pace):
        if on_worker_ready is not None:
            on_worker_ready(role)
        with state:
            ready.add(role)
            state.notify_all()
            if not wait_for(lambda: feeding, "feeder startup deadline expired"):
                return
        if before_first_operation is not None:
            before_first_operation(role)
        count_key = "polls" if role == "poller" else role
        during_key = "polls_during_feed" if role == "poller" else "diags_during_feed"
        while not stop.is_set():
            operation()
            with state:
                progress[count_key] += 1
                if feeding:
                    overlap[role] += 1
                    progress[during_key] += 1
                state.notify_all()
            stop.wait(pace)

    def diagnostic():
        d = c.diagnostics()
        assert d["emitted_observations"]["create"]["total"] >= 0
        reg.snapshot()

    def guard(role, fn):
        def run():
            nonlocal feeding
            try:
                fn()
            except Exception as exc:
                with state:
                    errors.append(f"{role}: {exc!r}")
                    stop.set()
                    state.notify_all()
            finally:
                if role == "feeder":
                    with state:
                        feeding = False
                        stop.set()
                        state.notify_all()
        return run

    operations = (
        ("poller", lambda: worker("poller", lambda: obs.extend(c.poll()), poll_pace_s)),
        ("diag_0", lambda: worker("diag_0", diagnostic, diag_pace_s)),
        ("diag_1", lambda: worker("diag_1", diagnostic, diag_pace_s)),
        ("feeder", feed),
    )
    threads = []
    startup_failed = False
    t0 = time.perf_counter()
    for role, fn in operations:
        name = "s4-" + role.replace("_", "-")
        t = threading.Thread(target=guard(role, fn), name=name, daemon=True)
        try:
            t.start()
        except Exception as exc:
            with state:
                errors.append(f"{role}: thread startup failed: {exc!r}")
                startup_failed = True
                stop.set()
                state.notify_all()
            break
        threads.append(t)
    res = _s4_finish(c, threads, obs, errors, progress, deadline_t, n, t0,
                     {"probe": "S4B_paced_stress", "poll_pace_s": poll_pace_s, "diag_pace_s": diag_pace_s})
    if res["unfinished_threads"]:
        # Wake cooperative workers. Avoid taking collector locks on this path.
        stop.set()
        with state:
            state.notify_all()
    res.update(ready={role: role in ready for role in roles}, overlap_by_worker=dict(overlap),
               checkpoint_reached=checkpoint_reached, checkpoint_released=checkpoint_released)
    if not res["unfinished_threads"]:
        if startup_failed:
            res.update(completed=False, completed_without_deadlock=False, outcome="worker_start_failed")
        elif any("deadline expired" in error for error in errors):
            res.update(completed=False, completed_without_deadlock=False, outcome="coordination_deadline_expired")
        elif res["completed"] and not all(overlap.values()):
            res.update(completed=False, completed_without_deadlock=False, outcome="no_overlap_with_feeder")
    return res


def run_isolated(probe: str, impl: str | None = None, timeout_s: float = 120.0, instrument: bool = True,
                 **kw) -> dict:
    """Run one isolated probe, keeping complete child output and a parent-enforced hard deadline."""
    import subprocess

    def decode(value):
        return value.decode(errors="replace") if isinstance(value, bytes) else value or ""

    with tempfile.TemporaryDirectory(prefix="sentinel-s4-") as workdir:
        spec = json.dumps({"probe": probe, "impl": impl or str(ROOT / "sentinel/collectors/process_events.py"),
                           "instrument": instrument, "kw": kw, "workdir": workdir,
                           "dump_after_s": max(0.01, min(timeout_s / 2, timeout_s - 5.0))})
        command = [sys.executable, str(Path(__file__).resolve()), "--s4-child", spec]
        returncode = None
        try:
            child = subprocess.run(command, capture_output=True, text=True, timeout=timeout_s)
            stdout, stderr, returncode = child.stdout, child.stderr, child.returncode
            outcome = "subprocess_failed"
        except subprocess.TimeoutExpired as exc:
            stdout, stderr = decode(exc.stdout), decode(exc.stderr)
            outcome = "subprocess_hard_timeout"
        except OSError as exc:
            stdout, stderr = "", str(exc)
            outcome = "subprocess_start_failed"
    transport = {"returncode": returncode, "timeout_s": timeout_s, "stdout": stdout, "stderr": stderr,
                 "stderr_tail": stderr[-8000:]}
    lines = [line for line in stdout.splitlines() if line.startswith("S4RESULT ")]
    if returncode == 0 and lines:
        try:
            result = json.loads(lines[-1][len("S4RESULT "):])
            if isinstance(result, dict) and {"completed", "outcome", "errors"}.issubset(result):
                return {**result, **transport}
        except ValueError:
            pass
        outcome = "subprocess_invalid_result"
    return {"completed": False, "completed_without_deadlock": False, "outcome": outcome, "errors": [outcome],
            "deadlock_confirmed": False, "expected": 2 * kw.get("n", 200),
            "observations": None, "progress": None, "ready": None, "unfinished_threads": None, **transport}


def _s4_child(spec_json: str) -> int:
    import faulthandler
    spec = json.loads(spec_json)
    faulthandler.dump_traceback_later(spec["dump_after_s"], exit=False)
    mod = load_impl("s4child", spec["impl"])
    CTOR_KW.clear()
    CTOR_KW["instrument"] = bool(spec["instrument"])      # explicit in both directions
    kw = dict(spec["kw"])
    gate = None
    if kw.pop("stall", False):
        gate = threading.Event()                            # never opened in the child: deliberate hang
    fn = {"correctness": s4_concurrent, "stress": s4_stress}[spec["probe"]]
    res = fn(mod, proc_tree(Path(spec["workdir"]), "proc"), **kw, **({"stall_gate": gate} if gate else {}))
    faulthandler.cancel_dump_traceback_later()
    print("S4RESULT " + json.dumps(res, default=str), flush=True)
    os._exit(0)                                             # do not wait for deliberately stuck daemon threads


# ---------------------------------------------------------------------------------------------------------- S5
def s5_shutdown_backlog(mod, root: Path) -> dict:
    c, socks = build(mod, root)
    make_proc(root, 3000, 100, "slow", 3000, "/bin/slow")
    for i in range(1, 6):
        make_proc(root, 3000 + i, 100, f"b{i}", 3000 + i, f"/bin/b{i}")
    c.ingest(pc.encode_fork(100, 3001, 5) + pc.encode_exec(3001, 6))       # one observation queued, undelivered
    gate, entered = gate_reads(c, "inspect_identity", lambda p: p == 3000)
    c._start()                                                              # real listener thread on the fake socket
    sock = c._sock
    sock.items += [pc.encode_fork(100, 3000, 10)] + [pc.encode_fork(100, 3000 + i, 10 + i) for i in range(2, 6)]
    assert entered.wait(5), "listener did not reach the gated read"
    th = c._thread
    t0 = time.perf_counter()
    c.stop()
    stop_s = time.perf_counter() - t0
    alive_after_stop = th.is_alive()
    undelivered_datagrams = len(sock.items)
    gate.set()
    th.join(10)
    p = perf(c)
    return {"stop_duration_s": round(stop_s, 3), "listener_alive_after_stop": alive_after_stop,
            "listener_terminated_after_gate_release": not th.is_alive(), "socket_closed": sock.closed,
            "datagrams_never_received": undelivered_datagrams,
            "reported_stop": p["stop"] if p else None,
            "observations_queued_after_stop": len(c._out)}


# ---------------------------------------------------------------------------------------------------------- S6
class GateLock:
    """State-lock wrapper: the listener's n-th acquisition waits at a barrier before taking the lock."""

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


class _Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def s6_datagram_interleaving(mod, root: Path) -> dict:
    """Poll forced between FORK and EXEC of ONE datagram after the grace period elapsed. Under a datagram-wide lock
    the barrier is never reached between notifications (reported 'interleaving_possible: False')."""
    clk = _Clock()
    c, _ = build(mod, root, clock=clk)
    make_proc(root, 500, 100, "child", 500, "/bin/child")
    g = GateLock(3)                      # 1 = datagram counters (split-lock builds), 2 = FORK, 3 = EXEC
    c._lock = g
    dg = pc.encode_fork(100, 500, 10) + pc.encode_exec(500, 11) + pc.encode_exit(500, 12)

    def listener():
        g.listener = threading.get_ident()
        c.ingest(dg)
    t = threading.Thread(target=listener, daemon=True)
    t.start()
    reached = g.at_gate.wait(1.0)
    between = []
    if reached:
        clk.t += 10
        between = c.poll()
    g.go.set()
    t.join(10)
    obs = between + c.poll()
    k = [(o.kind, bool(o.data.get("exec_transition")), o.data.get("enrichment")) for o in obs]
    viol, dup, _ = ordering_violations(obs)
    return {"interleaving_possible": reached, "observed": k,
            "fork_only_fabricated": any(e == "fork_only" for _, _, e in k),
            "single_creation": sum(1 for kind, tr, _ in k if kind == "proc.exec" and not tr) == 1,
            "ordering_violations": viol, "duplicates": dup}


# ---------------------------------------------------------------------------------------------------------- S7
def _burst(mod, root, n, poll_interval=0.005, max_queue=None, thread_every=10):
    kw = {"max_queue": max_queue} if max_queue else {}
    c, _ = build(mod, root, **kw)
    for i in range(n):
        make_proc(root, 10000 + i, 100, f"s{i}", 10000 + i, f"/bin/s{i}")
    dgs, threads = [], 0
    for i in range(n):
        pid, ts = 10000 + i, 100 + 3 * i
        dgs += [pc.encode_fork(100, pid, ts), pc.encode_exec(pid, ts + 1), pc.encode_exit(pid, ts + 2)]
        if thread_every and i % thread_every == 0:
            dgs.append(pc.encode_fork(pid, pid, ts + 1, child_pid=pid + 500000))      # thread clone (filtered)
            threads += 1
    obs, done = [], threading.Event()

    def poller():
        while not done.is_set():
            obs.extend(c.poll())
            time.sleep(poll_interval)
    pt = threading.Thread(target=poller, daemon=True)
    t0 = time.perf_counter()
    pt.start()
    for d in dgs:
        c.ingest(d)
    feed = time.perf_counter() - t0
    done.set()
    pt.join(10)
    obs.extend(c.poll())
    viol, dup, _ = ordering_violations(obs)
    p = perf(c)
    d = p["durations"] if p else None
    return {"processes": n, "notifications_fed": len(dgs), "filtered_fed": threads,
            "observations": len(obs), "expected_observations": 2 * n,
            "queue_dropped": c.c.queue_dropped, "loss_events": c.c.loss_events,
            "ordering_violations": viol, "duplicates": dup,
            "ingest_wall_s": round(feed, 4), "throughput_notifications_per_s": round(len(dgs) / feed, 1),
            "queue_high_water": p["queue"]["high_water"] if p else None,
            "queue_residence_p95_ns": d["queue_residence"]["p95_ns"] if d else None,
            "state_lock_hold_p95_ns": d["ingest_lock_hold"]["p95_ns"] if d else None,
            "state_lock_wait_max_ns": d["ingest_lock_wait"]["max_ns"] if d else None,
            "lifecycle_handled": (p["throughput"].get("lifecycle_notifications_handled") if p else None)}


def s7_bursts(mod, root: Path) -> dict:
    out = {}
    for n in (100, 500, 1000):
        sub = root / f"b{n}"
        sub.mkdir()
        (sub / "stat").write_text("btime 1700000000\n")
        (sub / "uptime").write_text("1.00 0.50\n")
        make_proc(sub, 1, 0, "init", 1, "/sbin/init")
        make_proc(sub, 100, 1, "bash", 50, "/usr/bin/bash")
        out[f"n{n}"] = _burst(mod, sub, n)
    return out


# ---------------------------------------------------------------------------------------------------------- S8
def s8_slow_consumer(mod, root: Path, n: int = 300, cap: int = 200) -> dict:
    """No polling while 2n observations are produced into a queue of capacity cap."""
    c, _ = build(mod, root, max_queue=cap)
    for i in range(n):
        make_proc(root, 20000 + i, 100, f"c{i}", 20000 + i, f"/bin/c{i}")
    max_len = 0
    for i in range(n):
        pid, ts = 20000 + i, 10 + 3 * i
        c.ingest(pc.encode_fork(100, pid, ts) + pc.encode_exec(pid, ts + 1) + pc.encode_exit(pid, ts + 2))
        max_len = max(max_len, len(c._out))
    obs = c.poll()
    p = perf(c)
    return {"produced": 2 * n, "capacity": cap, "max_queue_length_observed": max_len, "delivered": len(obs),
            "dropped": c.c.queue_dropped, "delivered_plus_dropped": len(obs) + c.c.queue_dropped,
            "loss_events": c.c.loss_events, "status_after_poll": c.health.status.value,
            "perf_inserted": p["queue"]["inserted"] if p else None,
            "perf_overflow": p["queue"]["overflow"] if p else None}


# ---------------------------------------------------------------------------------------------------------- S9
def s9_reuse_under_backlog(mod, root: Path) -> dict:
    """Deterministic PID reuse / late EXEC / late EXIT / failed reads / hybrid dedup, all queued before one poll.
    The observation signature must be identical across implementations (identity logic is unchanged)."""
    import shutil
    reg = ProcessIdentityRegistry()
    c, _ = build(mod, root, registry=reg)
    make_proc(root, 700, 100, "first", 700, "/bin/first")
    c.ingest(pc.encode_fork(100, 700, 10) + pc.encode_exec(700, 11))
    c.ingest(pc.encode_exit(700, 12))
    shutil.rmtree(root / "700")
    make_proc(root, 700, 100, "second", 900, "/bin/second")                 # reuse
    c.ingest(pc.encode_fork(100, 700, 20) + pc.encode_exec(700, 21))
    c.ingest(pc.encode_exec(700, 11))                                       # late EXEC of the first instance
    make_proc(root, 701, 100, "gone", 701, "/bin/gone")
    c.ingest(pc.encode_fork(100, 701, 30))
    shutil.rmtree(root / "701")
    c.ingest(pc.encode_exec(701, 31))                                       # failed read after a known FORK
    c.ingest(pc.encode_exit(701, 32))
    make_proc(root, 702, 100, "polled", 702, "/bin/polled")
    reg.claim("create", 702, 702, source="process")                          # hybrid: poller reported it first
    c.ingest(pc.encode_fork(100, 702, 40) + pc.encode_exec(702, 41))
    c.ingest(pc.encode_exit(700, 50))                                        # late EXIT: tracked second instance
    obs = c.poll()
    sig = [(o.kind, o.data["pid"], o.data.get("starttime"), o.data.get("name"), o.data.get("enrichment"),
            bool(o.data.get("exec_transition"))) for o in obs]
    viol, dup, _ = ordering_violations(obs)
    return {"signature": sig, "duplicates_suppressed": c.c.duplicates_suppressed,
            "attribution": dict(c.c.attribution), "duplicates": dup}


# ---------------------------------------------------------------------------------------------------------- S10
def s10_concurrent_diagnostics(mod, root: Path, n: int = 300) -> dict:
    c, _ = build(mod, root)
    if perf(c) is None:
        return {"status": "unavailable: no instrumentation"}
    for i in range(n):
        make_proc(root, 30000 + i, 100, f"d{i}", 30000 + i, f"/bin/d{i}")
    stop = threading.Event()
    stats = {"snapshots": 0, "validated_hists": 0, "unvalidated_hists": 0, "validated_violations": 0,
             "queue_violations": 0}

    def reader():
        while not stop.is_set():
            p = c.perf_snapshot()
            stats["snapshots"] += 1
            for h in p["durations"].values():
                if h.get("consistent"):
                    stats["validated_hists"] += 1
                    if "buckets" in h and sum(h["buckets"]) != h["count"]:
                        stats["validated_violations"] += 1
                elif "consistent" in h:
                    stats["unvalidated_hists"] += 1
            q = p["queue"]
            if q["inserted"] != q["removed"] + q["depth"]:
                stats["queue_violations"] += 1
    rt = threading.Thread(target=reader, daemon=True)
    rt.start()
    for i in range(n):
        pid, ts = 30000 + i, 10 + 3 * i
        c.ingest(pc.encode_fork(100, pid, ts) + pc.encode_exec(pid, ts + 1) + pc.encode_exit(pid, ts + 2))
        if i % 20 == 0:
            c.poll()
    stop.set()
    rt.join(10)
    c.poll()
    return stats


# ---------------------------------------------------------------------------------------------------------- S11
def s11_shutdown_restart(mod, root: Path) -> dict:
    kw = {"stop_join_timeout_s": 0.3} if "stop_join_timeout_s" in mod.ProcessEventCollector.__init__.__code__.co_varnames else {}
    c = mod.ProcessEventCollector(root, socket_factory=FakeSock, spawn_probe=Child, self_test_timeout_s=0.5,
                                  **CTOR_KW, **kw)
    c.start()
    make_proc(root, 3001, 100, "q", 3001, "/bin/q")
    c.ingest(pc.encode_fork(100, 3001, 5) + pc.encode_exec(3001, 6))
    gate, entered = gate_reads(c, "inspect_identity", lambda p: p == 3000)
    make_proc(root, 3000, 100, "slow", 3000, "/bin/slow")
    c._sock.items.append(pc.encode_fork(100, 3000, 10))
    assert entered.wait(5)
    old = c._thread
    t0 = time.perf_counter()
    c.stop()
    stop_s = time.perf_counter() - t0
    alive = old.is_alive()
    c.start()
    restart_status = c.health.status.value
    live = [t for t in threading.enumerate() if t.name == "sentinel-cn-proc" and t.is_alive()]
    two_listeners = old.is_alive() and c._thread is not None and c._thread is not old and c._thread.is_alive()
    gate.set()
    old.join(10)
    c.stop()
    c.start()
    after = c.poll() if c.health.status.value == "running" else []
    sd = c.diagnostics().get("shutdown")
    c.stop()
    for t in live:
        t.join(5)
    return {"stop_s": round(stop_s, 3), "listener_alive_after_stop": alive,
            "restart_while_alive_status": restart_status, "two_listeners_concurrently": two_listeners,
            "old_session_observations_published_after_restart": len(after),
            "shutdown_diagnostics": sd}


# ---------------------------------------------------------------------------------------------------------- S12
class UnixDgramConnector:
    """SIMULATED connector: AF_UNIX SOCK_DGRAM pair with a small receive buffer. The sender does non-blocking
    sends; EAGAIN means the receive buffer is full (a CN_PROC netlink socket would instead drop and report ENOBUFS;
    this is NOT reproduced)."""

    def __init__(self, rcvbuf=8192):
        import socket
        self.r, self.w = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
        self.r.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, rcvbuf)
        self.w.setblocking(False)
        self.closed = False

    def open(self):
        pass

    def recv(self, timeout):
        import select
        if self.closed:
            raise OSError("closed")
        r, _, _ = select.select([self.r], [], [], timeout)
        return self.r.recv(65536) if r else None

    def close(self):
        if not self.closed:
            self.closed = True
            self.r.close()
            self.w.close()


def s12_socket_pressure(mod, root: Path, n: int = 200, read_delay: float = 0.002, rate_hz: float = 2000.0) -> dict:
    conn = UnixDgramConnector()
    first = {"done": False}

    def factory():
        if not first["done"]:            # self-test socket
            first["done"] = True
            return FakeSock()
        return conn
    c = mod.ProcessEventCollector(root, socket_factory=factory, spawn_probe=Child, self_test_timeout_s=0.5, **CTOR_KW)
    assert c.availability()[0]
    c.health.status = CollectorStatus.RUNNING
    c._sock = conn                       # listener reads the simulated connector
    for i in range(n):
        make_proc(root, 40000 + i, 100, f"u{i}", 40000 + i, f"/bin/u{i}")
    ri = c.proc.inspect_identity
    c.proc.inspect_identity = lambda pid, *a, **kw: (time.sleep(read_delay), ri(pid, *a, **kw))[1]
    c._start()
    sent = eagain = 0
    t0 = time.perf_counter()
    for i in range(n):
        pid, ts = 40000 + i, 10 + 3 * i
        for d in (pc.encode_fork(100, pid, ts), pc.encode_exec(pid, ts + 1)):
            try:
                conn.w.send(d)
                sent += 1
            except BlockingIOError:
                eagain += 1
        target = t0 + (i + 1) / rate_hz
        while time.perf_counter() < target:
            pass
    send_s = time.perf_counter() - t0
    deadline = time.perf_counter() + 30
    while c.c.datagrams < sent and time.perf_counter() < deadline:
        time.sleep(0.01)
    processed_s = time.perf_counter() - t0
    obs = c.poll()
    p = perf(c)
    c.stop()
    return {"simulated": "AF_UNIX dgram, rcvbuf 8192, non-blocking sender; not CN_PROC",
            "offered": 2 * n, "sent": sent, "sender_eagain_buffer_full": eagain,
            "datagrams_processed": c.c.datagrams, "observations": len(obs),
            "offered_rate_hz": 2 * rate_hz, "send_s": round(send_s, 3), "drain_complete_s": round(processed_s, 3),
            "receipt_to_processing_start_max_ns": p["durations"]["receipt_to_processing_start"]["max_ns"] if p else None,
            "recv_call_count": p["durations"]["recv_call"]["count"] if p else None}


def overhead(mod, root: Path, n: int = 1000) -> dict:
    """Per-call cost without injected delays, single thread (no contention): ingest per notification, poll per
    call (empty and with queued observations) and diagnostics(). For builds with the instrument flag, measured with
    instrumentation on and off in the same build, so the difference isolates instrumentation from architecture."""
    for i in range(n):
        make_proc(root, 5000 + i, 100, f"o{i}", 5000 + i, f"/bin/o{i}")
    variants = [("on", {}), ("off", {"instrument": False})] if hasattr(mod, "_Perf") else [("n/a", {})]
    out = {}
    for label, kw in variants:
        c = mod.ProcessEventCollector(root, socket_factory=FakeSock, spawn_probe=Child, self_test_timeout_s=0.5, **kw)
        assert c.availability()[0]
        c.health.status = CollectorStatus.RUNNING
        dgs = []
        for i in range(n):
            pid, ts = 5000 + i, 10 + 3 * i
            dgs += [pc.encode_fork(100, pid, ts), pc.encode_exec(pid, ts + 1), pc.encode_exit(pid, ts + 2)]
        t = time.perf_counter_ns()
        for d in dgs:
            c.ingest(d)
        ing = (time.perf_counter_ns() - t) / len(dgs)
        t = time.perf_counter_ns()
        c.poll()
        poll_full = time.perf_counter_ns() - t
        t = time.perf_counter_ns()
        for _ in range(1000):
            c.poll()
        poll_empty = (time.perf_counter_ns() - t) / 1000
        t = time.perf_counter_ns()
        for _ in range(200):
            c.diagnostics()
        diag = (time.perf_counter_ns() - t) / 200
        out[label] = {"ingest_ns_per_notification": round(ing), "poll_ns_with_queued": poll_full,
                      "poll_ns_empty": round(poll_empty), "diagnostics_ns": round(diag), "notifications": len(dgs)}
    return out


PROBES = {"S1_slow_procfs": s1_slow_procfs, "S2_burst": s2_burst, "S3_parent_delay": s3_parent_delay,
          "S4_concurrent_poll_diagnostics": s4_concurrent, "S4B_paced_stress": s4_stress,
          "S5_shutdown_backlog": s5_shutdown_backlog,
          "S6_datagram_interleaving": s6_datagram_interleaving, "S7_bursts": s7_bursts,
          "S8_slow_consumer": s8_slow_consumer, "S9_reuse_under_backlog": s9_reuse_under_backlog,
          "S10_concurrent_diagnostics": s10_concurrent_diagnostics, "S11_shutdown_restart": s11_shutdown_restart,
          "S12_socket_pressure": s12_socket_pressure, "overhead": overhead}
TIMED = {"S2_burst", "S7_bursts", "S12_socket_pressure", "overhead"}


def summarize(runs: list[dict]) -> dict:
    out = {}
    for k in runs[0]:
        vals = [r[k] for r in runs]
        if all(isinstance(v, dict) for v in vals):
            out[k] = summarize(vals)
        elif all(isinstance(v, (int, float)) and not isinstance(v, bool) for v in vals):
            out[k] = {"median": statistics.median(vals), "min": min(vals), "max": max(vals)}
        else:
            out[k] = vals[0] if all(v == vals[0] for v in vals) else vals
    return out


def run_all(impls: dict[str, str], reps: int, only: list[str] | None = None) -> dict:
    """impls: NAME -> PATH or PATH@off (instrumentation disabled; reported unavailable if unsupported)."""
    res = {"reps": reps, "block_threshold_s": BLOCK_S, "impls": impls, "results": {}}
    for name, spec in impls.items():
        path, _, flag = spec.partition("@")
        mod = load_impl(name, path)
        supports = hasattr(mod, "_Perf")
        r = {"perf_architecture": getattr(mod, "PERF_ARCHITECTURE", None), "instrumentation": (
            "unsupported" if not supports else "off" if flag == "off" else "on")}
        CTOR_KW.clear()
        if flag == "off":
            if not supports:
                res["results"][name] = {**r, "status": "unavailable: implementation has no instrument option"}
                continue
            CTOR_KW["instrument"] = False
        elif supports:
            CTOR_KW["instrument"] = True                    # explicit: never rely on the constructor default
        with tempfile.TemporaryDirectory() as td:
            for pname, fn in PROBES.items():
                if only and pname not in only:
                    continue
                n = reps if pname in TIMED else 1
                runs, failed = [], []
                for i in range(n):
                    try:
                        runs.append(fn(mod, proc_tree(Path(td), f"{pname}-{i}")))
                    except Exception as exc:          # recorded, never silently retried
                        failed.append(f"rep {i}: {type(exc).__name__}: {exc}")
                out = (summarize(runs) if n > 1 else runs[0]) if runs else {}
                r[pname] = {**out, "runs": len(runs), "failed_runs": failed} if n > 1 or failed else out
        CTOR_KW.clear()
        res["results"][name] = r
    return res


def main(argv=None) -> int:
    if argv is None and len(sys.argv) == 3 and sys.argv[1] == "--s4-child":
        return _s4_child(sys.argv[2])
    ap = argparse.ArgumentParser()
    ap.add_argument("--impl", action="append", default=[], help="NAME=PATH to a process_events.py implementation")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--json")
    ap.add_argument("--only", nargs="*", help="probe names to run (default: all)")
    a = ap.parse_args(argv)
    impls = dict(x.split("=", 1) for x in a.impl) or {"revised": str(ROOT / "sentinel/collectors/process_events.py")}
    res = run_all(impls, a.reps, a.only)
    print(json.dumps(res, indent=1, default=str))
    if a.json:
        p = Path(a.json)
        if p.exists():
            raise SystemExit(f"refusing to overwrite {p}")
        p.write_text(json.dumps(res, indent=1, default=str))
    return 0


if __name__ == "__main__":
    sys.exit(main())
