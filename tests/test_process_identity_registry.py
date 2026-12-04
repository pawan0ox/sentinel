"""Phase 3D.3: symmetric enriched/unenriched matching in ProcessIdentityRegistry, PID-reuse safety, expiry,
counters, bounded memory, thread safety, and two-collector simulations (poller + event collector, both orders)."""
import os
import shutil
import threading
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import proc_connector as pc

ME = os.getpid()


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


@pytest.fixture
def clk():
    return Clock()


@pytest.fixture
def reg(clk):
    return ProcessIdentityRegistry(clock=clk, unenriched_match_s=5)


# ------------------------------------------------------------------------------------------- symmetric matching
@pytest.mark.parametrize("kind", ["create", "exit"])
def test_unknown_then_known_same_process_suppressed(reg, kind):
    assert reg.claim(kind, 10, None, source="process_events")
    assert not reg.claim(kind, 10, 500, source="process")
    assert reg.stats["suppressed_unenriched_match"] == 1 and reg.stats["suppressed_known_match"] == 0


@pytest.mark.parametrize("kind", ["create", "exit"])
def test_known_then_unknown_same_process_suppressed(reg, kind):
    """The Phase 3D.2 defect: poller first (known starttime), delayed unenriched event second."""
    assert reg.claim(kind, 10, 500, source="process")
    assert not reg.claim(kind, 10, None, source="process_events")
    assert reg.stats["suppressed_known_match"] == 1 and reg.stats["suppressed_unenriched_match"] == 0
    assert reg.suppressed_by_source == {"process_events": 1}


def test_exact_match_preserved(reg):
    assert reg.claim("create", 10, 500) and not reg.claim("create", 10, 500)
    assert reg.claim("exec", 10, 500, "curl", "/usr/bin/curl") and not reg.claim("exec", 10, 500, "curl", "/usr/bin/curl")
    assert reg.stats["suppressed"] == 2 and reg.stats["suppressed_known_match"] == 0


@pytest.mark.parametrize("poller_first", [True, False], ids=["poller-first", "conditional-first"])
def test_pre_boundary_conditional_claim_cannot_match_post_boundary_pid_reuse(reg, poller_first):
    old_generation = reg.continuity_generation()
    reg.continuity_boundary("process_events")
    if poller_first:
        assert reg.claim("create", 71, 900, continuity_generation=reg.continuity_generation(), source="process")
        assert reg.claim("create", 71, None, continuity_generation=old_generation, source="process_events")
    else:
        assert reg.claim("create", 71, None, continuity_generation=old_generation, source="process_events")
        assert reg.claim("create", 71, 900, continuity_generation=reg.continuity_generation(), source="process")
    assert reg.stats["suppressed"] == 0
    assert reg.stats["stale_provenance_claims"] == 1


def test_exact_identity_dedup_survives_unrelated_boundary(reg):
    assert reg.claim("create", 72, 901, source="process_events")
    old_generation = reg.continuity_generation()
    reg.continuity_boundary("another-source")
    assert not reg.claim("create", 72, 901, continuity_generation=old_generation, source="process")
    assert reg.stats["suppressed"] == 1


def test_pid_indices_disable_fuzzy_matching_at_configured_bound(reg):
    bounded = ProcessIdentityRegistry(clock=reg.clock, max_entries=10, max_pid_entries=2)
    assert bounded.claim("create", 80, 1000)
    assert bounded.claim("create", 81, 1001)   # bounded index is full and disables fuzzy matching
    snap = bounded.snapshot()
    assert snap["pid_index_overflow"] == 1
    assert snap["pid_index_entries"] == 0
    assert snap["pid_index_capacity"] == 2
    assert snap["pid_matching_disabled_for_resource_bound"] is True
    assert not bounded.claim("create", 80, 1000)  # exact identity matching stays active
    assert bounded.claim("create", 80, None)      # uncertain identity may duplicate, never suppress by PID


# ------------------------------------------------------------------------------------------- PID reuse
def test_same_pid_different_known_starttimes_both_retained(reg):
    assert reg.claim("create", 10, 500) and reg.claim("create", 10, 900)
    assert reg.claim("exit", 10, 500) and reg.claim("exit", 10, 900)
    assert reg.stats["suppressed"] == 0


def test_pid_reuse_after_exit_unenriched_new_process_retained(reg):
    """Known process exits, PID reused by a process the event source could not enrich: must be emitted."""
    assert reg.claim("create", 10, 500, source="process")
    assert reg.claim("exit", 10, 500, source="process")
    assert reg.claim("create", 10, None, source="process_events")      # new holder: lifecycle moved on
    assert reg.claim("exit", 10, None, source="process_events")
    assert reg.stats["suppressed"] == 0 and reg.stats["pid_match_rejected_lifecycle"] == 2


def test_pid_reuse_after_unenriched_exit_known_new_process_retained(reg):
    """Unenriched process created and exited, PID reused by a process the poller sees: must be emitted."""
    assert reg.claim("create", 10, None) and reg.claim("exit", 10, None)
    assert reg.claim("create", 10, 900)                                   # previously suppressed (pid-only)
    assert reg.claim("exit", 10, 900)
    assert reg.stats["suppressed"] == 0 and reg.stats["pid_match_rejected_lifecycle"] == 2


def test_repeated_unenriched_exact_key_after_lifecycle_change_retained(reg, clk):
    """('create', pid, None) twice is only a duplicate within the same lifecycle (previously: for the whole TTL)."""
    assert reg.claim("create", 10, None) and reg.claim("exit", 10, None)
    clk.t += 60
    assert reg.claim("create", 10, None) and reg.claim("exit", 10, None)
    assert not reg.claim("exit", 10, None)                                # same lifecycle: still a duplicate


def test_two_different_known_starttimes_never_suppressed_even_with_unenriched_in_between(reg):
    assert reg.claim("create", 10, 500)
    assert not reg.claim("create", 10, None)                              # same process (no exit seen)
    assert reg.claim("create", 10, 900)                                   # different known starttime: new
    assert reg.stats["suppressed"] == 1


# ------------------------------------------------------------------------------------------- expiry / bounds
@pytest.mark.parametrize("first,second", [(None, 500), (500, None)])
def test_match_window_expiry_accepts_new_claim(reg, clk, first, second):
    assert reg.claim("create", 10, first)
    clk.t += 6
    assert reg.claim("create", 10, second)
    assert reg.stats["suppressed"] == 0


def test_indices_are_bounded_by_window(reg, clk):
    for pid in range(1000):
        reg.claim("create", pid, None)
        reg.claim("create", pid + 5000, pid)
    clk.t += 6
    reg.claim("create", 999_999, 1)                                       # triggers expiry
    assert len(reg._unenriched) == 0 and len(reg._known) == 1 and len(reg._latest) == 1


def test_ttl_and_eviction_unchanged():
    clk = Clock()
    reg = ProcessIdentityRegistry(ttl_s=10, max_entries=3, clock=clk)
    for i in range(5):
        assert reg.claim("create", i, i)
    assert len(reg) == 3 and reg.stats["evicted"] == 2
    clk.t += 11
    assert reg.claim("create", 4, 4) and reg.stats["expired"] == 3


# ------------------------------------------------------------------------------------------- counters / isolation
def test_counters_and_snapshot(reg):
    reg.claim("create", 1, None, source="process_events")
    reg.claim("create", 1, 11, source="process")                          # unenriched match
    reg.claim("create", 2, 22, source="process")
    reg.claim("create", 2, None, source="process_events")                 # known match
    reg.claim("create", 3, 33, source="process")
    reg.claim("create", 3, 33, source="process_events")                   # exact
    s = reg.snapshot()
    assert (s["claimed"], s["suppressed"], s["suppressed_unenriched_match"], s["suppressed_known_match"]) == (3, 3, 1, 1)
    assert s["suppressed_by_source"] == {"process": 1, "process_events": 2} and s["entries"] == 3


def test_independent_identities_do_not_interfere(reg):
    assert reg.claim("create", 1, 100) and reg.claim("create", 2, None)
    assert reg.claim("create", 3, None) and reg.claim("create", 4, 400)
    assert reg.claim("exit", 1, None) and reg.claim("exit", 4, 400)       # exit is a different kind
    assert reg.stats["suppressed"] == 0


def test_exec_transitions_use_exact_matching_only(reg):
    assert reg.claim("exec", 10, 500, "a", "/a")
    assert reg.claim("exec", 10, None, "a", "/a")                         # no pid-level matching for exec
    assert reg.stats["suppressed_known_match"] == 0


def test_concurrent_claims_emit_each_fact_once():
    reg = ProcessIdentityRegistry()
    results: list[bool] = []
    lock = threading.Lock()

    def worker(st):
        local = [reg.claim("create", pid, st if pid % 2 else None) for pid in range(500)]
        with lock:
            results.extend(local)
    threads = [threading.Thread(target=worker, args=(1000 + i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    # per pid: odd pids have 8 different known starttimes (all legitimate), even pids 8 identical None claims (1 emitted)
    assert sum(results) == 250 * 8 + 250
    assert reg.stats["claimed"] + reg.stats["suppressed"] == 8 * 500


# ------------------------------------------------------------------------------------------- two-collector simulations
def make_proc(root: Path, pid: int, ppid: int, comm: str, start: int, exe=None):
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text(f"{pid} ({comm}) S {ppid} " + " ".join(["0"] * 17) + f" {start} " + " ".join(["0"] * 10))
    (d / "status").write_text("Uid:\t1000\t1000\t1000\t1000\nGid:\t1000\t1000\t1000\t1000\n")
    (d / "cmdline").write_bytes(comm.encode() + b"\x00")
    if exe:
        os.symlink(exe, d / "exe")


@pytest.fixture
def proc(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    (root / "stat").write_text("btime 1700000000\n")
    (root / "uptime").write_text("1.00 0.50\n")
    make_proc(root, 1, 0, "init", 1, "/sbin/init")
    make_proc(root, 100, 1, "bash", 50, "/usr/bin/bash")
    return root


class FakeSocket:
    def __init__(self):
        self.items = [pc.encode_fork(ME, 4242, 1) + pc.encode_exit(4242, 2, status=37 << 8, ppid=ME)]

    def open(self):
        pass

    def recv(self, timeout):
        return self.items.pop(0) if self.items else None

    def close(self):
        pass


class FakeChild:
    pid = 4242

    def wait(self, timeout=None):
        return 0


def event_collector(proc, reg):
    c = ProcessEventCollector(proc, registry=reg, socket_factory=FakeSocket, spawn_probe=FakeChild,
                              self_test_timeout_s=0.5)
    assert c.availability()[0]
    c.health.status = CollectorStatus.RUNNING
    return c


def lifecycle(obs_lists, pid):
    flat = [o for obs in obs_lists for o in obs if o.data["pid"] == pid]
    return ([o for o in flat if o.kind == "proc.exec" and not o.data.get("exec_transition")],
            [o for o in flat if o.kind == "proc.exit"])


def test_poller_first_then_unenriched_event_single_creation_and_exit(proc):
    """Native hybrid scenario: the poller saw the child alive; the listener processed its FORK/EXEC/EXIT only
    after it was reaped (no enrichment possible)."""
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    ev = event_collector(proc, reg)
    make_proc(proc, 500, 100, "snb_proc", 700, "/tmp/snb_proc")
    p1 = poller.poll()                                                    # poller: create (500, 700)
    shutil.rmtree(proc / "500")                                           # exited and reaped
    ev.ingest(pc.encode_fork(100, 500, 10) + pc.encode_exec(500, 11) + pc.encode_exit(500, 12))
    e1 = ev.poll()                                                        # event: create/exit with starttime None
    p2 = poller.poll()                                                    # poller: exit (500, 700)
    creates, exits = lifecycle([p1, e1, p2], 500)
    assert len(creates) == 1 and creates[0].collector == "process" and creates[0].data["starttime"] == 700
    assert len(exits) == 1
    assert reg.stats["suppressed_known_match"] == 1 and reg.stats["suppressed_unenriched_match"] == 1


def test_unenriched_event_first_then_poller_single_creation(proc):
    reg = ProcessIdentityRegistry()
    ev = event_collector(proc, reg)
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    ev.ingest(pc.encode_fork(100, 501, 10) + pc.encode_exec(501, 11))     # /proc not readable yet: unenriched
    e1 = ev.poll()
    make_proc(proc, 501, 100, "snb_proc", 710, "/tmp/snb_proc")
    p1 = poller.poll()
    creates, _ = lifecycle([e1, p1], 501)
    assert len(creates) == 1 and creates[0].collector == "process_events" and creates[0].data["starttime"] is None
    assert reg.stats["suppressed_unenriched_match"] == 1


def test_enriched_event_first_then_poller_exact_suppression(proc):
    reg = ProcessIdentityRegistry()
    ev = event_collector(proc, reg)
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    make_proc(proc, 502, 100, "snb_proc", 720, "/tmp/snb_proc")
    ev.ingest(pc.encode_fork(100, 502, 10) + pc.encode_exec(502, 11))
    e1 = ev.poll()
    p1 = poller.poll()
    creates, _ = lifecycle([e1, p1], 502)
    assert len(creates) == 1 and creates[0].data["starttime"] == 720 and creates[0].data["enrichment"] == "complete"
    assert reg.stats["suppressed_known_match"] == 0 and reg.stats["suppressed_unenriched_match"] == 0


def test_poller_known_process_exits_then_reused_pid_unenriched_event_is_new(proc):
    """PID reuse across collectors: a poller-known process exits (poller claims the exit), the PID is reused by a
    short-lived process the event source cannot enrich. The new process must still be published."""
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    ev = event_collector(proc, reg)
    make_proc(proc, 503, 100, "old", 730, "/bin/old")
    p1 = poller.poll()
    shutil.rmtree(proc / "503")
    p2 = poller.poll()                                                    # poller: exit (503, 730)
    ev.ingest(pc.encode_fork(100, 503, 50) + pc.encode_exec(503, 51) + pc.encode_exit(503, 52))
    e1 = ev.poll()
    creates, exits = lifecycle([p1, p2, e1], 503)
    assert len(creates) == 2 and {c.data["starttime"] for c in creates} == {730, None}
    assert len(exits) == 2 and reg.stats["pid_match_rejected_lifecycle"] == 2


# ------------------------------------------------------------------------------------------- Phase 3D.3 final: L2
class InterleavingClock:
    """Deterministic interleaving: the first clock read (thread A) returns 100.0, then waits until thread B has
    entered claim() and either finished (clock read outside the lock: B overtakes A) or is blocked behind A's lock
    (clock read inside the lock: the bounded wait times out and A proceeds first). Later reads return 100.5."""

    def __init__(self):
        self.calls = 0
        self.a_has_read = threading.Event()
        self.b_entering = threading.Event()
        self.b_done = threading.Event()

    def __call__(self):
        self.calls += 1
        if self.calls == 1:
            self.a_has_read.set()
            assert self.b_entering.wait(5), "thread B never started"
            self.b_done.wait(0.5)        # bounded: only elapses when B cannot overtake (correct behaviour)
            return 100.0
        return 100.5


def test_concurrent_claims_keep_fact_timestamps_chronological_with_sequence():
    """L2: with the clock read outside the lock, thread A (t=100.0) could insert after thread B (t=100.5), leaving
    _facts out of time order (so _expire, which stops at the first unexpired entry, could keep expired facts) and
    sequence order inconsistent with timestamp order."""
    clk = InterleavingClock()
    reg = ProcessIdentityRegistry(clock=clk)
    a = threading.Thread(target=lambda: reg.claim("create", 1, 111, source="A"))
    a.start()
    assert clk.a_has_read.wait(5)

    def b():
        clk.b_entering.set()
        reg.claim("create", 2, 222, source="B")
        clk.b_done.set()
    tb = threading.Thread(target=b)
    tb.start()
    a.join(10); tb.join(10)
    entries = list(reg._facts.values())                       # insertion order: (time, source, seq)
    times = [t for t, _, _ in entries]
    seqs = [s for _, _, s in entries]
    assert times == sorted(times), f"_facts not chronological: {entries}"
    assert seqs == sorted(seqs)
    assert [src for _, src, _ in entries] == ["A", "B"]       # lock order == timestamp order == sequence order


def test_expire_removes_every_expired_fact_in_insertion_order():
    """With chronological insertion, a TTL sweep leaves no expired fact behind a newer one."""
    clk = Clock()
    reg = ProcessIdentityRegistry(ttl_s=10, clock=clk)
    for i in range(5):
        reg.claim("create", i, i)
        clk.t += 1
    clk.t = 1000.0 + 10 + 2.5                                  # facts at 1000..1002 expired, 1003..1004 not
    reg.claim("create", 99, 99)
    assert [k[1] for k in reg._facts] == [3, 4, 99] and reg.stats["expired"] == 3


# ------------------------------------------------------------------------------------------- Phase 3D.3 final: L1
def test_documented_limitation_pid_reuse_with_missed_exit_and_unknown_starttime(reg, clk):
    """DOCUMENTED LIMITATION (not correct identification): process A (pid 10, starttime 500) is created; its EXIT
    is never claimed by either collector; process B reuses pid 10 within the window and can only be claimed without
    a starttime. The registry has no evidence that A ended, so B's creation is suppressed as a duplicate of A."""
    assert reg.claim("create", 10, 500, source="process")            # A
    clk.t += 2                                                        # A exits unobserved; B reuses pid 10
    b_emitted = reg.claim("create", 10, None, source="process_events")
    assert b_emitted is False                                         # B is LOST: limitation, not identification
    assert reg.stats["suppressed_known_match"] == 1


def test_limitation_boundaries_known_starttime_intervening_exit_and_window(clk):
    # (a) B with a different KNOWN starttime is always accepted
    r = ProcessIdentityRegistry(clock=clk, unenriched_match_s=5)
    assert r.claim("create", 10, 500) and r.claim("create", 10, 900)
    # (b) an intervening claimed EXIT of A prevents suppressing B's unknown-starttime creation
    r = ProcessIdentityRegistry(clock=clk, unenriched_match_s=5)
    assert r.claim("create", 10, 500) and r.claim("exit", 10, 500)
    assert r.claim("create", 10, None) and r.stats["pid_match_rejected_lifecycle"] == 1
    # (c) after the matching window, B's unknown-starttime creation is accepted even without an EXIT
    r = ProcessIdentityRegistry(clock=clk, unenriched_match_s=5)
    assert r.claim("create", 10, 500)
    clk.t += 5.001
    assert r.claim("create", 10, None) and r.stats["suppressed"] == 0
