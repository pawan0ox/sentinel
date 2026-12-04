"""Phase 3D.4A post-implementation audit: R2 probe injection point (A1), diagnostic snapshot consistency under
concurrency (A2) and emitted-payload vs availability-classification agreement on every emission path (A3)."""
import os
import shutil
import sys
import threading
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import proc_connector as pc

ROOT = Path(__file__).resolve().parents[1]
ME = os.getpid()
CONTRACT_KEYS = ("name", "starttime", "ppid", "ruid", "euid", "rgid", "egid", "cmdline", "exe")


def make_proc(root: Path, pid: int, ppid: int, comm: str, start: int, uid=1000, state="S", exe=None, cmdline=None):
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    (d / "stat").write_text(f"{pid} ({comm}) {state} {ppid} " + " ".join(["0"] * 17) + f" {start} " + " ".join(["0"] * 10))
    (d / "status").write_text(f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (d / "cmdline").write_bytes((comm.encode() + b"\x00-x\x00") if cmdline is None else cmdline)
    link = d / "exe"
    if link.is_symlink():
        link.unlink()
    if exe:
        os.symlink(exe, link)


@pytest.fixture
def proc(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    (root / "stat").write_text("btime 1700000000\n")
    (root / "uptime").write_text("1.00 0.50\n")
    make_proc(root, 1, 0, "init", 1, uid=0, exe="/sbin/init")
    make_proc(root, 100, 1, "bash", 50, exe="/usr/bin/bash")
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


def collector(proc, registry=None):
    c = ProcessEventCollector(proc, registry=registry, socket_factory=FakeSocket, spawn_probe=FakeChild,
                              self_test_timeout_s=0.5)
    assert c.availability()[0]
    c.health.status = CollectorStatus.RUNNING
    return c


def assert_invariants(d):
    for stage, a in d["enrichment_attempts"].items():
        assert a["total"] == a["complete"] + a["partial"] + a["unavailable"], (stage, a)
        for field, outcomes in d["enrichment_fields"][stage].items():
            assert sum(outcomes.values()) == a["total"], (stage, field, outcomes, a)
    for kind, e in d["emitted_observations"].items():
        assert e["total"] == e["complete"] + e["partial"] + e["unavailable"], (kind, e)
        assert 0 <= e["historical"] <= e["total"], (kind, e)
    em, eo = d["emitted"], d["emitted_observations"]
    assert em.get("proc.exec", 0) == eo["create"]["total"] + eo["exec_transition"]["total"]
    assert em.get("proc.exit", 0) == eo["exit"]["total"]
    att = d["enrichment_attempts"].values()
    assert d["enrichment_ok"] == sum(a["complete"] + a["partial"] for a in att)
    assert sum(d["enrichment_failed"].values()) == sum(a["unavailable"] for a in att)


def classify_payload_complete(data):
    return all(data.get(k) is not None for k in CONTRACT_KEYS)


# ------------------------------------------------------------------------------------------------ A1
def test_r2_probe_delay_reaches_the_real_enrichment_path(tmp_path):
    sys.path.insert(0, str(ROOT / "scripts" / "native_validation"))
    try:
        import phase3d2_synthetic_probes as probes
    finally:
        sys.path.pop(0)
    root = tmp_path / "r2"
    root.mkdir()
    (root / "stat").write_text("btime 1700000000\n")
    (root / "uptime").write_text("1.00 0.50\n")
    probes.make_proc(root, 1, 0, "init", 1, "/sbin/init")
    probes.make_proc(root, 100, 1, "bash", 50, "/usr/bin/bash")
    res = probes.probe_r2_lock_during_proc_reads(root)
    assert res["intercepted_reads"] == 10                         # every FORK enrichment went through the delay
    # Phase 3D.5C: poll() drains the output queue under the queue lock and skips (bounded) the fork-grace scan while
    # the listener holds the state lock, so it no longer waits for the in-flight datagram's /proc reads. The baseline
    # (pre-3D.5C) result was "CONFIRMED DESIGN RISK" with poll_blocked_ms ~505.
    assert res["classification"] == "not reproduced" and res["poll_blocked_ms"] < 100


# ------------------------------------------------------------------------------------------------ A2
def test_invariants_and_legacy_reconciliation_on_mixed_workload(proc):
    reg = ProcessIdentityRegistry()
    assert reg.claim("create", 705, 905, source="process")             # one creation will be suppressed
    c = collector(proc, registry=reg)
    for pid in range(700, 720):
        if pid % 3:
            make_proc(proc, pid, 100, "w", 900 + pid - 700, state="Z" if pid % 5 == 0 else "S",
                      exe=None if pid % 5 == 0 else "/bin/w", cmdline=b"" if pid % 5 == 0 else None)
        c.ingest(pc.encode_fork(100, pid, 10) + pc.encode_exec(pid, 11))
        if pid % 4 == 0:
            make_proc(proc, pid, 100, "v", 900 + pid - 700, exe="/bin/v")
            c.ingest(pc.encode_exec(pid, 12))                           # exec transition
        c.ingest(pc.encode_exit(pid, 13))
    c.poll()
    d = c.diagnostics()
    assert_invariants(d)
    assert d["duplicates_suppressed"] >= 1


def test_concurrent_updates_never_yield_inconsistent_snapshots(proc):
    c = collector(proc)
    stop = threading.Event()
    errors: list = []

    def writer():
        pid = 1000
        while not stop.is_set() and pid < 4000:
            if pid % 2:
                make_proc(proc, pid, 100, "w", pid, exe="/bin/w")
            c.ingest(pc.encode_fork(100, pid, 10) + pc.encode_exec(pid, 11) + pc.encode_exit(pid, 12))
            pid += 1

    def poller():
        while not stop.is_set():
            c.poll()
    ts = [threading.Thread(target=writer), threading.Thread(target=poller)]
    for t in ts:
        t.start()
    try:
        for _ in range(3000):
            try:
                assert_invariants(c.diagnostics())
            except AssertionError as exc:           # collect, do not stop the writers mid-flight
                errors.append(exc)
                break
    finally:
        stop.set()
        for t in ts:
            t.join(10)
    c.poll()
    assert not errors, errors[0]
    assert_invariants(c.diagnostics())


def test_snapshot_waits_for_diag_lock_but_not_for_ingest_lock(proc):
    """Synchronization contract: diagnostics() is serialized by _diag_lock (a writer mid-update cannot be observed)
    and does not wait on the ingestion lock (_lock is held across /proc I/O)."""
    c = collector(proc)
    done = threading.Event()
    reader = threading.Thread(target=lambda: (c.diagnostics(), done.set()))
    with c._lock:                                   # simulate an in-flight datagram holding the ingestion lock
        reader.start()
        assert done.wait(5), "diagnostics() blocked on the ingestion lock"
    reader.join()
    done.clear()
    reader = threading.Thread(target=lambda: (c.diagnostics(), done.set()))
    with c._diag_lock:                              # simulate a writer in the middle of a counter update
        reader.start()
        assert not done.wait(0.2), "diagnostics() did not synchronize with counter updates"
    assert done.wait(5)
    reader.join()


# ------------------------------------------------------------------------------------------------ A3
def test_path6_exec_transition_after_failed_enrichment(proc):
    c = collector(proc)
    make_proc(proc, 800, 100, "bash", 950, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 800, 10) + pc.encode_exec(800, 11))
    c.poll()
    shutil.rmtree(proc / "800")
    c.ingest(pc.encode_exec(800, 20))
    (o,) = c.poll()
    assert o.data["exec_transition"] and o.data["name"] is None and o.data["starttime"] == 950
    t = c.diagnostics()["emitted_observations"]["exec_transition"]
    assert t == {"total": 1, "complete": 0, "partial": 1, "unavailable": 0, "historical": 1}


def test_path7_exit_with_current_attempt_after_failed_fork_and_exec(proc):
    c = collector(proc)
    c.ingest(pc.encode_fork(100, 801, 10) + pc.encode_exec(801, 11))   # both vanished
    make_proc(proc, 801, 100, "z", 960, state="Z", exe=None, cmdline=b"")  # readable as a zombie at exit
    c.ingest(pc.encode_exit(801, 12))
    obs = c.poll()
    ex = [o for o in obs if o.kind == "proc.exit"][0]
    assert ex.data["starttime"] == 960 and ex.data["exe"] is None
    e = c.diagnostics()["emitted_observations"]["exit"]
    assert e == {"total": 1, "complete": 0, "partial": 1, "unavailable": 0, "historical": 0}   # current, partial


def test_path8_exit_uses_exec_snapshot_with_matching_field_map(proc):
    """Fork enrichment fails, exec succeeds (complete), exit re-reads a zombie (partial). The exit observation
    carries the exec snapshot; its classification must come from the exec field map, not the exit one."""
    c = collector(proc)
    c.ingest(pc.encode_fork(100, 802, 10))                               # vanished at fork: starttime unknown
    make_proc(proc, 802, 100, "curl", 970, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(802, 11))
    make_proc(proc, 802, 100, "curl", 970, state="Z", exe=None, cmdline=b"")
    c.ingest(pc.encode_exit(802, 12))
    obs = c.poll()
    ex = [o for o in obs if o.kind == "proc.exit"][0]
    assert ex.data["exe"] == "/usr/bin/curl" and classify_payload_complete(ex.data)
    e = c.diagnostics()["emitted_observations"]["exit"]
    assert e["complete"] == 1 and e["historical"] == 1 and e["partial"] == 0


def test_complete_never_claims_fields_absent_from_payload_and_parent_is_excluded(proc):
    """Every observation classified complete has all contract fields in its payload; parent_name is outside the
    contract (resolved separately, unused downstream)."""
    c = collector(proc)
    make_proc(proc, 803, 4999, "orphan", 980, uid=0, exe="/bin/o")      # parent 4999 does not exist
    c.ingest(pc.encode_fork(100, 803, 10) + pc.encode_exec(803, 11) + pc.encode_exit(803, 12))
    obs = c.poll()
    cr = [o for o in obs if o.kind == "proc.exec"][0]
    assert cr.data["parent_name"] is None and cr.data["ruid"] == 0
    assert classify_payload_complete(cr.data)
    assert c.diagnostics()["emitted_observations"]["create"]["complete"] == 1


def test_identity_only_and_unknown_identity_are_distinguished(proc):
    c = collector(proc)
    make_proc(proc, 804, 100, "bash", 990, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 804, 10))                               # identity known from fork
    shutil.rmtree(proc / "804")
    c.ingest(pc.encode_exec(804, 11))                                    # creation: identity only
    c.ingest(pc.encode_fork(100, 805, 20) + pc.encode_exec(805, 21))     # never readable: unknown identity
    obs = {(o.data["pid"]): o for o in c.poll()}
    assert obs[804].data["starttime"] == 990 and obs[805].data["starttime"] is None
    cr = c.diagnostics()["emitted_observations"]["create"]
    assert cr["partial"] == 1 and cr["unavailable"] == 1 and cr["historical"] == 1
