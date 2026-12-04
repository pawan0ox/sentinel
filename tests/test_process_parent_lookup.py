"""Phase 3D.4E: parent-name lookup through a descriptor-bound stat-only read (inspect_stat), the younger-parent
exclusion, current vs historical parent, the removed stale tracked-parent fast path, diagnostics and compatibility."""
import errno
import os
import shutil
import sys
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import proc_connector as pc
from sentinel.collectors.base import RawObservation
from sentinel.collectors.process import OK, UNREADABLE, VANISHED
from sentinel.context import ContextEngine
from sentinel.normalize import Normalizer

ME = os.getpid()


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


@pytest.fixture
def ops(monkeypatch):
    log = []
    od, ra, rl = ProcessCollector._open_dir, ProcessCollector._read_at, ProcessCollector._readlink_at
    monkeypatch.setattr(ProcessCollector, "_open_dir", staticmethod(
        lambda b: (log.append((int(Path(b).name), "opendir")), od(b))[1]))
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(lambda p, d, n: (log.append((p, n)), ra(p, d, n))[1]))
    monkeypatch.setattr(ProcessCollector, "_readlink_at",
                        staticmethod(lambda p, d, n: (log.append((p, n)), rl(p, d, n))[1]))
    return log


def pid_ops(log, pid):
    return [op for p, op in log if p == pid]


def create_child(c, proc, pid, ppid, start, parent_event=100):
    make_proc(proc, pid, ppid, "child", start, exe="/bin/child")
    c.ingest(pc.encode_fork(parent_event, pid, 10) + pc.encode_exec(pid, 11))
    return [o for o in c.poll() if o.data["pid"] == pid and o.kind == "proc.exec"][0].data


# ---------------------------------------------------------------------------------------- inspect_stat contract
def test_inspect_stat_success_and_exact_operations(proc, ops):
    r = ProcessCollector(proc).inspect_stat(100)
    assert (r.outcome, r.reason, r.name, r.starttime, r.ppid, r.state) == (OK, None, "bash", 50, 1, "S")
    assert pid_ops(ops, 100) == ["opendir", "stat"]                        # no exe / status / cmdline


@pytest.mark.parametrize("setup,expected", [
    ("missing", (VANISHED, "vanished")),
    ("malformed", (UNREADABLE, "malformed")),
])
def test_inspect_stat_failures(proc, setup, expected):
    if setup == "malformed":
        make_proc(proc, 200, 1, "x", 60)
        (proc / "200" / "stat").write_text("200 (x")
    r = ProcessCollector(proc).inspect_stat(200)
    assert (r.outcome, r.reason) == expected and r.name is None and r.starttime is None


def test_inspect_stat_permission_denied(proc, monkeypatch):
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x"))))
    r = ProcessCollector(proc).inspect_stat(100)
    assert (r.outcome, r.reason, r.name) == (UNREADABLE, "permission_denied", None)


def test_inspect_stat_parent_replaced_after_open_reads_nothing_foreign(proc, monkeypatch):
    od = ProcessCollector._open_dir

    def open_then_replace(b):
        fd = od(b)
        shutil.rmtree(proc / "100")
        make_proc(proc, 100, 1, "intruder", 40, exe="/bin/intruder")       # reused PID, unrelated process
        return fd
    monkeypatch.setattr(ProcessCollector, "_open_dir", staticmethod(open_then_replace))
    r = ProcessCollector(proc).inspect_stat(100)
    assert r.outcome != OK and r.name is None                              # bound to the original, which is gone


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc/self/fd")
def test_inspect_stat_descriptor_cleanup(proc, monkeypatch):
    pcol = ProcessCollector(proc)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(30):
        pcol.inspect_stat(100)
        pcol.inspect_stat(9999)
    (proc / "100" / "stat").write_text("garbage")
    for _ in range(30):
        pcol.inspect_stat(100)
    assert len(os.listdir("/proc/self/fd")) == before


# ---------------------------------------------------------------------------------------- relationship safety
def test_parent_older_than_child_name_used_with_two_parent_accesses(proc, ops):
    c = collector(proc)
    d = create_child(c, proc, 300, 100, 600)
    assert d["parent_name"] == "bash"
    assert pid_ops(ops, 100) == ["opendir", "stat"]                        # was opendir + 4 accesses


def test_parent_younger_than_child_excluded(proc):
    c = collector(proc)
    shutil.rmtree(proc / "100")
    make_proc(proc, 100, 1, "rootd", 9000, uid=0, exe="/usr/sbin/rootd")
    d = create_child(c, proc, 301, 100, 700)
    assert d["parent_name"] is None and d["ppid"] == 100
    assert c.diagnostics()["parent_lookup"]["excluded_younger"] == 1


def test_equal_starttimes_allowed(proc):
    c = collector(proc)
    make_proc(proc, 100, 1, "bash", 700, exe="/usr/bin/bash")
    assert create_child(c, proc, 302, 100, 700)["parent_name"] == "bash"


def test_reused_parent_pid_held_by_older_unrelated_process_is_not_excluded(proc):
    """RESIDUAL AMBIGUITY: an older unrelated process now holding the parent PID passes the exclusion check."""
    c = collector(proc)
    shutil.rmtree(proc / "100")
    make_proc(proc, 100, 1, "unrelated", 20, exe="/bin/unrelated")
    assert create_child(c, proc, 303, 100, 700)["parent_name"] == "unrelated"


def test_reparented_child_current_parent_vs_historical_fork_parent(proc):
    c = collector(proc)
    d = create_child(c, proc, 304, 1, 710, parent_event=100)               # FORK by 100, now reparented to init
    assert (d["ppid"], d["parent_name"], d["fork_parent_pid"]) == (1, "init", 100)


def test_parent_unavailable_and_unknown_child_identity(proc, monkeypatch, ops):
    c = collector(proc)
    shutil.rmtree(proc / "100")
    d = create_child(c, proc, 305, 100, 720)
    assert d["parent_name"] is None and d["exe"] == "/bin/child"           # child metadata unaffected
    assert c.diagnostics()["parent_lookup"]["unavailable"] == 1
    n = len(ops)
    c.ingest(pc.encode_fork(100, 306, 10) + pc.encode_exec(306, 11))       # child unreadable: no parent lookup
    c.poll()
    assert all(p != 100 for p, _ in ops[n:])


def test_irrelevant_parent_field_failure_no_longer_hides_parent_name(proc, monkeypatch):
    """Intentional improvement: a full inspection failed if the parent's status was unreadable; stat-only lookup
    still yields the name (temporal exclusion still applied)."""
    real = ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x")) if (p == 100 and n == "status")
        else real(p, d, n)))
    c = collector(proc)
    assert create_child(c, proc, 307, 100, 730)["parent_name"] == "bash"


# ---------------------------------------------------------------------------------------- tracked parent
def test_tracked_parent_after_failed_exec_name_is_fresh_not_stale_image(proc, monkeypatch):
    """Previously the tracked parent's snapshot was used even after its EXEC enrichment failed (stale pre-exec
    name). Now the name comes from a fresh bound stat read of the current holder."""
    c = collector(proc)
    make_proc(proc, 400, 100, "sh", 800, exe="/bin/sh")
    c.ingest(pc.encode_fork(100, 400, 10) + pc.encode_exec(400, 11))
    c.poll()
    real = ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x")) if (p == 400 and n == "status")
        else real(p, d, n)))
    make_proc(proc, 400, 100, "nginx", 800, exe="/usr/sbin/nginx")         # parent exec'd; enrichment fails
    c.ingest(pc.encode_exec(400, 20))
    c.poll()
    assert c._tracks[400].image_known is False and c._tracks[400].info.name == "sh"
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(real))
    assert create_child(c, proc, 401, 400, 900, parent_event=400)["parent_name"] == "nginx"


def test_tracked_parent_successful_exec_and_rename(proc):
    c = collector(proc)
    make_proc(proc, 402, 100, "sh", 800, exe="/bin/sh")
    c.ingest(pc.encode_fork(100, 402, 10) + pc.encode_exec(402, 11))
    c.poll()
    make_proc(proc, 402, 100, "worker-renamed", 800, exe="/bin/sh")        # comm change without observed EXEC
    assert create_child(c, proc, 403, 402, 900, parent_event=402)["parent_name"] == "worker-renamed"


def test_parent_exited_before_child_lookup(proc):
    c = collector(proc)
    make_proc(proc, 404, 100, "sh", 800, exe="/bin/sh")
    c.ingest(pc.encode_fork(100, 404, 10) + pc.encode_exec(404, 11))
    c.poll()
    make_proc(proc, 405, 404, "child", 900, exe="/bin/child")
    c.ingest(pc.encode_fork(404, 405, 20))
    shutil.rmtree(proc / "404")                                            # parent reaped before child's EXEC
    c.ingest(pc.encode_exec(405, 21))
    d = [o.data for o in c.poll() if o.data["pid"] == 405][0]
    assert d["ppid"] == 404 and d["parent_name"] is None


def test_repeated_children_sharing_parent_each_do_one_stat_lookup(proc, ops):
    c = collector(proc)
    for pid in range(500, 510):
        make_proc(proc, pid, 100, "w", 1000 + pid, exe="/bin/w")
        c.ingest(pc.encode_fork(100, pid, 10) + pc.encode_exec(pid, 11))
    obs = c.poll()
    assert all(o.data["parent_name"] == "bash" for o in obs)
    assert pid_ops(ops, 100) == ["opendir", "stat"] * 10                   # no cache; was 10 x (opendir + 4)
    pl = c.diagnostics()["parent_lookup"]
    assert pl == {"attempted": 10, "name_available": 10, "excluded_younger": 0, "unavailable": 0}


# ---------------------------------------------------------------------------------------- lifecycle / compatibility
def test_lifecycle_child_operations_unchanged(proc, ops):
    c = collector(proc)
    make_proc(proc, 600, 100, "bash", 1100, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 600, 10))
    make_proc(proc, 600, 100, "curl", 1100, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(600, 11) + pc.encode_exit(600, 12))
    make_proc(proc, 601, 100, "bash", 1110, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 601, 20) + pc.encode_exit(601, 21))      # fork-only
    make_proc(proc, 602, 300, "z", 1120, exe="/bin/z")
    c.ingest(pc.encode_fork(100, 602, 30))                                 # rejected FORK: no parent lookup
    c.poll()
    full = ["opendir", "stat", "exe", "status", "cmdline"]
    assert pid_ops(ops, 600) == full + full and pid_ops(ops, 601) == full
    assert pid_ops(ops, 602) == ["opendir", "stat"]
    assert pid_ops(ops, 100) == ["opendir", "stat"] * 2                    # one per creation (600, 601)


def test_failed_exec_and_multiple_execs_parent_lookup_frequency(proc, monkeypatch, ops):
    c = collector(proc)
    make_proc(proc, 610, 100, "bash", 1200, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 610, 10))
    for i, name in enumerate(("a", "b")):
        make_proc(proc, 610, 100, name, 1200, exe=f"/bin/{name}")
        c.ingest(pc.encode_exec(610, 20 + i))
    real = ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x")) if (p == 610 and n == "status")
        else real(p, d, n)))
    c.ingest(pc.encode_exec(610, 30))                                      # failed: info None -> no parent lookup
    obs = c.poll()
    assert pid_ops(ops, 100) == ["opendir", "stat"] * 2                    # creation + 1 enriched transition
    assert [o.data["parent_name"] for o in obs] == ["bash", "bash", None]


def test_hybrid_suppression_normalization_and_context(proc):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    c = collector(proc, registry=reg)
    d = create_child(c, proc, 620, 100, 1300)
    assert [o for o in poller.poll() if o.data["pid"] == 620 and o.kind == "proc.exec"] == []
    obs = RawObservation("proc.exec", d, collector="process_events")
    ev = Normalizer().translate(obs)
    assert ev.metadata["parent_name"] == "bash" and ev.ppid == 100
    ctx = ContextEngine(900)
    ctx.handle(ev)
    assert ctx.process_node(620).attrs.get("ppid") == 100


def test_diagnostic_invariants_with_parent_lookups(proc):
    c = collector(proc)
    create_child(c, proc, 630, 100, 1400)
    shutil.rmtree(proc / "100")
    create_child(c, proc, 631, 100, 1410)
    d = c.diagnostics()
    pl = d["parent_lookup"]
    assert pl["attempted"] == pl["name_available"] + pl["excluded_younger"] + pl["unavailable"] == 2
    for stage, a in d["enrichment_attempts"].items():                      # child counters unaffected
        assert a["total"] == a["complete"] + a["partial"] + a["unavailable"]
        assert sum(d["enrichment_identity"][stage].values()) == a["total"]
