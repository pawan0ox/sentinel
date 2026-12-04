"""Phase 3D.4D: FORK processing. Design decision (see CHANGELOG): the full FORK inspection is RETAINED for every
attributable FORK (a lighter stat/exe-only read was measured to save ~60% of the FORK inspection but would drop
FORK-time credentials/cmdline needed by fork_only observations and previous_image). The only optimization: the
inspection stops right after stat when the FORK's metadata would be discarded anyway (parent exclusion or duplicate
kernel FORK). These tests pin the inspection contract, per-lifecycle logical operation counts (child and parent reads
counted separately), unchanged metadata/history and diagnostics."""
import errno
import os
import shutil
import sys
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import proc_connector as pc
from sentinel.collectors.process import (FIELD_AVAILABLE, FIELD_DISCARDED, FIELD_MALFORMED, FIELD_NOT_ATTEMPTED,
                                         FIELD_PERMISSION_DENIED, METADATA_FIELDS, OK, REJECTED, UNREADABLE, VANISHED)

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


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def collector(proc, registry=None, clock=None):
    c = ProcessEventCollector(proc, registry=registry, socket_factory=FakeSocket, spawn_probe=FakeChild,
                              self_test_timeout_s=0.5, clock=clock or Clock())
    assert c.availability()[0]
    c.health.status = CollectorStatus.RUNNING
    return c


@pytest.fixture
def ops(monkeypatch):
    """Records every logical /proc metadata access as (pid, op)."""
    log = []
    od, ra, rl = ProcessCollector._open_dir, ProcessCollector._read_at, ProcessCollector._readlink_at
    monkeypatch.setattr(ProcessCollector, "_open_dir", staticmethod(
        lambda b: (log.append((int(Path(b).name), "opendir")), od(b))[1]))
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(lambda p, d, n: (log.append((p, n)), ra(p, d, n))[1]))
    monkeypatch.setattr(ProcessCollector, "_readlink_at",
                        staticmethod(lambda p, d, n: (log.append((p, n)), rl(p, d, n))[1]))
    return log


def child_ops(log, pid):
    return [op for p, op in log if p == pid]


FULL = ["opendir", "stat", "exe", "status", "cmdline"]


# ---------------------------------------------------------------------------------------- inspection contract
def test_accept_true_is_the_unchanged_full_sequence(proc, ops):
    make_proc(proc, 300, 100, "x", 600, exe="/bin/x")
    r = ProcessCollector(proc).inspect_identity(300, accept=lambda s, p, st: True)
    assert r.outcome == OK and r.fields == dict.fromkeys(METADATA_FIELDS, FIELD_AVAILABLE)
    assert child_ops(ops, 300) == FULL


def test_accept_false_stops_after_stat_with_explicit_contract(proc, ops):
    make_proc(proc, 301, 100, "x", 610, exe="/bin/x")
    seen = []
    r = ProcessCollector(proc).inspect_identity(301, accept=lambda s, p, st: (seen.append((s, p, st)), False)[1])
    assert seen == [(610, 100, "S")]
    assert child_ops(ops, 301) == ["opendir", "stat"]
    assert (r.outcome, r.reason, r.info, r.starttime, r.ppid, r.state) == (UNREADABLE, REJECTED, None, 610, 100, "S")
    assert r.fields["name"] == r.fields["starttime"] == r.fields["ppid"] == FIELD_DISCARDED
    assert r.fields["exe"] == r.fields["credentials"] == r.fields["cmdline"] == FIELD_NOT_ATTEMPTED


def test_accept_not_called_when_stat_unreadable_or_malformed(proc, ops):
    called = []
    acc = lambda s, p, st: (called.append(1), True)[1]                      # noqa: E731
    r = ProcessCollector(proc).inspect_identity(999, accept=acc)
    assert r.outcome == VANISHED and not called
    make_proc(proc, 302, 100, "x", 620, exe="/bin/x")
    (proc / "302" / "stat").write_text("302 (x")
    r = ProcessCollector(proc).inspect_identity(302, accept=acc)
    assert r.reason == "malformed" and r.fields["starttime"] == FIELD_MALFORMED and not called


def test_accepted_inspection_permission_and_disappearance_paths_unchanged(proc, monkeypatch):
    make_proc(proc, 303, 100, "x", 630, exe="/bin/x")
    real = ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x")) if n == "status" else real(p, d, n)))
    r = ProcessCollector(proc).inspect_identity(303, accept=lambda s, p, st: True)
    assert (r.reason, r.fields["credentials"], r.starttime) == ("permission_denied", FIELD_PERMISSION_DENIED, 630)


def test_pid_reuse_during_inspection_still_bound(proc, monkeypatch):
    make_proc(proc, 304, 100, "A", 640, exe="/bin/A")
    real = ProcessCollector._read_at

    def reuse(p, d, n):
        data = real(p, d, n)
        if n == "stat":
            shutil.rmtree(proc / "304")
            make_proc(proc, 304, 100, "B", 999, exe="/bin/B")
        return data
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(reuse))
    r = ProcessCollector(proc).inspect_identity(304, accept=lambda s, p, st: True)
    assert r.info is None and r.starttime == 640 and "/bin/B" not in repr(r)


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc/self/fd")
def test_descriptor_cleanup_on_rejection(proc):
    make_proc(proc, 305, 100, "x", 650, exe="/bin/x")
    pcol = ProcessCollector(proc)
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(50):
        pcol.inspect_identity(305, accept=lambda s, p, st: False)
    assert len(os.listdir("/proc/self/fd")) == before


def test_polling_collector_path_unchanged(proc, ops):
    make_proc(proc, 306, 100, "x", 660, exe="/bin/x")
    pcol = ProcessCollector(proc)
    assert pcol.inspect(306)[0] == OK
    assert child_ops(ops, 306) == FULL                                    # no accept: full sequence


# ---------------------------------------------------------------------------------------- lifecycle op counts
def test_fork_then_successful_exec_operations_and_metadata(proc, ops):
    c = collector(proc)
    make_proc(proc, 400, 100, "bash", 800, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 400, 10))
    make_proc(proc, 400, 100, "curl", 800, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(400, 11) + pc.encode_exit(400, 12))
    obs = c.poll()
    assert child_ops(ops, 400) == FULL + FULL                              # FORK full (retained) + EXEC full
    assert [o.data["exe"] for o in obs] == ["/usr/bin/curl", "/usr/bin/curl"]


def test_fork_then_failed_exec_keeps_full_fork_history(proc, monkeypatch, ops):
    c = collector(proc)
    make_proc(proc, 401, 100, "bash", 810, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 401, 10))                                  # FORK: full read succeeds
    real = ProcessCollector._read_at                                        # (the ops spy, installed by fixture)

    def deny_status(p, d, n):                                               # EXEC: status unreadable
        if p == 401 and n == "status":
            raise PermissionError(errno.EACCES, "x")
        return real(p, d, n)
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(deny_status))
    c.ingest(pc.encode_exec(401, 11) + pc.encode_exit(401, 12))
    obs = c.poll()
    ex = [o.data for o in obs if o.kind == "proc.exit"][0]
    assert ex["previous_image"] == {"name": "bash", "exe": "/usr/bin/bash", "cmdline": "bash -x",
                                    "observed_at": "fork"}                 # complete FORK history preserved
    assert ex["exe"] is None and ex["ruid"] is None


def test_fork_then_immediate_exit_fork_only_complete(proc, ops):
    c = collector(proc)
    make_proc(proc, 402, 100, "bash", 820, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 402, 10) + pc.encode_exit(402, 11))
    obs = c.poll()
    cr = [o.data for o in obs if o.kind == "proc.exec"][0]
    assert child_ops(ops, 402) == FULL                                     # no exit-time read (identity known)
    assert cr["enrichment"] == "fork_only" and cr["ruid"] == 1000 and cr["cmdline"] == "bash -x"
    assert c.diagnostics()["emitted_observations"]["create"]["complete"] == 1


def test_fork_grace_then_later_exec(proc, ops):
    clk = Clock()
    c = collector(proc, clock=clk)
    make_proc(proc, 403, 100, "bash", 830, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 403, 10))
    clk.t += 0.3
    (g,) = c.poll()
    assert g.data["enrichment"] == "fork_only" and child_ops(ops, 403) == FULL   # grace: no deferred read
    make_proc(proc, 403, 100, "curl", 830, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(403, 20))
    (t,) = c.poll()
    assert t.data["previous_name"] == "bash" and child_ops(ops, 403) == FULL + FULL


def test_multiple_execs_operations_and_bounded_snapshots(proc, ops):
    c = collector(proc)
    make_proc(proc, 404, 100, "bash", 840, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 404, 10))
    for i, name in enumerate(("a", "b", "c", "d")):
        make_proc(proc, 404, 100, name, 840, exe=f"/bin/{name}")
        c.ingest(pc.encode_exec(404, 20 + i))
    c.poll()
    assert child_ops(ops, 404) == FULL * 5
    t = c._tracks[404]
    assert t.fork_info.name == "bash" and t.info.name == "d"                # two snapshots, never a history list


def test_rejected_fork_parent_mismatch_stops_after_stat(proc, ops):
    c = collector(proc)
    make_proc(proc, 405, 300, "D", 850, exe="/bin/D")                       # PID held by a child of another parent
    c.ingest(pc.encode_fork(100, 405, 10))
    assert child_ops(ops, 405) == ["opendir", "stat"]                       # was 5 accesses before Phase 3D.4D
    t = c._tracks[405]
    assert t.starttime is None and t.fork_info is None                      # same decision as before
    d = c.diagnostics()
    assert d["attribution"]["fork_parent_mismatch"] == 1 and d["enrichment_failed"] == {"fork:rejected": 1}
    assert d["enrichment_fields"]["fork"]["exe"] == {FIELD_NOT_ATTEMPTED: 1}


def test_duplicate_kernel_fork_stops_after_stat(proc, ops):
    c = collector(proc)
    make_proc(proc, 406, 100, "bash", 860, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 406, 10))
    c.ingest(pc.encode_fork(100, 406, 10))
    assert child_ops(ops, 406) == FULL + ["opendir", "stat"]
    assert c.c.duplicate_kernel_events == 1 and c._tracks[406].fork_info.exe == "/usr/bin/bash"


def test_missed_exec_with_and_without_loss_unchanged(proc):
    for loss in (False, True):
        c = collector(proc)
        pid = 407 + loss
        make_proc(proc, pid, 100, "bash", 870, exe="/usr/bin/bash")
        c.ingest(pc.encode_fork(100, pid, 10))
        if loss:
            c._mark_loss("simulated")
        make_proc(proc, pid, 100, "curl", 870, exe="/usr/bin/curl")       # unobserved exec
        c.ingest(pc.encode_exit(pid, 20))
        cr = [o.data for o in c.poll() if o.kind == "proc.exec"][0]
        assert cr["enrichment"] == "fork_only" and cr["name"] == "bash"
        assert cr.get("loss_during_lifetime", False) is loss


def test_ambiguous_exec_mismatch_unchanged(proc):
    c = collector(proc)
    make_proc(proc, 409, 100, "A", 880, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 409, 10) + pc.encode_exec(409, 11))
    c.poll()
    make_proc(proc, 409, 100, "B", 990, exe="/bin/B")
    c.ingest(pc.encode_exec(409, 30))
    assert c.poll() == [] and 409 not in c._tracks


def test_hybrid_dedup_and_invariants_with_rejected_attempts(proc):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    c = collector(proc, registry=reg)
    make_proc(proc, 410, 100, "x", 900, exe="/bin/x")
    make_proc(proc, 411, 300, "y", 910, exe="/bin/y")
    c.ingest(pc.encode_fork(100, 410, 10) + pc.encode_exec(410, 11) + pc.encode_fork(100, 411, 12)
             + pc.encode_fork(100, 410, 10))
    c.poll()
    assert [o for o in poller.poll() if o.data["pid"] == 410 and o.kind == "proc.exec"] == []
    d = c.diagnostics()
    for stage, a in d["enrichment_attempts"].items():
        assert a["total"] == a["complete"] + a["partial"] + a["unavailable"]
        assert sum(d["enrichment_identity"][stage].values()) == a["total"]
        assert d["identity_without_metadata"][stage] <= a["unavailable"]
        for outcomes in d["enrichment_fields"][stage].values():
            assert sum(outcomes.values()) == a["total"]
    att = d["enrichment_attempts"].values()
    assert d["enrichment_ok"] == sum(a["complete"] + a["partial"] for a in att)
    assert sum(d["enrichment_failed"].values()) == sum(a["unavailable"] for a in att)
    assert d["enrichment_failed"] == {"fork:rejected": 2}                  # parent mismatch + duplicate
