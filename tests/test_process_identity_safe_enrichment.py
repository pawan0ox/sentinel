"""Phase 3D.4B: identity-bound /proc inspection (one /proc/<pid> directory descriptor, reads relative to it, order
stat -> exe -> status -> cmdline), expected-identity classification, identity retention when metadata is discarded,
image-consistency limitation, descriptor hygiene and collector integration. Deterministic: synthetic /proc trees with
read hooks at ProcessCollector._read_at / _readlink_at (no process races)."""
import errno
import os
import shutil
import sys
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector
from sentinel.collectors import proc_connector as pc
from sentinel.collectors.process import (FIELD_AVAILABLE, FIELD_DISCARDED, FIELD_EMPTY, FIELD_EXITED,
                                         FIELD_NOT_ATTEMPTED, FIELD_PERMISSION_DENIED, FIELD_UNCLASSIFIED,
                                         FIELD_VANISHED, IDENTITY_MATCH, IDENTITY_MISMATCH, IDENTITY_UNAVAILABLE,
                                         IDENTITY_UNVERIFIED, METADATA_FIELDS, OK, UNREADABLE, VANISHED)

ME = os.getpid()
linux_only = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc/self/fd")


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


def hook_after(monkeypatch, when_name, action):
    """Run action() right after the read/readlink of `when_name` (deterministic interleaving point)."""
    ra, rl = ProcessCollector._read_at, ProcessCollector._readlink_at

    def read_at(pid, dfd, name):
        data = ra(pid, dfd, name)
        if name == when_name:
            action()
        return data

    def readlink_at(pid, dfd, name):
        data = rl(pid, dfd, name)
        if name == when_name:
            action()
        return data
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(read_at))
    monkeypatch.setattr(ProcessCollector, "_readlink_at", staticmethod(readlink_at))


def open_fds():
    return len(os.listdir("/proc/self/fd"))


# ---------------------------------------------------------------------------------------- identity correctness
def test_stable_identity_with_expected_match(proc):
    make_proc(proc, 300, 100, "curl", 600, exe="/usr/bin/curl")
    r = ProcessCollector(proc).inspect_identity(300, expected_starttime=600)
    assert r.outcome == OK and r.identity == IDENTITY_MATCH and r.starttime == 600
    assert r.fields == dict.fromkeys(METADATA_FIELDS, FIELD_AVAILABLE) and r.info.exe == "/usr/bin/curl"


def test_expected_mismatch_is_classified_and_returns_only_the_observed_instance(proc):
    make_proc(proc, 301, 100, "new", 900, exe="/bin/new")
    r = ProcessCollector(proc).inspect_identity(301, expected_starttime=600)
    assert r.identity == IDENTITY_MISMATCH and r.starttime == 900 and r.info.starttime == 900   # never 600's data


def test_unknown_expected_identity_is_unverified(proc):
    make_proc(proc, 302, 100, "x", 610, exe="/bin/x")
    assert ProcessCollector(proc).inspect_identity(302).identity == IDENTITY_UNVERIFIED


def test_disappearance_before_first_read(proc):
    r = ProcessCollector(proc).inspect_identity(999)
    assert (r.outcome, r.info, r.starttime, r.identity) == (VANISHED, None, None, IDENTITY_UNAVAILABLE)
    assert r.fields["starttime"] == FIELD_VANISHED and r.fields["exe"] == FIELD_NOT_ATTEMPTED


def test_disappearance_after_identity_acquisition_retains_identity_only(proc, monkeypatch):
    make_proc(proc, 303, 100, "x", 620, exe="/bin/x")
    hook_after(monkeypatch, "stat", lambda: shutil.rmtree(proc / "303"))
    r = ProcessCollector(proc).inspect_identity(303)
    assert r.outcome == VANISHED and r.info is None and r.starttime == 620          # identity of that instance kept
    assert r.fields["name"] == r.fields["starttime"] == FIELD_DISCARDED and r.fields["exe"] == FIELD_VANISHED


def test_disappearance_during_later_reads(proc, monkeypatch):
    make_proc(proc, 304, 100, "x", 630, exe="/bin/x")
    hook_after(monkeypatch, "exe", lambda: shutil.rmtree(proc / "304"))
    r = ProcessCollector(proc).inspect_identity(304)
    assert r.info is None and r.starttime == 630 and r.fields["exe"] == FIELD_DISCARDED
    assert r.outcome in (VANISHED, UNREADABLE)


def test_pid_reused_between_identity_and_metadata_never_mixes_instances(proc, monkeypatch):
    """After stat of instance A, A is reaped and the PID is reused by B (new directory, different starttime and
    image). Reads stay bound to A's directory: none of B's metadata can enter the result."""
    make_proc(proc, 305, 100, "A", 640, exe="/bin/A")

    def reuse():
        shutil.rmtree(proc / "305")
        make_proc(proc, 305, 100, "B", 990, exe="/bin/B", cmdline=b"B\x00")
    hook_after(monkeypatch, "stat", reuse)
    r = ProcessCollector(proc).inspect_identity(305)
    assert r.info is None and r.starttime == 640                                     # A's identity only
    assert "/bin/B" not in repr(r) and r.fields["credentials"] != FIELD_AVAILABLE


def test_kernel_reports_bound_instance_gone_esrch(proc, monkeypatch):
    """Real procfs returns ESRCH through a held descriptor once the bound process is reaped (verified in WSL2;
    native in Phase 3D.4G). Simulated here: ESRCH on a later read means vanished, with A's identity retained."""
    make_proc(proc, 306, 100, "A", 650, exe="/bin/A")
    real = ProcessCollector._read_at

    def esrch_after_stat(pid, dfd, name):
        if name == "status":
            raise ProcessLookupError(errno.ESRCH, "No such process")
        return real(pid, dfd, name)
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(esrch_after_stat))
    r = ProcessCollector(proc).inspect_identity(306)
    assert r.outcome == VANISHED and r.starttime == 650 and r.info is None


# ---------------------------------------------------------------------------------------- metadata availability
def test_missing_exe_missing_cmdline_and_zero_values(proc):
    make_proc(proc, 307, 0, "kthread", 5, uid=0, exe=None, cmdline=b"")
    (proc / "307" / "cmdline").unlink()
    r = ProcessCollector(proc).inspect_identity(307)
    assert r.outcome == OK and r.info.ppid == 0 and r.info.ruid == 0
    assert r.fields["exe"] == FIELD_UNCLASSIFIED and r.fields["cmdline"] == FIELD_UNCLASSIFIED
    assert r.fields["ppid"] == r.fields["credentials"] == FIELD_AVAILABLE


def test_legitimately_empty_cmdline_and_zombie(proc):
    make_proc(proc, 308, 2, "kworker", 6, exe=None, cmdline=b"")
    assert ProcessCollector(proc).inspect_identity(308).fields["cmdline"] == FIELD_EMPTY
    make_proc(proc, 309, 100, "z", 660, state="Z", exe=None, cmdline=b"")
    f = ProcessCollector(proc).inspect_identity(309).fields
    assert f["exe"] == FIELD_EXITED and f["cmdline"] == FIELD_EXITED


def test_permission_denied_optional_and_required_fields(proc, monkeypatch):
    make_proc(proc, 310, 100, "x", 670, exe="/bin/x")
    real_rl, real_ra = ProcessCollector._readlink_at, ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_readlink_at",
                        staticmethod(lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x"))))
    r = ProcessCollector(proc).inspect_identity(310)
    assert r.outcome == OK and r.info.exe is None and r.fields["exe"] == FIELD_PERMISSION_DENIED
    monkeypatch.setattr(ProcessCollector, "_readlink_at", staticmethod(real_rl))

    def deny_status(p, d, n):
        if n == "status":
            raise PermissionError(errno.EACCES, "x")
        return real_ra(p, d, n)
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(deny_status))
    r = ProcessCollector(proc).inspect_identity(310)
    assert (r.outcome, r.reason, r.info) == (UNREADABLE, "permission_denied", None)
    assert r.starttime == 670 and r.fields["credentials"] == FIELD_PERMISSION_DENIED


def test_malformed_stat_has_no_identity(proc):
    make_proc(proc, 311, 100, "x", 680, exe="/bin/x")
    (proc / "311" / "stat").write_text("311 (x")
    r = ProcessCollector(proc).inspect_identity(311, expected_starttime=680)
    assert r.reason == "malformed" and r.starttime is None and r.identity == IDENTITY_UNAVAILABLE


# ---------------------------------------------------------------------------------------- image consistency
def test_exec_during_retrieval_is_not_detected_documented_limitation(proc, monkeypatch):
    """execve keeps pid and starttime: identity binding cannot establish image consistency. After the stat read the
    process execs a new image; the result mixes the old comm with the new exe (identity still 'match')."""
    make_proc(proc, 312, 100, "bash", 690, exe="/usr/bin/bash")

    def execve():
        (proc / "312" / "exe").unlink()
        os.symlink("/usr/bin/curl", proc / "312" / "exe")
        (proc / "312" / "cmdline").write_bytes(b"curl\x00")
    hook_after(monkeypatch, "stat", execve)
    r = ProcessCollector(proc).inspect_identity(312, expected_starttime=690)
    assert r.identity == IDENTITY_MATCH and r.info.name == "bash" and r.info.exe == "/usr/bin/curl"
    assert r.fields["exe"] == r.fields["name"] == FIELD_AVAILABLE                   # no field claims image consistency


# ---------------------------------------------------------------------------------------- resources / compatibility
@linux_only
def test_no_descriptor_leak_on_success_failure_and_exception(proc, monkeypatch):
    make_proc(proc, 313, 100, "x", 700, exe="/bin/x")
    pcol = ProcessCollector(proc)
    before = open_fds()
    for _ in range(50):
        pcol.inspect_identity(313)
        pcol.inspect_identity(4040)                                               # missing
    assert open_fds() == before

    def boom(p, d, n):
        raise RuntimeError("bug")                                                  # programming error propagates
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(boom))
    for _ in range(20):
        with pytest.raises(RuntimeError):
            pcol.inspect_identity(313)
    assert open_fds() == before


def test_exactly_one_directory_open_and_no_retries(proc, monkeypatch):
    make_proc(proc, 314, 100, "x", 710, exe="/bin/x")
    pcol = ProcessCollector(proc)
    calls = []
    od, ra, rl = ProcessCollector._open_dir, ProcessCollector._read_at, ProcessCollector._readlink_at
    monkeypatch.setattr(ProcessCollector, "_open_dir", staticmethod(lambda b: (calls.append("opendir"), od(b))[1]))
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(lambda p, d, n: (calls.append(n), ra(p, d, n))[1]))
    monkeypatch.setattr(ProcessCollector, "_readlink_at",
                        staticmethod(lambda p, d, n: (calls.append(n), rl(p, d, n))[1]))
    shutil.rmtree(proc / "314" / "status") if (proc / "314" / "status").is_dir() else (proc / "314" / "status").unlink()
    pcol.inspect_identity(314)
    assert calls == ["opendir", "stat", "exe", "status"]                           # failure stops; nothing retried


def test_inspect_and_inspect_fields_contracts_unchanged(proc):
    make_proc(proc, 315, 100, "x", 720, exe="/bin/x")
    pcol = ProcessCollector(proc)
    r = pcol.inspect_identity(315)
    assert pcol.inspect(315) == (r.outcome, r.info, r.reason)
    assert pcol.inspect_fields(315) == (r.outcome, r.info, r.reason, r.fields)


# ---------------------------------------------------------------------------------------- collector integration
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


def collector(proc):
    c = ProcessEventCollector(proc, socket_factory=FakeSocket, spawn_probe=FakeChild, self_test_timeout_s=0.5)
    assert c.availability()[0]
    c.health.status = CollectorStatus.RUNNING
    return c


def test_exec_identity_mismatch_never_attaches_foreign_metadata(proc):
    """A mismatched EXEC's subject cannot be established: it is withheld. B's metadata is never attached to A and no
    observation for B is derived from the event."""
    c = collector(proc)
    make_proc(proc, 400, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 400, 10) + pc.encode_exec(400, 11))
    make_proc(proc, 400, 100, "B", 950, exe="/bin/B")                              # A gone; PID reused by B
    c.ingest(pc.encode_exec(400, 30))
    obs = c.poll()
    assert [(o.data["starttime"], o.data["exe"]) for o in obs] == [(800, "/bin/A")]  # only A's original creation
    d = c.diagnostics()
    assert d["enrichment_identity"]["exec"] == {"unverified": 0, "match": 1, "mismatch": 1, "unavailable": 0}
    assert d["attribution"]["exec_mismatch_ambiguous"] == 1 and d["stale_track_replaced"] == 1
    assert 400 not in c._tracks


def test_identity_without_metadata_when_status_fails_at_fork(proc, monkeypatch):
    """Previously the stat identity was discarded with the snapshot (creation emitted without starttime). Now the
    bound starttime is retained: the creation carries the identity, never the discarded metadata."""
    c = collector(proc)
    make_proc(proc, 401, 100, "x", 810, exe="/bin/x")
    real = ProcessCollector._read_at

    def deny_status(p, d, n):
        if n == "status" and p == 401:
            raise PermissionError(errno.EACCES, "x")
        return real(p, d, n)
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(deny_status))
    c.ingest(pc.encode_fork(100, 401, 10) + pc.encode_exec(401, 11) + pc.encode_exit(401, 12))
    obs = c.poll()
    cr = [o for o in obs if o.kind == "proc.exec"][0]
    assert cr.data["starttime"] == 810 and cr.data["name"] is None and cr.data["exe"] is None
    assert cr.data["enrichment"] == "exec_unavailable" and cr.data["identity"] == "pid+starttime"
    d = c.diagnostics()
    assert d["identity_without_metadata"]["fork"] == 1 and d["identity_without_metadata"]["exec"] == 1
    em = d["emitted_observations"]["create"]
    assert em["partial"] == 1 and em["historical"] == 1                           # identity came from the FORK attempt


def test_identity_without_metadata_in_exec_attempt_is_current_not_historical(proc, monkeypatch):
    c = collector(proc)
    c.ingest(pc.encode_fork(100, 402, 10))                                         # unreadable at FORK
    make_proc(proc, 402, 100, "x", 820, exe="/bin/x")
    real = ProcessCollector._read_at

    def deny_status(p, d, n):
        if n == "status" and p == 402:
            raise PermissionError(errno.EACCES, "x")
        return real(p, d, n)
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(deny_status))
    c.ingest(pc.encode_exec(402, 11))
    (o,) = c.poll()
    assert o.data["starttime"] == 820
    em = c.diagnostics()["emitted_observations"]["create"]
    assert em["partial"] == 1 and em["historical"] == 0


def test_identity_invariants(proc):
    c = collector(proc)
    make_proc(proc, 403, 100, "x", 830, exe="/bin/x")
    c.ingest(pc.encode_fork(100, 403, 10) + pc.encode_exec(403, 11) + pc.encode_exit(403, 12))
    c.ingest(pc.encode_fork(100, 404, 10) + pc.encode_exec(404, 11) + pc.encode_exit(404, 12))
    c.poll()
    d = c.diagnostics()
    for stage, a in d["enrichment_attempts"].items():
        assert sum(d["enrichment_identity"][stage].values()) == a["total"]
        assert d["identity_without_metadata"][stage] <= a["unavailable"]
