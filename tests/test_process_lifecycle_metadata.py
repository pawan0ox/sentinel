"""Phase 3D.4C: historical vs current metadata across EXEC transitions (D4), fork_only semantics under possible
missed EXEC (D5), historical parent / credential handling, identity safety, diagnostics and consumer compatibility.

Deterministic: synthetic /proc + scripted CN_PROC messages. Where hidden ground truth is indistinguishable (an EXEC
that happened but was never observed), tests assert the same supported interpretation."""
import errno
import os
import shutil
from datetime import datetime, timezone
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import proc_connector as pc
from sentinel.collectors.base import RawObservation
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


def vanish_exec_reads(monkeypatch, pid):
    """EXEC enrichment fails (process image unreadable) while the instance is still there."""
    real = ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x"))
        if (p == pid and n == "status") else real(p, d, n)))
    return real


def restore(monkeypatch, real):
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(real))


def by_kind(obs):
    return {(o.kind, bool(o.data.get("exec_transition"))): o.data for o in obs}


# ---------------------------------------------------------------------------------------- historical metadata
def test_fork_then_successful_exec_then_exit_current_image_throughout(proc):
    c = collector(proc)
    make_proc(proc, 500, 100, "bash", 800, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 500, 10))
    make_proc(proc, 500, 100, "curl", 800, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(500, 11) + pc.encode_exit(500, 12))
    obs = by_kind(c.poll())
    cr, ex = obs[("proc.exec", False)], obs[("proc.exit", False)]
    assert (cr["name"], cr["exe"], cr["enrichment"]) == ("curl", "/usr/bin/curl", "complete")
    assert (ex["name"], ex["exe"], ex["enrichment"]) == ("curl", "/usr/bin/curl", "complete")
    assert "previous_image" not in cr and "previous_image" not in ex and "fork_parent_pid" not in cr


def test_fork_then_failed_exec_then_exit_never_presents_fork_image_as_current(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 501, 100, "bash", 810, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 501, 10))
    vanish_exec_reads(monkeypatch, 501)
    c.ingest(pc.encode_exec(501, 11) + pc.encode_exit(501, 12))
    obs = by_kind(c.poll())
    for key in (("proc.exec", False), ("proc.exit", False)):
        d = obs[key]
        assert d["name"] is None and d["exe"] is None and d["cmdline"] is None and d["ruid"] is None
        assert d["ppid"] is None and d["state"] is None and d["starttime"] == 810         # identity preserved
        assert d["previous_image"] == {"name": "bash", "exe": "/usr/bin/bash", "cmdline": "bash -x",
                                       "observed_at": "fork"}
        assert d["enrichment"] == "exec_unavailable"
        assert d["fork_parent_pid"] == 100                                                # historical relation
    assert c._tracks == {} and c.diagnostics()["lifecycle"]["exit_image_unknown"] == 1


def test_failed_fork_then_successful_exec(proc):
    c = collector(proc)
    c.ingest(pc.encode_fork(100, 502, 10))                                               # unreadable at FORK
    make_proc(proc, 502, 100, "curl", 820, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(502, 11) + pc.encode_exit(502, 12))
    obs = by_kind(c.poll())
    assert obs[("proc.exec", False)]["exe"] == "/usr/bin/curl"
    assert obs[("proc.exit", False)]["exe"] == "/usr/bin/curl" and "previous_image" not in obs[("proc.exit", False)]


def test_historical_fork_parent_preserved_when_current_ppid_differs_after_reparenting(proc):
    c = collector(proc)
    make_proc(proc, 503, 100, "child", 830, exe="/bin/child")
    c.ingest(pc.encode_fork(100, 503, 10))
    make_proc(proc, 503, 1, "daemon", 830, exe="/usr/sbin/daemon")                        # parent died: reparented
    c.ingest(pc.encode_exec(503, 11))
    (o,) = c.poll()
    assert o.data["ppid"] == 1 and o.data["fork_parent_pid"] == 100                        # current vs historical


def test_historical_credentials_never_presented_as_current(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 504, 100, "su", 840, uid=1000, exe="/bin/su")
    c.ingest(pc.encode_fork(100, 504, 10))
    make_proc(proc, 504, 100, "su", 840, uid=0, exe="/bin/su")                             # setuid exec: uid 0 now
    c.ingest(pc.encode_exec(504, 11))
    (o,) = c.poll()
    assert o.data["ruid"] == 0 and o.data["euid"] == 0                                     # current (exec read)
    vanish_exec_reads(monkeypatch, 504)
    c.ingest(pc.encode_exec(504, 20))                                                      # second exec unreadable
    (t,) = c.poll()
    assert t.data["ruid"] is None and t.data["euid"] is None                               # unknown, never 0/1000
    assert set(t.data["previous_image"]) == {"name", "exe", "cmdline", "observed_at"}      # no credentials in history


# ---------------------------------------------------------------------------------------- multiple EXEC
def test_two_successful_execs_then_exit(proc):
    c = collector(proc)
    make_proc(proc, 510, 100, "bash", 900, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 510, 10) + pc.encode_exec(510, 11))
    make_proc(proc, 510, 100, "python3", 900, exe="/usr/bin/python3")
    c.ingest(pc.encode_exec(510, 20))
    make_proc(proc, 510, 100, "curl", 900, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(510, 30) + pc.encode_exit(510, 31))
    obs = c.poll()
    trans = [o.data for o in obs if o.data.get("exec_transition")]
    assert [(t["previous_name"], t["name"]) for t in trans] == [("bash", "python3"), ("python3", "curl")]
    assert [o for o in obs if o.kind == "proc.exit"][0].data["exe"] == "/usr/bin/curl"


def test_successful_exec_then_failed_exec_then_exit_does_not_claim_image_a(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 511, 100, "bash", 910, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 511, 10))
    make_proc(proc, 511, 100, "imgA", 910, exe="/bin/imgA")
    c.ingest(pc.encode_exec(511, 11))                                                      # EXEC A ok
    vanish_exec_reads(monkeypatch, 511)
    c.ingest(pc.encode_exec(511, 20) + pc.encode_exit(511, 21))                            # EXEC B fails, EXIT
    obs = c.poll()
    tb = [o.data for o in obs if o.data.get("exec_transition")][0]
    ex = [o.data for o in obs if o.kind == "proc.exit"][0]
    assert tb["previous_name"] == "imgA" and tb["name"] is None                            # B: image unknown
    assert ex["exe"] is None and ex["previous_image"]["exe"] == "/bin/imgA"
    assert ex["previous_image"]["observed_at"] == "exec"


def test_failed_exec_then_later_successful_exec(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 512, 100, "bash", 920, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 512, 10) + pc.encode_exec(512, 11))
    c.poll()
    real = vanish_exec_reads(monkeypatch, 512)
    c.ingest(pc.encode_exec(512, 20))                                                      # fails
    c.poll()
    restore(monkeypatch, real)
    make_proc(proc, 512, 100, "curl", 920, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(512, 30) + pc.encode_exit(512, 31))
    obs = c.poll()
    t = [o.data for o in obs if o.data.get("exec_transition")][0]
    assert t["name"] == "curl" and t["previous_name"] is None      # the image before this EXEC is unknown
    assert [o for o in obs if o.kind == "proc.exit"][0].data["exe"] == "/usr/bin/curl"


# ---------------------------------------------------------------------------------------- fork_only (D5)
def test_fork_then_exit_without_observed_exec_is_fork_only_not_proof_of_no_exec(proc):
    c = collector(proc)
    make_proc(proc, 520, 100, "bash", 1000, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 520, 10) + pc.encode_exit(520, 20))
    cr = [o.data for o in c.poll() if o.kind == "proc.exec"][0]
    assert cr["enrichment"] == "fork_only" and "loss_during_lifetime" not in cr
    assert c.diagnostics()["lifecycle"]["fork_only"] == 1


def test_fork_then_reported_loss_then_exit_is_marked_uncertain(proc):
    c = collector(proc)
    make_proc(proc, 521, 100, "bash", 1010, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 521, 10))
    c._mark_loss("simulated ENOBUFS")
    c.ingest(pc.encode_exit(521, 20))
    cr = [o.data for o in c.poll() if o.kind == "proc.exec"][0]
    assert cr["enrichment"] == "fork_only" and cr["loss_during_lifetime"] is True
    lc = c.diagnostics()["lifecycle"]
    assert lc["fork_only"] == 1 and lc["fork_only_loss_reported"] == 1


def test_missed_exec_without_reported_loss_same_interpretation_as_no_exec(proc):
    """Hidden truth: the child exec'd /usr/bin/curl but the EXEC notification was never delivered and no loss was
    reported. The collector cannot know: same fork_only interpretation as test_fork_then_exit_without_observed_exec."""
    c = collector(proc)
    make_proc(proc, 522, 100, "bash", 1020, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 522, 10))
    make_proc(proc, 522, 100, "curl", 1020, exe="/usr/bin/curl")                          # unobserved exec
    c.ingest(pc.encode_exit(522, 20))
    cr = [o.data for o in c.poll() if o.kind == "proc.exec"][0]
    assert cr["enrichment"] == "fork_only" and cr["name"] == "bash" and "loss_during_lifetime" not in cr


def test_fork_grace_creation_then_successful_exec(proc):
    clk = Clock()
    c = collector(proc, clock=clk)
    make_proc(proc, 523, 100, "bash", 1030, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 523, 10))
    clk.t += 0.3
    (g,) = c.poll()
    assert g.data["enrichment"] == "fork_only"
    make_proc(proc, 523, 100, "curl", 1030, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(523, 20))
    (t,) = c.poll()
    assert t.data["exec_transition"] and t.data["previous_name"] == "bash" and t.data["name"] == "curl"


def test_fork_grace_creation_then_failed_exec(proc, monkeypatch):
    clk = Clock()
    c = collector(proc, clock=clk)
    make_proc(proc, 524, 100, "bash", 1040, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 524, 10))
    clk.t += 0.3
    c.poll()
    vanish_exec_reads(monkeypatch, 524)
    c.ingest(pc.encode_exec(524, 20) + pc.encode_exit(524, 21))
    obs = c.poll()
    t = [o.data for o in obs if o.data.get("exec_transition")][0]
    ex = [o.data for o in obs if o.kind == "proc.exit"][0]
    assert t["previous_name"] == "bash" and t["name"] is None and t["previous_image"]["observed_at"] == "fork"
    assert ex["exe"] is None and ex["enrichment"] == "exec_unavailable"


# ---------------------------------------------------------------------------------------- identity safety
def test_pid_reuse_distinct_identities_no_history_transfer(proc):
    c = collector(proc, registry=ProcessIdentityRegistry())
    make_proc(proc, 530, 100, "a", 700, exe="/bin/a")
    c.ingest(pc.encode_fork(100, 530, 10) + pc.encode_exec(530, 11) + pc.encode_exit(530, 12))
    shutil.rmtree(proc / "530")
    c.ingest(pc.encode_fork(100, 530, 20))                                                # B: unreadable at FORK
    make_proc(proc, 530, 100, "b", 900, exe="/bin/b")
    c.ingest(pc.encode_exec(530, 21) + pc.encode_exit(530, 22))
    obs = c.poll()
    b = [o.data for o in obs if o.data["starttime"] == 900]
    assert b and all("previous_image" not in d or d["previous_image"]["exe"] != "/bin/a" for d in b)
    assert all(d["exe"] in ("/bin/b", None) for d in b)


def test_ambiguous_exec_mismatch_still_withheld_and_no_history_update(proc):
    c = collector(proc)
    make_proc(proc, 531, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 531, 10) + pc.encode_exec(531, 11))
    c.poll()
    make_proc(proc, 531, 100, "B", 950, exe="/bin/B")
    c.ingest(pc.encode_exec(531, 30))
    assert c.poll() == [] and 531 not in c._tracks                                        # 3D.4B policy intact
    assert c.diagnostics()["attribution"]["exec_mismatch_ambiguous"] == 1


def test_registry_suppression_unchanged_with_historical_keys(proc, monkeypatch):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    c = collector(proc, registry=reg)
    make_proc(proc, 532, 100, "bash", 1050, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 532, 10))
    vanish_exec_reads(monkeypatch, 532)
    c.ingest(pc.encode_exec(532, 11))
    (o,) = c.poll()                                                                        # identity-only creation
    assert o.data["starttime"] == 1050 and "previous_image" in o.data
    assert [x for x in poller.poll() if x.data["pid"] == 532 and x.kind == "proc.exec"] == []


# ---------------------------------------------------------------------------------------- diagnostics / consumers
def test_historical_snapshot_does_not_inflate_current_completeness(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 540, 100, "bash", 1100, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 540, 10))
    vanish_exec_reads(monkeypatch, 540)
    c.ingest(pc.encode_exec(540, 11) + pc.encode_exit(540, 12))
    c.poll()
    d = c.diagnostics()
    for kind in ("create", "exit"):
        e = d["emitted_observations"][kind]
        assert e["complete"] == 0 and e["partial"] == 1
    for stage, a in d["enrichment_attempts"].items():
        assert a["total"] == a["complete"] + a["partial"] + a["unavailable"]
        assert sum(d["enrichment_identity"][stage].values()) == a["total"]
        for outcomes in d["enrichment_fields"][stage].values():
            assert sum(outcomes.values()) == a["total"]
    em, eo = d["emitted"], d["emitted_observations"]
    assert em.get("proc.exec", 0) == eo["create"]["total"] + eo["exec_transition"]["total"]
    assert em.get("proc.exit", 0) == eo["exit"]["total"]
    assert d["lifecycle"]["transition_image_unknown"] == 1 and d["lifecycle"]["exit_image_unknown"] == 1


def test_lifecycle_tags_not_counted_for_suppressed_observations(proc, monkeypatch):
    reg = ProcessIdentityRegistry()
    assert reg.claim("exit", 541, 1110, source="process")
    c = collector(proc, registry=reg)
    make_proc(proc, 541, 100, "bash", 1110, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 541, 10))
    vanish_exec_reads(monkeypatch, 541)
    c.ingest(pc.encode_exec(541, 11) + pc.encode_exit(541, 12))
    c.poll()
    lc = c.diagnostics()["lifecycle"]
    assert lc["exit_image_unknown"] == 0 and lc["transition_image_unknown"] == 1          # exit suppressed


def test_normalization_and_context_do_not_treat_history_as_current(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 542, 100, "bash", 1120, exe="/tmp/evil")                               # fork image under /tmp
    c.ingest(pc.encode_fork(100, 542, 10))
    vanish_exec_reads(monkeypatch, 542)
    c.ingest(pc.encode_exec(542, 11))
    (o,) = c.poll()
    ev = Normalizer().translate(o)
    assert ev.metadata.get("exe") is None and ev.target is None                            # SEN-006 reads metadata.exe
    assert ev.metadata["previous_image"]["exe"] == "/tmp/evil" and ev.metadata["fork_parent_pid"] == 100
    assert ev.ppid is None and ev.uid is None
    ctx = ContextEngine(900)
    ctx.handle(ev)
    node = ctx.process_node(542)
    assert node is not None and node.attrs.get("exe") is None and node.attrs.get("uid") is None


def test_detection_does_not_fire_on_historical_untrusted_exe(proc, monkeypatch):
    from sentinel.config import SentinelConfig
    from sentinel.detection import DetectionEngine
    c = collector(proc)
    make_proc(proc, 543, 100, "bash", 1130, exe="/tmp/evil")
    c.ingest(pc.encode_fork(100, 543, 10))
    vanish_exec_reads(monkeypatch, 543)
    c.ingest(pc.encode_exec(543, 11))
    (o,) = c.poll()
    ev = Normalizer().translate(o)
    ctx = ContextEngine(900)
    ctx.handle(ev)
    dets = DetectionEngine(SentinelConfig().detection, ctx).handle(ev)
    assert [d for d in dets if d.rule_id == "SEN-006"] == []
