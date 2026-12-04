"""Phase 3D.4B audit: event attribution under PID reuse / delayed and missed notifications (B1), retained identity
and registry interaction (B2), descriptor-bound disappearance detection (B3), contracts and cleanup (B4).

Where two scenarios are indistinguishable to the collector (delayed EXEC after reuse vs. missed FORK, once loss has
occurred), tests assert the conservative policy, not a hidden ground truth."""
import errno
import os
import shutil
import sys
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import proc_connector as pc
from sentinel.collectors.process import (FIELD_EXITED, FIELD_PERMISSION_DENIED, FIELD_VANISHED, OK, UNREADABLE,
                                         VANISHED)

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


def summary(obs):
    return [(o.kind, o.data["starttime"], o.data["name"], bool(o.data.get("exec_transition"))) for o in obs]


def invariants(d):
    for stage, a in d["enrichment_attempts"].items():
        assert a["total"] == a["complete"] + a["partial"] + a["unavailable"]
        assert sum(d["enrichment_identity"][stage].values()) == a["total"]
        assert d["identity_without_metadata"][stage] <= a["unavailable"]
        for outcomes in d["enrichment_fields"][stage].values():
            assert sum(outcomes.values()) == a["total"]
    for e in d["emitted_observations"].values():
        assert e["total"] == e["complete"] + e["partial"] + e["unavailable"] and e["historical"] <= e["total"]


# ------------------------------------------------------------------------------------------------ B1
def test_b1_1_normal_exec_with_matching_identity(proc):
    c = collector(proc)
    make_proc(proc, 500, 100, "bash", 800, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 500, 10))
    make_proc(proc, 500, 100, "curl", 800, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(500, 11))
    assert summary(c.poll()) == [("proc.exec", 800, "curl", False)]
    assert c.diagnostics()["enrichment_identity"]["exec"]["match"] == 1


def test_b1_2_delayed_exec_after_pid_reuse_is_withheld_and_later_exit_carries_no_foreign_identity(proc):
    """Hidden truth here: A's EXEC is delayed and B took the PID. The collector cannot know this (same observation as
    a missed FORK of B), so the EXEC is withheld; A's later EXIT finds no track and, reading the running B, attaches
    no identity (no fabricated creation, no B identity on A's exit)."""
    c = collector(proc)
    make_proc(proc, 501, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 501, 10))                       # A tracked (not yet created: exec pending)
    shutil.rmtree(proc / "501")
    make_proc(proc, 501, 100, "B", 950, exe="/bin/B")            # A exited, PID reused by B before A's EXEC is handled
    c.ingest(pc.encode_exec(501, 11))                            # A's delayed EXEC (indistinguishable)
    assert c.poll() == [] and 501 not in c._tracks
    c.ingest(pc.encode_exit(501, 12))                            # A's delayed EXIT
    (o,) = c.poll()
    assert (o.kind, o.data["starttime"], o.data["name"]) == ("proc.exit", None, None)
    a = c.diagnostics()["attribution"]
    assert a["exec_mismatch_ambiguous"] == 1 and a["exit_not_zombie"] == 1


def test_b1_3_exec_after_missed_fork_with_loss_is_ambiguous_and_not_attributed(proc):
    c = collector(proc)
    make_proc(proc, 502, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 502, 10) + pc.encode_exec(502, 11))
    c.poll()
    c._mark_loss("simulated ENOBUFS (A's EXIT and B's FORK lost)")
    make_proc(proc, 502, 100, "B", 950, exe="/bin/B")
    c.ingest(pc.encode_exec(502, 30))                            # could be A's delayed EXEC or B's genuine EXEC
    assert c.poll() == []                                        # no attribution either way
    assert 502 not in c._tracks and c.c.stale_track_replaced == 1
    assert c.diagnostics()["attribution"]["exec_mismatch_ambiguous"] == 1


def test_b1_3b_exec_after_missed_fork_without_reported_loss_same_policy(proc):
    c = collector(proc)
    make_proc(proc, 512, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 512, 10) + pc.encode_exec(512, 11))
    c.poll()
    make_proc(proc, 512, 100, "B", 950, exe="/bin/B")            # A's EXIT and B's FORK missed, nothing reported
    c.ingest(pc.encode_exec(512, 30))                            # B's genuine EXEC (indistinguishable from b1_2)
    assert c.c.loss_events == 0 and c.poll() == [] and 512 not in c._tracks
    make_proc(proc, 512, 100, "B", 950, state="Z", exe=None, cmdline=b"")   # B exits (unreaped zombie)
    c.ingest(pc.encode_exit(512, 40))                            # B's EXIT
    (o,) = c.poll()
    # events-only (no poller): B's exit is reported (identity accepted by the zombie heuristic), but B's creation,
    # carried only by the withheld EXEC, is lost
    assert (o.kind, o.data["starttime"]) == ("proc.exit", 950)


def test_b1_4_mismatch_with_complete_foreign_metadata_never_contaminates_tracked(proc):
    c = collector(proc)
    make_proc(proc, 503, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 503, 10) + pc.encode_exec(503, 11))
    first = c.poll()
    make_proc(proc, 503, 100, "B", 950, exe="/bin/B")
    c.ingest(pc.encode_exec(503, 30))
    assert c.poll() == []                                        # withheld: no B metadata under A's identity
    assert [o.data["exe"] for o in first] == ["/bin/A"] and 503 not in c._tracks


def test_b1_5_mismatch_with_failed_metadata_retrieval(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 504, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 504, 10) + pc.encode_exec(504, 11))
    c.poll()
    make_proc(proc, 504, 100, "B", 950, exe="/bin/B")
    real = ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x")) if n == "status" else real(p, d, n)))
    c.ingest(pc.encode_exec(504, 30))                            # B's stat identity acquired, metadata discarded
    assert c.poll() == []
    d = c.diagnostics()
    assert d["identity_without_metadata"]["exec"] == 1 and d["attribution"]["exec_mismatch_ambiguous"] == 1
    assert d["enrichment_identity"]["exec"]["mismatch"] == 1     # retrieval succeeded for identity, attribution did not


def test_b1_6_delayed_exit_of_untracked_process_while_pid_held_by_running_process(proc):
    """A's EXIT arrives after A was reaped and B (running) took the PID: B's identity must not be put on A's exit."""
    c = collector(proc)
    make_proc(proc, 505, 100, "B", 950, state="S", exe="/bin/B")
    c.ingest(pc.encode_exit(505, 40))                            # untracked A's exit
    (o,) = c.poll()
    assert o.kind == "proc.exit" and o.data["starttime"] is None and o.data["name"] is None
    assert c.diagnostics()["attribution"]["exit_not_zombie"] == 1


def test_b1_6b_untracked_exit_with_zombie_read_keeps_identity(proc):
    c = collector(proc)
    make_proc(proc, 506, 100, "z", 960, state="Z", exe=None, cmdline=b"")
    c.ingest(pc.encode_exit(506, 40))
    (o,) = c.poll()
    assert o.data["starttime"] == 960 and o.data["name"] == "z"


def test_b1_7_delayed_fork_whose_pid_now_belongs_to_another_process(proc):
    c = collector(proc)
    make_proc(proc, 507, 300, "D", 990, exe="/bin/D")             # child C reaped; D (parent 300) holds the PID
    c.ingest(pc.encode_fork(100, 507, 10))                       # C's delayed FORK from parent 100
    t = c._tracks[507]
    assert t.starttime is None and t.fork_info is None           # D neither identified nor described as C
    assert c.diagnostics()["attribution"]["fork_parent_mismatch"] == 1


def test_b1_8_new_process_without_tracked_identity_unchanged(proc):
    c = collector(proc)
    make_proc(proc, 508, 100, "nc", 10_500, exe="/usr/bin/nc")
    c.ingest(pc.encode_exec(508, 20))
    (o,) = c.poll()
    assert o.data["starttime"] == 10_500 and o.data["name"] == "nc" and "exec_transition" not in o.data
    assert c.diagnostics()["enrichment_identity"]["exec"]["unverified"] == 1


def test_b1_9_duplicate_suppression_after_ambiguous_attribution(proc):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    c = collector(proc, registry=reg)
    make_proc(proc, 509, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 509, 10) + pc.encode_exec(509, 11))
    c.poll()
    c._mark_loss("simulated")
    shutil.rmtree(proc / "509")
    make_proc(proc, 509, 100, "B", 950, exe="/bin/B")
    c.ingest(pc.encode_exec(509, 30))
    assert c.poll() == []                                        # ambiguous: nothing from the event source
    p = [o for o in poller.poll() if o.data["pid"] == 509]       # B reported once, by the poller (reconciliation)
    creates = [o for o in p if o.kind == "proc.exec"]
    assert [(o.data["starttime"], o.data["name"]) for o in creates] == [(950, "B")]


def test_b1_10_legitimate_lifecycle_preserved(proc):
    c = collector(proc)
    make_proc(proc, 510, 100, "bash", 800, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 510, 10))
    make_proc(proc, 510, 100, "curl", 800, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(510, 11) + pc.encode_exit(510, 12))
    assert summary(c.poll()) == [("proc.exec", 800, "curl", False), ("proc.exit", 800, "curl", False)]
    invariants(c.diagnostics())


# ------------------------------------------------------------------------------------------------ B2
def deny_status(monkeypatch, pid):
    real = ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x"))
        if (n == "status" and p == pid) else real(p, d, n)))
    return real


def test_b2_identity_only_creation_then_enriched_polling_single_creation(proc, monkeypatch):
    reg = ProcessIdentityRegistry()
    c = collector(proc, registry=reg)
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    make_proc(proc, 600, 100, "x", 1100, exe="/bin/x")
    real = deny_status(monkeypatch, 600)
    c.ingest(pc.encode_fork(100, 600, 10) + pc.encode_exec(600, 11))
    (o,) = c.poll()
    assert o.data["starttime"] == 1100 and o.data["name"] is None
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(real))
    assert [x for x in poller.poll() if x.data["pid"] == 600] == []   # exact (pid, starttime) key: suppressed


def test_b2_enriched_polling_then_identity_only_event(proc, monkeypatch):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    make_proc(proc, 601, 100, "x", 1110, exe="/bin/x")
    assert [o.kind for o in poller.poll()] == ["proc.exec"]
    c = collector(proc, registry=reg)
    deny_status(monkeypatch, 601)
    c.ingest(pc.encode_exec(601, 11))
    assert c.poll() == [] and c.c.duplicates_suppressed == 1


def test_b2_identity_only_creation_then_exit_same_instance(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 602, 100, "x", 1120, exe="/bin/x")
    deny_status(monkeypatch, 602)
    c.ingest(pc.encode_fork(100, 602, 10) + pc.encode_exec(602, 11) + pc.encode_exit(602, 12))
    obs = c.poll()
    assert [(o.kind, o.data["starttime"]) for o in obs] == [("proc.exec", 1120), ("proc.exit", 1120)]


def test_b2_unverified_retained_identity_from_reused_pid_rejected_at_fork(proc, monkeypatch):
    c = collector(proc)
    make_proc(proc, 603, 300, "D", 1130, exe="/bin/D")
    deny_status(monkeypatch, 603)
    c.ingest(pc.encode_fork(100, 603, 10))
    assert c._tracks[603].starttime is None                      # retained identity not attributed (parent mismatch)
    d = c.diagnostics()
    assert d["identity_without_metadata"]["fork"] == 1 and d["attribution"]["fork_parent_mismatch"] == 1


def test_b2_distinct_known_starttimes_for_reused_pid_both_reported(proc):
    c = collector(proc, registry=ProcessIdentityRegistry())
    make_proc(proc, 604, 100, "a", 700, exe="/bin/a")
    c.ingest(pc.encode_fork(100, 604, 10) + pc.encode_exec(604, 11) + pc.encode_exit(604, 12))
    shutil.rmtree(proc / "604")
    make_proc(proc, 604, 100, "b", 900, exe="/bin/b")
    c.ingest(pc.encode_fork(100, 604, 20) + pc.encode_exec(604, 21) + pc.encode_exit(604, 22))
    assert [(o.kind, o.data["starttime"]) for o in c.poll()] == [
        ("proc.exec", 700), ("proc.exit", 700), ("proc.exec", 900), ("proc.exit", 900)]


def test_b2_counter_reconciliation_across_mixed_paths(proc, monkeypatch):
    c = collector(proc, registry=ProcessIdentityRegistry())
    make_proc(proc, 605, 100, "x", 1150, exe="/bin/x")
    make_proc(proc, 606, 300, "y", 1160, exe="/bin/y")
    c.ingest(pc.encode_fork(100, 605, 10) + pc.encode_exec(605, 11) + pc.encode_fork(100, 606, 12))
    c.ingest(pc.encode_exit(607, 13))
    c.poll()
    invariants(c.diagnostics())


# ------------------------------------------------------------------------------------------------ B3
def test_b3_disappearance_without_reuse(proc, monkeypatch):
    make_proc(proc, 700, 100, "x", 1200, exe="/bin/x")
    real = ProcessCollector._readlink_at

    def gone(p, d, n):
        shutil.rmtree(proc / "700")
        raise FileNotFoundError(errno.ENOENT, "x")
    monkeypatch.setattr(ProcessCollector, "_readlink_at", staticmethod(gone))
    r = ProcessCollector(proc).inspect_identity(700)
    assert r.outcome == VANISHED and r.fields["exe"] == FIELD_VANISHED


def test_b3_replacement_numeric_pid_directory_does_not_mask_disappearance(proc, monkeypatch):
    """The original directory disappears and a replacement /proc/<pid> appears (PID reuse). The disappearance check
    is descriptor-bound, so the replacement neither supplies data nor turns 'vanished' into a field failure."""
    make_proc(proc, 701, 100, "A", 1210, exe="/bin/A")

    def gone_and_replaced(p, d, n):
        shutil.rmtree(proc / "701")
        make_proc(proc, 701, 100, "B", 1999, exe="/bin/B")
        raise FileNotFoundError(errno.ENOENT, "x")
    monkeypatch.setattr(ProcessCollector, "_readlink_at", staticmethod(gone_and_replaced))
    r = ProcessCollector(proc).inspect_identity(701)
    assert r.outcome == VANISHED and r.fields["exe"] == FIELD_VANISHED and r.starttime == 1210
    assert r.info is None


def test_b3_bound_stat_read_esrch(proc, monkeypatch):
    make_proc(proc, 702, 100, "x", 1220, exe="/bin/x")
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(ProcessLookupError(errno.ESRCH, "x"))))
    r = ProcessCollector(proc).inspect_identity(702)
    assert (r.outcome, r.starttime, r.fields["starttime"]) == (VANISHED, None, FIELD_VANISHED)


def test_b3_bound_optional_read_esrch(proc, monkeypatch):
    make_proc(proc, 703, 100, "x", 1230, exe="/bin/x")
    monkeypatch.setattr(ProcessCollector, "_readlink_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(ProcessLookupError(errno.ESRCH, "x"))))
    r = ProcessCollector(proc).inspect_identity(703)
    assert r.outcome == VANISHED and r.fields["exe"] == FIELD_VANISHED and r.starttime == 1230


def test_b3_exe_enoent_while_instance_accessible(proc):
    make_proc(proc, 704, 100, "z", 1240, state="Z", exe=None, cmdline=b"")
    r = ProcessCollector(proc).inspect_identity(704)
    assert r.outcome == OK and r.fields["exe"] == FIELD_EXITED                       # not vanished


def test_b3_permission_denied_optional_read_is_not_disappearance(proc, monkeypatch):
    make_proc(proc, 705, 100, "x", 1250, exe="/bin/x")
    monkeypatch.setattr(ProcessCollector, "_readlink_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x"))))
    r = ProcessCollector(proc).inspect_identity(705)
    assert r.outcome == OK and r.fields["exe"] == FIELD_PERMISSION_DENIED


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc/self/fd")
def test_b3_descriptor_cleanup_on_every_failure_path(proc, monkeypatch):
    make_proc(proc, 706, 100, "x", 1260, exe="/bin/x")
    pcol = ProcessCollector(proc)
    before = len(os.listdir("/proc/self/fd"))
    ra, rl = ProcessCollector._read_at, ProcessCollector._readlink_at
    failures = [
        ("_readlink_at", lambda p, d, n: (_ for _ in ()).throw(ProcessLookupError(errno.ESRCH, "x"))),
        ("_readlink_at", lambda p, d, n: (_ for _ in ()).throw(FileNotFoundError(errno.ENOENT, "x"))),
        ("_read_at", lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x"))),
        ("_read_at", lambda p, d, n: b"garbage" if n == "stat" else ra(p, d, n)),
        ("_read_at", lambda p, d, n: b"\xff\xfe" if n == "status" else ra(p, d, n)),
    ]
    for attr, fn in failures:
        monkeypatch.setattr(ProcessCollector, attr, staticmethod(fn))
        for _ in range(10):
            pcol.inspect_identity(706)
        monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(ra))
        monkeypatch.setattr(ProcessCollector, "_readlink_at", staticmethod(rl))
    pcol.inspect_identity(99999)                                                  # open fails: nothing to close
    assert len(os.listdir("/proc/self/fd")) == before


# ------------------------------------------------------------------------------------------------ B4
def test_b4_failed_cmdline_still_empty_string_and_contracts(proc, monkeypatch):
    make_proc(proc, 707, 100, "x", 1270, exe="/bin/x")
    real = ProcessCollector._read_at
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(
        lambda p, d, n: (_ for _ in ()).throw(PermissionError(errno.EACCES, "x")) if n == "cmdline" else real(p, d, n)))
    pcol = ProcessCollector(proc)
    o, info, reason = pcol.inspect(707)
    assert (o, reason) == (OK, None) and info.cmdline == "" and isinstance(info.ruid, int)
    assert len(pcol.inspect_fields(707)) == 4 and pcol.inspect_fields(707)[3]["cmdline"] == FIELD_PERMISSION_DENIED
    assert pcol.read_proc(707).cmdline == ""


def test_b1_9b_hybrid_polling_recovery_without_reported_loss(proc):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    c = collector(proc, registry=reg)
    make_proc(proc, 513, 100, "A", 800, exe="/bin/A")
    c.ingest(pc.encode_fork(100, 513, 10) + pc.encode_exec(513, 11))
    c.poll()
    shutil.rmtree(proc / "513")
    make_proc(proc, 513, 100, "B", 950, exe="/bin/B")
    c.ingest(pc.encode_exec(513, 30))
    assert c.poll() == [] and c.c.loss_events == 0
    creates = [o for o in poller.poll() if o.data["pid"] == 513 and o.kind == "proc.exec"]
    assert [(o.data["starttime"], o.data["name"]) for o in creates] == [(950, "B")]   # recovered once, by polling


# ------------------------------------------------------------------------------------------------ heuristic limits
def test_fork_ppid_match_is_not_verification_same_parent_other_child(proc):
    """RESIDUAL AMBIGUITY: child C of parent 100 exited and another child D of the same parent reused the PID.
    The ppid check cannot exclude D, so C's delayed FORK is (wrongly, undetectably) associated with D's identity."""
    c = collector(proc)
    make_proc(proc, 514, 100, "D", 1500, exe="/bin/D")            # D, also a child of 100, holds C's old PID
    c.ingest(pc.encode_fork(100, 514, 10))                        # C's delayed FORK
    assert c._tracks[514].starttime == 1500                       # accepted: compatible, not verified
    assert c.diagnostics()["attribution"]["fork_parent_mismatch"] == 0


def test_exit_zombie_is_not_verification_other_zombie(proc):
    """RESIDUAL AMBIGUITY: A's EXIT is handled after A was reaped and B (also exited, unreaped) holds the PID. The
    zombie check cannot exclude B, so B's identity is (wrongly, undetectably) put on A's exit."""
    c = collector(proc)
    make_proc(proc, 515, 100, "B", 1600, state="Z", exe=None, cmdline=b"")
    c.ingest(pc.encode_exit(515, 40))                             # A's delayed EXIT
    (o,) = c.poll()
    assert o.data["starttime"] == 1600                            # accepted: compatible, not verified
    assert c.diagnostics()["attribution"]["exit_not_zombie"] == 0
