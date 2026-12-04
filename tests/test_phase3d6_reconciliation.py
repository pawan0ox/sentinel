"""Phase 3D.6 Batch 2: corrective diagnostic gate (socket sample provenance, closure races, sequence scopes, queue
accounting across restart, snapshot consistency, receive-error classification) and 3D.6D/E/F (loss epochs, bounded
stale-track verification, missing-lifecycle handling, PID-reuse safeguards, registry boundary). Deterministic:
interleavings are forced by injecting actions into the verification read, never by sleeps."""
import errno
import os
import socket
import sys
import threading
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector
from sentinel.collectors.base import RawObservation
from sentinel.collectors import proc_connector as pc
from sentinel.collectors import process_events as pe
from sentinel.collectors.process import UNREADABLE, StatResult
from sentinel.collectors.process_identity import ProcessIdentityRegistry
from sentinel.context.engine import ContextEngine
from sentinel.normalize import Normalizer

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "native_validation"))
import phase3d5_synthetic_probes as probes  # noqa: E402

HDR = "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n"


def nl_row(pid, drops, inode):
    return f"0000000000000000 11  {pid:<10} 00000001 0        0        0     2        {drops:<8} {inode}\n"


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class IdSock:
    def __init__(self, inode, port=4321, rcvbuf=212992):
        self.inode, self.port, self.rcvbuf = inode, port, rcvbuf

    def identity(self):
        return {"inode": self.inode, "portid": self.port}

    def effective_rcvbuf(self):
        return self.rcvbuf

    def recv(self, timeout):
        return None

    def open(self):
        pass

    def close(self):
        pass


class Env:
    """Collector + fake /proc + optional shared registry; helpers that drive notifications with rising kernel ts."""

    def __init__(self, tmp_path, registry=False, instrument=False, **kw):
        self.proc = probes.proc_tree(tmp_path, "proc")
        self.reg = ProcessIdentityRegistry(clock=Clock()) if registry else None
        self.c = ProcessEventCollector(self.proc, registry=self.reg, socket_factory=probes.FakeSock,
                                       spawn_probe=probes.Child, self_test_timeout_s=0.5, instrument=instrument,
                                       clock=Clock(), **kw)
        self.c.health.status = CollectorStatus.RUNNING
        self.ts = 100
        self.emitted = []

    def tick(self):
        self.ts += 10
        return self.ts

    def mkproc(self, pid, start, name="p", ppid=100):
        probes.make_proc(self.proc, pid, ppid, name, start, f"/bin/{name}")

    def rm(self, pid):
        d = Path(self.proc) / str(pid)
        for f in d.iterdir():
            f.unlink()
        d.rmdir()

    def fork(self, pid, ppid=100):
        self.c.ingest(pc.encode_fork(ppid, pid, self.tick()))

    def exec(self, pid):
        self.c.ingest(pc.encode_exec(pid, self.tick()))

    def exit(self, pid, ts=None):
        self.c.ingest(pc.encode_exit(pid, ts if ts is not None else self.tick()))

    def spawn(self, pid, start, name="p"):
        self.mkproc(pid, start, name)
        self.fork(pid)
        self.exec(pid)

    def poll(self):
        out = self.c.poll()
        self.emitted.extend(out)
        return out

    def d(self):
        return self.c.diagnostics()

    def kinds(self, pid=None):
        return [(o.kind, o.data["pid"], o.data.get("starttime")) for o in self.emitted
                if pid is None or o.data["pid"] == pid]


# =============================================================== PART A: corrective gate
def test_socket_cache_never_returns_previous_socket_sample(tmp_path):
    e = Env(tmp_path)
    (Path(e.proc) / "net").mkdir()
    nl = Path(e.proc) / "net" / "netlink"
    nl.write_text(HDR + nl_row(4321, 25, 111))
    e.c._sock, e.c._sock_gen = IdSock(111), 1
    a = e.c.socket_stats(force=True)
    assert a["status"] == "available" and a["drops"] == 25 and a["socket_generation"] == 1
    nl.write_text(HDR + nl_row(4321, 0, 222))              # socket A closed, socket B opened (same port reused)
    e.c._sock, e.c._sock_gen = IdSock(222), 2
    b = e.c.socket_stats()                                  # within the 5 s interval
    assert b["source"] == "fresh" and b["drops"] == 0 and b["inode"] == 222 and b["socket_generation"] == 2
    c2 = e.c.socket_stats()
    assert c2["source"] == "cache" and c2["inode"] == 222 and c2["age_s"] == 0.0


def test_socket_cache_invalidated_by_restart_and_disconnect(tmp_path):
    e = Env(tmp_path)
    (Path(e.proc) / "net").mkdir()
    (Path(e.proc) / "net" / "netlink").write_text(HDR + nl_row(4321, 3, 111))
    e.c._sock, e.c._sock_gen = IdSock(111), 1
    assert e.c.socket_stats(force=True)["drops"] == 3
    e.c._session += 1                                       # restart: new session (generation may repeat)
    assert e.c.socket_stats()["source"] == "fresh"
    e.c._sock = None
    e.c._sock_gen += 1
    r = e.c.socket_stats()
    assert r["status"] == "unavailable" and "drops" not in r


def test_socket_replaced_during_sampling_is_classified_stale(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.c._sock, e.c._sock_gen = IdSock(111), 1

    def sample(path, inode, port):
        e.c._sock, e.c._sock_gen = IdSock(222), 2           # listener installs a new socket mid-read
        return {"status": "available", "drops": 25, "rmem": 0, "inode": inode, "portid": port}
    monkeypatch.setattr(pe, "read_netlink_socket_stats", sample)
    r = e.c.socket_stats(force=True)
    assert r["status"] == "stale_socket_replaced" and "drops" not in r and r["rcvbuf_effective"] is None
    assert e.c._sock_stats is None                          # never cached


def test_concurrent_diagnostic_callers_sample_once(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.c._sock, e.c._sock_gen = IdSock(111), 1
    reads, entered, release = [], threading.Event(), threading.Event()

    def sample(path, inode, port):
        reads.append(1)
        entered.set()
        release.wait(5)
        return {"status": "available", "drops": 1, "rmem": 0, "inode": inode, "portid": port}
    monkeypatch.setattr(pe, "read_netlink_socket_stats", sample)
    first = threading.Thread(target=e.c.socket_stats)
    first.start()
    assert entered.wait(5)
    others = [e.c.socket_stats() for _ in range(5)]         # while the first sample is in progress
    release.set()
    first.join(5)
    assert len(reads) == 1 and all(o["status"] == "sampling_in_progress" for o in others)
    assert e.c.socket_stats()["source"] == "cache"          # rate limit holds afterwards


def test_connector_socket_identity_and_rcvbuf_after_close():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    cs = pc.ConnectorSocket()
    cs.sock = b
    assert cs.identity() is not None and cs.effective_rcvbuf() > 0
    b.close()                                              # closed before lookup: fileno() == -1
    assert cs.identity() is None and cs.effective_rcvbuf() is None
    a.close()
    cs.sock = None
    assert cs.identity() is None and cs.effective_rcvbuf() is None


def test_connector_socket_closed_during_identity_and_rcvbuf():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    cs = pc.ConnectorSocket()

    class Closing:                                         # listener closes the socket mid-lookup
        def fileno(self):
            return b.fileno()

        def getsockname(self):
            cs.sock = None
            raise OSError(errno.EBADF, "closed")

        def getsockopt(self, *a):
            raise OSError(errno.EBADF, "closed")
    cs.sock = Closing()
    assert cs.identity() is None
    cs.sock = Closing()
    assert cs.effective_rcvbuf() is None

    class Replaced(Closing):                               # replaced after a successful read: not attributed
        def getsockname(self):
            cs.sock = object()
            return (4321, 1)
    cs.sock = Replaced()
    assert cs.identity() is None
    a.close()
    b.close()


def test_diagnostics_survive_socket_errors(tmp_path):
    e = Env(tmp_path)

    class Broken(IdSock):
        def effective_rcvbuf(self):
            raise OSError(errno.EBADF, "closed")

        def identity(self):
            return None
    e.c._sock, e.c._sock_gen = Broken(1), 1
    d = e.d()
    assert d["rcvbuf"] is None and d["transport"]["socket"]["status"] == "unavailable"


def test_ack_consumes_sequence_numbers_no_false_gap(tmp_path):
    e = Env(tmp_path)
    ack = pc.encode_event(pc.PROC_EVENT_NONE, 2, cpu=1, seq=41, body=pc.ACK_BODY.pack(0))
    msgs = (pc.encode_event(pc.PROC_EVENT_COMM, 1, cpu=1, seq=40) + ack
            + pc.encode_event(pc.PROC_EVENT_COMM, 3, cpu=1, seq=42))
    assert pc.decode_ex(msgs)[2] == [(1, 40), (1, 41), (1, 42)]
    e.c.ingest(msgs)
    assert e.d()["sequence"]["discontinuities"] == 0
    unnumbered = pc.encode_event(pc.PROC_EVENT_NONE, 2, cpu=pc.ACK_CPU_UNNUMBERED, seq=7, body=pc.ACK_BODY.pack(0))
    assert pc.decode_ex(unnumbered)[2] == []


def test_sequence_lifetime_session_generation_scopes():
    t = pc.SequenceTracker()
    t.update(0, 1)
    t.update(0, 5)
    s = t.snapshot()
    assert s["discontinuities"] == s["session"]["discontinuities"] == s["generation"]["discontinuities"] == 1
    t.new_generation()                                     # socket replaced within the session
    t.update(0, 900)                                       # baseline, not a gap
    s = t.snapshot()
    assert (s["discontinuities"], s["session"]["discontinuities"], s["generation"]["discontinuities"]) == (1, 1, 0)
    t.new_session()
    t.update(0, 3)
    s = t.snapshot()
    assert (s["discontinuities"], s["session"]["discontinuities"], s["generation"]["discontinuities"]) == (1, 0, 0)
    assert s["unobserved_sequence_numbers"] == s["suspected_missing_estimate"] == 3
    assert "not a lost-notification count" in s["meaning"]


def test_sequence_gap_from_earlier_session_not_reported_in_clean_session(tmp_path):
    e = Env(tmp_path, stop_join_timeout_s=2.0)
    e.c.ingest(pc.encode_event(pc.PROC_EVENT_COMM, 1, cpu=0, seq=1) + pc.encode_event(pc.PROC_EVENT_COMM, 2, seq=9))
    assert e.d()["recovery"]["advisory_sequence_gaps_in_session"] is True
    e.c._start()
    e.c._stop()
    d = e.d()
    assert d["sequence"]["discontinuities"] == 1 and d["sequence"]["session"]["discontinuities"] == 0
    assert d["recovery"]["advisory_sequence_gaps_in_session"] is False
    assert d["loss_events"] == 0 and d["epochs"]["transport"] == 0      # advisory: no loss, no epoch


def test_new_socket_subscription_starts_new_generation(tmp_path):
    e = Env(tmp_path)
    e.c.ingest(pc.encode_event(pc.PROC_EVENT_COMM, 1, cpu=0, seq=1) + pc.encode_event(pc.PROC_EVENT_COMM, 2, seq=9))
    stop = threading.Event()
    th = threading.Thread(target=e.c._listen, args=(e.c._session, stop, None), daemon=True)
    th.start()
    for _ in range(500):
        if e.c._sock_gen:
            break
        threading.Event().wait(0.01)
    stop.set()
    th.join(5)
    s = e.d()["sequence"]
    assert e.c._sock_gen == 1 and s["generation"]["discontinuities"] == 0 and s["session"]["discontinuities"] == 1


@pytest.mark.parametrize("instrument", [False, True])
def test_queue_accounting_across_restart(tmp_path, instrument):
    e = Env(tmp_path, instrument=instrument, stop_join_timeout_s=2.0)
    for i in range(3):
        e.spawn(7000 + i, 500 + i)
    e.c._start()                                           # new session: the 3 queued observations are stale
    e.c._stop()
    e.c.health.status = CollectorStatus.RUNNING
    e.poll()
    q = e.d()["queue"]
    assert q["consistent"] and q["enqueued"] == q["removed"] + q["depth"]
    assert q["after_drain"]["discarded_stale_session"] == 3
    assert q["after_drain"]["in_delivery_or_failed"] == 0
    assert q["removed"] == sum(v for k, v in q["after_drain"].items() if k != "in_delivery_or_failed")


def test_queue_fate_accounting_with_registry_suppression(tmp_path):
    e = Env(tmp_path, registry=True)
    e.mkproc(7100, 700)
    e.reg.claim("create", 7100, 700, source="process")     # poller reported it first
    e.fork(7100)
    e.exec(7100)
    e.poll()
    q = e.d()["queue"]["after_drain"]
    assert q["suppressed_duplicate"] == 1 and q["delivered"] == 0 and q["in_delivery_or_failed"] == 0


def test_snapshot_consistency_under_concurrent_loss(tmp_path):
    e = Env(tmp_path)
    stop = threading.Event()

    def writer():
        i = 0
        while not stop.is_set():
            e.c._mark_loss("x", ("transport_enobufs", "socket_failure", "transport_truncation")[i % 3])
            i += 1
    th = threading.Thread(target=writer)
    th.start()
    try:
        for _ in range(300):
            s = e.c.loss_pressure_snapshot()
            li = s["loss"]["by_category"]
            assert s["epochs"]["transport"] == li["transport_enobufs"] + li["socket_failure"] + \
                li["transport_truncation"]                  # one _qlock copy: mutually consistent
            assert all(v >= 0 for v in s["loss"]["session"].values())
            assert s["queue"]["consistent"]
    finally:
        stop.set()
        th.join()


def test_eintr_is_retried_not_loss(tmp_path):
    e = Env(tmp_path)
    script = [InterruptedError(errno.EINTR, "intr"), None]
    done = threading.Event()

    class S(IdSock):
        def recv(self, timeout):
            if script:
                x = script.pop(0)
                if isinstance(x, BaseException):
                    raise x
                return x
            done.set()
            return None
    stop = threading.Event()
    th = threading.Thread(target=e.c._listen, args=(1, stop, S(1)), daemon=True)
    th.start()
    assert done.wait(5)
    stop.set()
    th.join(5)
    d = e.d()
    assert d["loss_events"] == 0 and d["epochs"]["transport"] == 0 and d["transport"]["interrupted_receives"] == 1


def test_overrun_message_is_advisory_transport_evidence(tmp_path):
    e = Env(tmp_path)
    e.c.ingest(pc.NLMSG_HDR.pack(16, pc.NLMSG_OVERRUN, 0, 0, 0))
    d = e.d()
    assert d["transport"]["overrun_messages"] == 1 and d["loss_events"] == 0 and d["epochs"]["transport"] == 0


def test_loss_categories_and_boundaries(tmp_path):
    e = Env(tmp_path, max_queue=1)
    e.c._mark_loss("a", "transport_enobufs")
    e.c._mark_loss("b", "transport_truncation")
    e.c._mark_loss("c", "socket_failure")
    e.spawn(7200, 1)
    e.spawn(7201, 2)                                      # second create overflows the queue
    d = e.d()
    assert d["epochs"]["transport"] == 3 and d["epochs"]["delivery"] == 1
    assert set(d["loss"]["by_category"]) == set(pe.LOSS_CATEGORIES) and len(pe.LOSS_CATEGORIES) == 4


# =============================================================== PART B/C: epochs, verification, reconciliation
def test_no_loss_no_reconciliation(tmp_path):
    e = Env(tmp_path)
    e.spawn(7300, 30)
    e.poll()
    d = e.d()
    assert d["reconciliation"]["inspected"] == 0 and d["recovery"]["current_state_reconciliation"] == "not_required"
    assert "transport_gap_during_lifetime" not in e.emitted[0].data


def test_loss_without_tracks_completes(tmp_path):
    e = Env(tmp_path)
    e.c._mark_loss("x", "transport_enobufs")
    e.poll()
    r = e.d()["reconciliation"]
    assert (r["boundaries_started"], r["boundaries_completed"], r["inspected"]) == (1, 1, 0)


def test_loss_with_active_tracks_verified_not_emitted(tmp_path):
    e = Env(tmp_path)
    for i in range(3):
        e.spawn(7400 + i, 40 + i)
    e.poll()
    n = len(e.emitted)
    e.c._mark_loss("x", "transport_enobufs")
    e.poll()
    d = e.d()
    assert d["reconciliation"]["verified_present"] == 3 and len(e.emitted) == n      # nothing fabricated
    assert d["recovery"]["current_state_reconciliation"] == "complete"
    assert d["recovery"]["historical_continuity"] == "incomplete"
    assert all(t.history_incomplete for t in e.c._tracks.values())


def test_queue_overflow_is_not_a_transport_boundary(tmp_path):
    e = Env(tmp_path, max_queue=1)
    for i in range(3):
        e.spawn(7500 + i, 50 + i)
    e.poll()
    d = e.d()
    assert d["epochs"] == {**d["epochs"], "transport": 0, "delivery": 2}
    assert d["reconciliation"]["inspected"] == 0 and len(e.c._tracks) == 3
    assert d["recovery"]["delivery_gaps_in_session"] is True
    assert d["recovery"]["current_state_reconciliation"] == "not_required"


def test_missing_fork_exec_exit_observed(tmp_path):
    e = Env(tmp_path)
    e.mkproc(7600, 60)
    e.exec(7600)                                          # FORK missing
    e.exit(7600)
    e.poll()
    assert [k for k, *_ in e.kinds(7600)] == ["proc.exec", "proc.exit"]
    assert e.emitted[0].data.get("fork_observed") is False and e.d()["fork"] == 0     # no FORK synthesized
    assert e.d()["lifecycle"]["fork_unobserved"] == 2


def test_missing_fork_and_exec_exit_only(tmp_path):
    e = Env(tmp_path)
    e.exit(7601)                                          # only EXIT received, process gone
    e.poll()
    assert [k for k, *_ in e.kinds(7601)] == ["proc.exit"]
    o = e.emitted[0].data
    assert o.get("fork_observed") is False and o.get("starttime") is None and o.get("exit_code") == 0


def test_missing_exec_fork_exit(tmp_path):
    e = Env(tmp_path)
    e.mkproc(7700, 70, "child")
    e.fork(7700)
    e.exit(7700)                                          # EXEC missing (or never happened)
    e.poll()
    kinds = [(o.kind, o.data.get("exec_transition")) for o in e.emitted]
    assert kinds == [("proc.exec", None), ("proc.exit", None)]
    assert e.d()["lifecycle"]["fork_only"] == 1 and e.d()["exec"] == 0


def test_missing_one_of_two_execs_not_counted(tmp_path):
    e = Env(tmp_path)
    e.mkproc(7701, 71, "a")
    e.fork(7701)
    e.mkproc(7701, 71, "c")                               # second image; the first EXEC was missed
    e.exec(7701)
    e.exit(7701)
    e.poll()
    assert [o.kind for o in e.emitted] == ["proc.exec", "proc.exit"]
    assert not any(o.data.get("exec_transition") for o in e.emitted)    # no invented transition


def test_valid_exec_after_verification_not_suppressed(tmp_path):
    e = Env(tmp_path, registry=True)
    e.spawn(7702, 72, "a")
    e.c._mark_loss("x", "transport_enobufs")
    e.poll()
    e.mkproc(7702, 72, "b")
    e.exec(7702)
    e.poll()
    tr = [o for o in e.emitted if o.data.get("exec_transition")]
    assert len(tr) == 1 and tr[0].data["name"] == "b" and tr[0].data["transport_gap_during_lifetime"] is True


def test_missing_exit_retired_without_fabrication(tmp_path):
    e = Env(tmp_path)
    e.spawn(7800, 80)
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    e.rm(7800)                                            # exited during the gap; EXIT not received
    e.poll()
    d = e.d()
    assert d["reconciliation"]["retired_absent"] == 1 and 7800 not in e.c._tracks
    assert [k for k, *_ in e.kinds(7800)] == ["proc.exec"]          # no exit observation, code or time


def test_missing_exec_and_exit_after_loss(tmp_path):
    e = Env(tmp_path)
    e.mkproc(7801, 81)
    e.fork(7801)
    e.c.clock.t += 1                                      # grace elapses: fork-only creation (observed FORK)
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    e.rm(7801)
    e.poll()
    assert [k for k, *_ in e.kinds(7801)] == ["proc.exec"] and e.d()["reconciliation"]["retired_absent"] == 1


def test_process_vanishes_during_verification(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.spawn(7900, 90)
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    real = e.c.proc.inspect_stat

    def vanish(pid):
        e.rm(pid)
        return real(pid)
    monkeypatch.setattr(e.c.proc, "inspect_stat", vanish)
    e.poll()
    assert e.d()["reconciliation"]["retired_absent"] == 1


@pytest.mark.parametrize("how", ["permission", "malformed"])
def test_unreadable_verification_is_not_absence(tmp_path, monkeypatch, how):
    e = Env(tmp_path, reconcile_max_attempts=3)
    e.spawn(8000, 100)
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    if how == "permission":
        monkeypatch.setattr(e.c.proc, "inspect_stat", lambda pid: StatResult(UNREADABLE, "permission_denied"))
    else:
        (Path(e.proc) / "8000" / "stat").write_text("garbage")
    for _ in range(3):
        e.poll()
    d = e.d()["reconciliation"]
    assert 8000 in e.c._tracks                            # retained: unreadable is not absence
    assert d["verification_unavailable"] == 3 and d["unresolved_exhausted"] == 1
    assert d["retired_absent"] == 0 and d["boundaries_completed"] == 1
    assert e.d()["recovery"]["current_state_reconciliation"] == "complete_with_unresolved"
    assert e.d()["recovery"]["reconciliation_unresolved_tracks"] == 1
    assert d["unresolved_at_completion"] == 1
    assert d["scheduled_work_processed"] is True and d["all_affected_tracks_resolved"] is False
    e.poll()
    assert e.d()["reconciliation"]["inspected"] == 3      # bounded: no further retries for this boundary


def test_matching_and_different_starttime_after_loss(tmp_path):
    e = Env(tmp_path)
    e.spawn(8100, 110, "same")
    e.spawn(8101, 111, "old")
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    e.mkproc(8101, 999, "new")                            # PID reused by another process
    e.poll()
    r = e.d()["reconciliation"]
    assert r["verified_present"] == 1 and r["retired_pid_reused"] == 1
    assert 8100 in e.c._tracks and 8101 not in e.c._tracks
    assert [k for k, *_ in e.kinds(8101)] == ["proc.exec"]        # nothing attached to the new holder


def test_unknown_starttime_track_after_loss(tmp_path):
    e = Env(tmp_path)
    e.fork(8200)                                          # vanished before enrichment: identity unknown
    assert e.c._tracks[8200].starttime is None
    e.c._mark_loss("x", "transport_enobufs")
    e.mkproc(8200, 5, "someone")                          # some process holds the PID now
    e.poll()
    assert e.d()["reconciliation"]["retired_identity_unverifiable"] == 1 and 8200 not in e.c._tracks


def test_pid_reuse_across_gap_no_merge(tmp_path):
    e = Env(tmp_path, registry=True)
    e.mkproc(500, 1000, "procA", ppid=100)
    e.fork(500)
    e.exec(500)
    e.poll()
    e.c._mark_loss("gap", "transport_enobufs")            # A exits inside the gap: EXIT never received
    e.mkproc(600, 50, "parentB", ppid=1)
    e.mkproc(500, 9000, "procB", ppid=600)
    e.fork(500, ppid=600)
    e.exec(500)
    e.poll()
    b = [o.data for o in e.emitted if o.data.get("starttime") == 9000]
    assert len(b) == 1 and b[0]["name"] == "procB" and b[0]["ppid"] == 600
    assert "procA" not in str(b[0].get("cmdline")) and b[0].get("parent_name") == "parentB"
    assert e.c._tracks[500].starttime == 9000
    e.exit(500, ts=e.ts - 100)                            # A's delayed EXIT (older than B's FORK)
    assert 500 in e.c._tracks and e.d()["attribution"]["exit_before_tracked_fork"] == 1
    e.exit(500)
    e.poll()
    ex = [o.data for o in e.emitted if o.kind == "proc.exit"]
    assert len(ex) == 1 and ex[0]["starttime"] == 9000


def test_track_replaced_during_verification_not_retired(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.spawn(8300, 130)
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    real = e.c.proc.inspect_stat

    def replace(pid):
        e.mkproc(pid, 777, "newer")
        e.fork(pid)                                       # newer holder's FORK handled meanwhile
        return real(pid)
    monkeypatch.setattr(e.c.proc, "inspect_stat", replace)
    e.poll()
    r = e.d()["reconciliation"]
    assert r["stale_results_rejected"] == 1 and r["retired_pid_reused"] == 0
    assert e.c._tracks[8300].starttime == 777


def test_exec_during_verification_rejected_then_reverified(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.spawn(8400, 140, "a")
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    real = e.c.proc.inspect_stat
    calls = []

    def with_exec(pid):
        first = not calls
        calls.append(pid)                                 # before the EXEC: its parent lookup re-enters here
        if first:
            e.mkproc(pid, 140, "b")
            e.exec(pid)
        return real(pid)
    monkeypatch.setattr(e.c.proc, "inspect_stat", with_exec)
    e.poll()
    r = e.d()["reconciliation"]
    assert r["stale_results_rejected"] == 1 and r["verified_present"] == 1 and r["boundaries_completed"] == 1


def test_new_loss_during_verification(tmp_path, monkeypatch):
    e = Env(tmp_path)
    e.spawn(8500, 150)
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    real = e.c.proc.inspect_stat
    calls = []

    def lossy(pid):
        if not calls:
            e.c._mark_loss("y", "socket_failure")
        calls.append(pid)
        return real(pid)
    monkeypatch.setattr(e.c.proc, "inspect_stat", lossy)
    e.poll()
    r = e.d()["reconciliation"]
    assert r["stale_results_rejected"] == 1 and r["completed_epoch"] != 1
    e.poll()
    r = e.d()["reconciliation"]
    assert r["completed_epoch"] == 2 and r["verified_present"] == 1 and r["boundaries_started"] == 2


@pytest.mark.parametrize("event", ["stop", "restart"])
def test_stop_or_restart_during_verification(tmp_path, monkeypatch, event):
    e = Env(tmp_path)
    e.spawn(8600, 160)
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    e.rm(8600)
    real = e.c.proc.inspect_stat

    def interrupt(pid):
        if event == "stop":
            e.c._stop_evt.set()
        else:
            e.c._session += 1
        return real(pid)
    monkeypatch.setattr(e.c.proc, "inspect_stat", interrupt)
    e.poll()
    r = e.d()["reconciliation"]
    assert r["stale_results_rejected"] == 1 and r["retired_absent"] == 0


def test_reconciliation_work_is_bounded_and_not_starved(tmp_path, monkeypatch):
    e = Env(tmp_path, reconcile_batch=10)
    for i in range(100):
        e.spawn(9000 + i, 1000 + i)
    e.poll()
    e.c._mark_loss("x", "transport_enobufs")
    e.poll()
    r = e.d()["reconciliation"]
    assert r["inspected"] == 10 and r["pending_tracks"] == 90
    for i in range(20):
        e.spawn(9500 + i, 5000 + i)                       # fresh tracks after the boundary: not affected
    for _ in range(9):
        e.poll()
    r = e.d()["reconciliation"]
    assert r["inspected"] == 100 and r["pending_tracks"] == 0 and r["boundaries_completed"] == 1


def test_no_identity_promotion_and_gap_marked_on_later_observations(tmp_path):
    e = Env(tmp_path)
    e.mkproc(8700, 170)
    e.fork(8700)
    e.exec(8700)
    e.poll()
    t = e.c._tracks[8700]
    before = (t.starttime, t.info)
    e.c._mark_loss("x", "transport_enobufs")
    e.poll()
    assert (t.starttime, t.info) == before                # verification changes no identity or metadata
    e.exit(8700)
    e.poll()
    ex = [o.data for o in e.emitted if o.kind == "proc.exit"][0]
    assert ex["transport_gap_during_lifetime"] is True and ex["identity"] == "pid+starttime"
    assert e.d()["lifecycle"]["transport_gap_during_lifetime"] == 1


def test_ordered_exit_closes_exec_first_track(tmp_path):
    e = Env(tmp_path)
    e.mkproc(8800, 180)
    e.exec(8800)
    e.rm(8800)
    e.exit(8800)
    e.poll()
    assert e.kinds(8800) == [("proc.exec", 8800, 180), ("proc.exit", 8800, 180)]
    assert all(o.data["fork_observed"] is False for o in e.emitted)
    assert e.emitted[-1].data["kernel_timestamp_ns"] == e.ts
    assert 8800 not in e.c._tracks


def test_older_exit_does_not_close_exec_first_replacement(tmp_path):
    e = Env(tmp_path, registry=True)
    e.mkproc(8800, 180, "earlier")
    old_exit_ts = e.tick()  # EXIT notification delayed until after the replacement's EXEC
    e.rm(8800)
    e.mkproc(8800, 280, "replacement")
    e.exec(8800)
    e.poll()
    replacement = e.c._tracks[8800]

    e.exit(8800, ts=old_exit_ts)
    assert e.poll() == []
    assert e.c._tracks[8800] is replacement
    assert 8800 not in e.c._recent_exit
    assert e.d()["attribution"]["exit_before_tracked_identity"] == 1

    e.rm(8800)
    e.exit(8800)
    e.poll()
    assert e.kinds(8800) == [("proc.exec", 8800, 280), ("proc.exit", 8800, 280)]
    assert 8800 not in e.c._tracks


# =============================================================== PART D: registry
def test_registry_exact_dedup_preserved_across_boundary():
    r = ProcessIdentityRegistry(clock=Clock())
    assert r.claim("create", 500, 1000, source="cn_proc")
    r.continuity_boundary("cn_proc")
    assert not r.claim("create", 500, 1000, source="process")
    assert r.claim("exit", 500, 1000, source="cn_proc")
    r.continuity_boundary("cn_proc")
    assert not r.claim("exit", 500, 1000, source="process")       # historical exact fact still suppresses


def test_registry_conditional_match_within_and_across_boundary():
    r = ProcessIdentityRegistry(clock=Clock())
    assert r.claim("create", 500, None, source="cn_proc")
    assert not r.claim("create", 500, 1000, source="process")     # same epoch: PID-level match kept
    assert r.claim("create", 501, None, source="cn_proc")
    r.continuity_boundary("cn_proc")
    assert r.claim("create", 501, 2000, source="process")         # across the gap: emitted, not merged
    assert r.snapshot()["pid_match_rejected_boundary"] == 1


def test_registry_stale_pid_only_fact_after_reuse():
    r = ProcessIdentityRegistry(clock=Clock())
    assert r.claim("create", 500, 1000, source="cn_proc")         # A (its EXIT is lost)
    r.continuity_boundary("cn_proc")
    assert r.claim("create", 500, None, source="cn_proc")         # B, identity unknown: NOT suppressed by A
    r2 = ProcessIdentityRegistry(clock=Clock())                    # without a reported boundary: documented
    r2.claim("create", 500, 1000, source="cn_proc")                # limitation unchanged
    assert not r2.claim("create", 500, None, source="cn_proc")


def test_registry_poller_first_then_delayed_event():
    r = ProcessIdentityRegistry(clock=Clock())
    assert r.claim("exit", 500, 1000, source="process")
    assert not r.claim("exit", 500, None, source="cn_proc")       # known -> unknown match (same epoch)
    r.continuity_boundary("cn_proc")
    assert r.claim("exit", 500, None, source="cn_proc")           # after a boundary: duplicate-safe emission


def test_registry_expiry_unchanged():
    clk = Clock()
    r = ProcessIdentityRegistry(clock=clk, ttl_s=10)
    assert r.claim("create", 500, 1000, source="x")
    clk.t += 11
    assert r.claim("create", 500, 1000, source="y")


def test_queue_overflow_does_not_block_poller_fact(tmp_path):
    e = Env(tmp_path, registry=True, max_queue=1)
    e.spawn(8900, 190)
    e.spawn(8901, 191)                                    # its create is dropped (queue full)
    e.poll()
    assert e.d()["queue_dropped"] == 1
    assert e.reg.claim("create", 8901, 191, source="process")      # undelivered: no registry fact
    assert not e.reg.claim("create", 8900, 190, source="process")  # delivered: suppressed as before


def test_session_restart_reports_registry_boundary(tmp_path):
    e = Env(tmp_path, registry=True, stop_join_timeout_s=2.0)
    e.c._start()
    e.c._stop()
    assert e.reg.snapshot()["continuity_boundaries"] == 0          # first session: no boundary
    e.c._start()
    e.c._stop()
    assert e.reg.snapshot()["continuity_boundaries"] == 1


def test_transport_loss_reports_registry_boundary_queue_overflow_does_not(tmp_path):
    e = Env(tmp_path, registry=True, max_queue=1)
    e.spawn(9100, 1)
    e.spawn(9101, 2)
    assert e.reg.snapshot()["continuity_boundaries"] == 0
    e.c._mark_loss("x", "transport_truncation")
    assert e.reg.snapshot()["continuity_boundaries"] == 1


# =============================================================== synthetic integration scenarios
def scenario_reuse_with_verification(tmp_path):
    """Ground truth: A(pid 500, st 1000) runs; gap; A exits; B(pid 500, st 9000) forks+execs+exits; C(pid 501,
    st 1100) survives the gap. Received: A fork/exec, C fork/exec, [gap], B fork/exec/exit. Poller reports C."""
    e = Env(tmp_path, registry=True)
    e.mkproc(500, 1000, "A")
    e.fork(500)
    e.exec(500)
    e.spawn(501, 1100, "C")
    e.poll()
    e.c._mark_loss("gap", "transport_enobufs")
    e.rm(500)
    e.poll()                                              # verification during the gap aftermath
    e.mkproc(500, 9000, "B")
    e.fork(500)
    e.exec(500)
    e.exit(500)
    e.poll()
    poller = e.reg.claim("create", 501, 1100, source="process")
    d = e.d()
    ids = {(o.data["pid"], o.data["starttime"]) for o in e.emitted}
    return {"ground_truth": ["A create", "A exit (unobserved)", "B create", "B exit", "C create"],
            "missing_notifications": ["A EXIT"],
            "emitted": [(o.kind, o.data["pid"], o.data["starttime"], o.data.get("name")) for o in e.emitted],
            "identities": sorted(ids, key=lambda identity: (identity[0], identity[1] is None, identity[1])),
            "duplicates": int(poller),
            "incorrect_merges": int(any(o.data.get("starttime") == 9000 and o.data.get("name") == "A"
                                        for o in e.emitted)),
            "fabricated_lifecycle": sum(1 for o in e.emitted if o.kind == "proc.exit" and o.data["starttime"] == 1000),
            "reconciliation": {k: d["reconciliation"][k] for k in ("verified_present", "retired_absent",
                                                                   "stale_results_rejected")},
            "unknown": ["A exit time and code", "processes living only inside the gap (count unknown)"]}


def scenario_reuse_before_verification(tmp_path):
    """A's PID is reused by B (no FORK received for B) before the poll that verifies; B's EXEC arrives."""
    e = Env(tmp_path, registry=True)
    e.spawn(500, 1000, "A")
    e.poll()
    e.c._mark_loss("gap", "socket_failure")
    e.mkproc(500, 9000, "B")
    e.poll()                                              # verification: different starttime -> retired
    e.exec(500)                                           # B's EXEC: unknown pid now (FORK missed)
    e.poll()
    d = e.d()
    return {"emitted": [(o.kind, o.data["pid"], o.data["starttime"], o.data.get("name"),
                         o.data.get("fork_observed")) for o in e.emitted],
            "incorrect_merges": int(any(o.data.get("starttime") == 9000 and o.data.get("name") == "A"
                                        for o in e.emitted)),
            "fabricated_lifecycle": sum(1 for o in e.emitted if o.kind == "proc.exit"),
            "reconciliation": {k: d["reconciliation"][k] for k in ("retired_pid_reused", "verified_present")}}


def test_integration_reuse_with_verification(tmp_path):
    s = scenario_reuse_with_verification(tmp_path)
    assert s["incorrect_merges"] == 0 and s["fabricated_lifecycle"] == 0 and s["duplicates"] == 0
    assert s["reconciliation"]["retired_absent"] == 1 and s["reconciliation"]["verified_present"] == 1
    assert s["identities"] == [(500, 1000), (500, None), (501, 1100)]
    assert s["emitted"] == [
        ("proc.exec", 500, 1000, "A"),
        ("proc.exec", 501, 1100, "C"),
        ("proc.exec", 500, None, None),
        ("proc.exit", 500, None, None),
    ]


def test_integration_reuse_before_verification(tmp_path):
    s = scenario_reuse_before_verification(tmp_path)
    assert s["incorrect_merges"] == 0 and s["fabricated_lifecycle"] == 0
    assert s["reconciliation"]["retired_pid_reused"] == 1
    assert s["emitted"][-1] == ("proc.exec", 500, None, None, False)


@pytest.mark.parametrize("event_first", [True, False], ids=["event-first", "poller-first"])
def test_queued_conditional_observation_keeps_pre_boundary_provenance(tmp_path, event_first):
    e = Env(tmp_path, registry=True)
    poller = ProcessCollector(e.proc, registry=e.reg, emit_baseline=False)
    poller.start()
    poller.poll()                                        # establish an empty poller baseline
    # A's event is constructed with PID-only identity, queued, and not yet claimed by the shared registry.
    e.fork(9900)
    e.exec(9900)
    assert len(e.c._out) == 1 and e.c._out[0].continuity_generation == 0
    e.c._mark_loss("gap", "transport_enobufs")
    e.mkproc(9900, 9000, "B")                           # B reused A's PID during the gap

    if event_first:
        event_obs = e.poll()
        poll_obs = poller.poll()
    else:
        poll_obs = poller.poll()
        event_obs = e.poll()

    all_obs = event_obs + poll_obs
    assert len([o for o in all_obs if o.kind == "proc.exec" and o.data["pid"] == 9900]) == 2
    assert any(o.collector == "process" and o.data["starttime"] == 9000 for o in all_obs)
    assert any(o.collector == "process_events" and o.data["starttime"] is None for o in all_obs)
    assert e.reg.snapshot()["stale_provenance_claims"] == 1
    assert e.reg.snapshot()["suppressed"] == 0


def test_delayed_exec_exit_and_fork_do_not_mutate_newer_track(tmp_path):
    e = Env(tmp_path)
    e.mkproc(9910, 9100, "B")
    e.exec(9910)                                       # track is first observed through EXEC
    e.poll()
    track = e.c._tracks[9910]
    version, last_ts, name = track.version, track.last_event_ts, track.info.name

    e.c.ingest(pc.encode_exit(9910, last_ts - 1))      # old holder's EXIT after PID reuse
    e.c.ingest(pc.encode_exec(9910, last_ts - 1))      # old holder's EXEC after PID reuse
    e.c.ingest(pc.encode_fork(100, 9910, last_ts - 1)) # old holder's delayed FORK

    assert e.c._tracks[9910] is track
    assert (track.version, track.last_event_ts, track.info.name) == (version, last_ts, name)
    assert e.c.c.attribution["exit_before_tracked_identity"] == 1
    assert e.c.c.attribution["exec_before_tracked_identity"] == 1
    assert e.c.c.attribution["fork_before_tracked_identity"] == 1
    assert not e.c._out


@pytest.mark.parametrize("kind", ["fork", "exec", "exit"])
def test_zero_timestamp_notification_is_unattributable_and_does_not_change_track(tmp_path, kind):
    e = Env(tmp_path)
    e.mkproc(9920, 9200, "p")
    if kind == "exec":
        e.c.ingest(pc.encode_exec(9920, 0))
    elif kind == "fork":
        e.c.ingest(pc.encode_fork(100, 9920, 0))
    else:
        e.c.ingest(pc.encode_exit(9920, 0))
    assert 9920 not in e.c._tracks and not e.c._out
    assert e.c.c.attribution["invalid_event_timestamp"] == 1


@pytest.mark.parametrize("kind", ["fork", "exec", "exit"])
@pytest.mark.parametrize("event_ts", [10_000_000_000, 1_000_000_000_000], ids=["early-boot", "later"])
def test_delayed_untracked_notification_cannot_adopt_current_pid_holder(tmp_path, kind, event_ts):
    e = Env(tmp_path)
    # Receipt is five ticks after the notification. The current holder started only two ticks before receipt.
    tick_ns = 1_000_000_000 // e.c.proc._clk_tck
    receipt_ns = event_ts + 5 * tick_ns
    boot_ticks = receipt_ns // tick_ns
    starttime = boot_ticks - 2
    e.mkproc(9930, starttime, "replacement")
    e.c._boot_ticks_now = lambda: boot_ticks
    if kind == "fork":
        e.c.ingest(pc.encode_fork(100, 9930, event_ts), receipt_ns=receipt_ns)
    elif kind == "exec":
        e.c.ingest(pc.encode_exec(9930, event_ts), receipt_ns=receipt_ns)
    else:
        stat = Path(e.proc) / "9930" / "stat"
        stat.write_text(stat.read_text().replace(") S ", ") Z ", 1))
        e.c.ingest(pc.encode_exit(9930, event_ts), receipt_ns=receipt_ns)
    assert e.c.c.attribution[f"{kind}_timestamp_predates_pid_holder"] == 1
    if kind == "fork":
        assert e.c._tracks[9930].starttime is None and e.c._tracks[9930].identity_ambiguous
        assert e.poll() == []  # no fabricated create while the fork-only grace evidence is incomplete
    elif kind == "exec":
        assert e.c._tracks[9930].starttime is None and e.c._tracks[9930].identity_ambiguous
        rows = e.poll()
        assert rows[0].data["starttime"] is None
        assert rows[0].data["identity_attribution"] == "pid_only_ambiguous_after_gap"
    else:
        graph, normalizer = ContextEngine(), Normalizer()
        current = RawObservation("proc.exec", {"pid": 9930, "starttime": starttime, "name": "replacement"})
        graph.handle(normalizer.translate(current))
        rows = e.poll()
        for row in rows:
            graph.handle(normalizer.translate(row))
        assert "exited_at" not in graph.graph.nodes[f"process:9930:{starttime}"].attrs
        assert rows == [] and 9930 not in e.c._recent_exit


@pytest.mark.parametrize("kind", ["fork", "exec", "exit"])
def test_delayed_notification_cannot_upgrade_pid_only_track(tmp_path, kind):
    e = Env(tmp_path, registry=True)
    pid = 9932
    event_ts = 1_000_000_000_000
    e.ts = event_ts - 10_000_000
    e.fork(pid)  # older holder vanished before FORK enrichment
    track = e.c._tracks[pid]
    assert track.starttime is None
    watermark = track.last_event_ts

    e.mkproc(pid, 1000, "replacement")
    e.c._boot_ticks_now = lambda: 1002
    if kind == "fork":
        notification = pc.encode_fork(100, pid, event_ts)
    elif kind == "exec":
        notification = pc.encode_exec(pid, event_ts)
    else:
        stat = Path(e.proc) / str(pid) / "stat"
        stat.write_text(stat.read_text().replace(") S ", ") Z ", 1))
        notification = pc.encode_exit(pid, event_ts)
    receipt_ns = event_ts + 5 * 1_000_000_000 // e.c.proc._clk_tck
    e.c.ingest(notification, receipt_ns=receipt_ns)

    assert e.c._tracks[pid] is track
    assert (track.starttime, track.info, track.last_event_ts) == (None, None, watermark)
    assert pid not in e.c._recent_exit
    assert e.d()["attribution"][f"{kind}_timestamp_predates_pid_holder"] == 1
    rows = e.poll()
    assert rows == []
    if kind == "exit":
        assert e.reg.claim("exit", pid, 1000, source="process")


def test_observation_kernel_timestamp_is_for_the_notified_transition(tmp_path):
    e = Env(tmp_path)
    e.mkproc(9931, 1001, "first")
    e.fork(9931)
    fork_ts = e.ts
    e.exec(9931)
    exec_ts = e.ts
    rows = e.poll()
    assert rows[0].data["kernel_timestamp_ns"] == exec_ts
    assert rows[0].data["kernel_timestamp_ns"] != fork_ts
    e.exit(9931)
    exit_ts = e.ts
    rows = e.poll()
    assert rows[0].kind == "proc.exit" and rows[0].data["kernel_timestamp_ns"] == exit_ts
