"""Phase 3D.6 Batch 1 (3D.6B/3D.6C): transport loss classification, advisory per-CPU sequence tracking, socket
statistics correlation, always-on queue accounting and cross-layer separation. Deterministic, synthetic: no real
kernel loss is required."""
import errno
import socket
import sys
import threading
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessEventCollector
from sentinel.collectors import proc_connector as pc
from sentinel.collectors.process_events import LOSS_CATEGORIES

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "native_validation"))
import phase3d5_synthetic_probes as probes  # noqa: E402


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class ScriptSock:
    """recv() plays a script: bytes, None (timeout), an exception instance, or ("trunc", bytes)."""

    def __init__(self, script, stop_evt=None):
        self.script = list(script)
        self.last_truncated = False
        self.closed = False
        self.done = threading.Event()

    def open(self):
        pass

    def recv(self, timeout):
        self.last_truncated = False
        if not self.script:
            self.done.set()
            threading.Event().wait(0.01)
            return None
        x = self.script.pop(0)
        if isinstance(x, BaseException):
            raise x
        if isinstance(x, tuple):
            self.last_truncated = True
            return x[1]
        return x

    def close(self):
        self.closed = True


def make(tmp_path, instrument=False, **kw):
    proc = probes.proc_tree(tmp_path, "proc")
    c = ProcessEventCollector(proc, socket_factory=probes.FakeSock, spawn_probe=probes.Child,
                              self_test_timeout_s=0.5, instrument=instrument, clock=Clock(), **kw)
    c.health.status = CollectorStatus.RUNNING
    return c, proc


def run_listener(c, script):
    s = ScriptSock(script)
    c._session = 1
    stop = threading.Event()
    th = threading.Thread(target=c._listen, args=(1, stop, s), daemon=True)
    th.start()
    for _ in range(500):                      # script exhausted, or socket dropped after a failure (reconnects)
        if s.done.is_set() or s.closed:
            break
        threading.Event().wait(0.01)
    assert s.done.is_set() or s.closed
    stop.set()
    th.join(5)
    return s


# ------------------------------------------------------------------ transport classification
def test_enobufs_is_transport_loss_with_unknown_count(tmp_path):
    c, _ = make(tmp_path)
    run_listener(c, [pc.ConnectorOverflow(errno.ENOBUFS, "x")])
    d = c.diagnostics()
    assert d["loss"]["by_category"]["transport_enobufs"] == 1 and d["loss_events"] == 1
    assert d["loss"]["lost_notification_count"] is None          # unknown, never 0 or 1
    assert d["queue_dropped"] == 0 and d["queue"]["dropped"] == 0  # not queue overflow
    c.poll()
    assert c.health.status == CollectorStatus.DEGRADED


def test_timeouts_are_not_loss(tmp_path):
    c, _ = make(tmp_path)
    run_listener(c, [None, None, None])
    d = c.diagnostics()
    assert d["loss_events"] == 0 and all(v == 0 for v in d["loss"]["by_category"].values())


def test_shutdown_socket_error_is_not_loss(tmp_path):
    c, _ = make(tmp_path)
    s = ScriptSock([])
    stop = threading.Event()
    stop.set()
    s.script = [OSError(errno.EBADF, "closed")]
    c._listen(1, stop, s)                     # stop already requested: loop exits, error never counted
    stop2 = threading.Event()

    class ErrAfterStop(ScriptSock):
        def recv(self, timeout):
            stop2.set()
            raise OSError(errno.EBADF, "closed during shutdown")
    c._listen(1, stop2, ErrAfterStop([]))
    assert c.diagnostics()["loss_events"] == 0


def test_socket_failure_category(tmp_path):
    c, _ = make(tmp_path)
    run_listener(c, [OSError(errno.EIO, "boom")])
    assert c.diagnostics()["loss"]["by_category"]["socket_failure"] == 1


def test_truncated_datagram_is_transport_truncation_and_prefix_decoded(tmp_path):
    c, proc = make(tmp_path)
    probes.make_proc(proc, 7300, 100, "t", 7300, "/bin/t")
    data = pc.encode_fork(100, 7300, 10)
    run_listener(c, [("trunc", data + pc.encode_exec(7300, 11)[:20])])
    d = c.diagnostics()
    assert d["loss"]["by_category"]["transport_truncation"] == 1
    assert d["transport"]["truncated_datagrams"] == 1
    assert d["fork"] == 1 and d["decode_problems"]          # intact prefix used; damaged tail reported
    assert d["queue_dropped"] == 0


def test_real_socket_recv_reports_msg_trunc():
    a, b = socket.socketpair(socket.AF_UNIX, socket.SOCK_DGRAM)
    try:
        cs = pc.ConnectorSocket()
        cs.sock = b
        a.send(b"x" * (pc.RECV_BUFSIZE + 10))
        assert len(cs.recv(1.0)) == pc.RECV_BUFSIZE and cs.last_truncated
        a.send(b"ok")
        assert cs.recv(1.0) == b"ok" and not cs.last_truncated
    finally:
        a.close()
        b.close()


def test_malformed_and_filtered_are_not_loss(tmp_path):
    c, _ = make(tmp_path)
    junk = b"\x01\x02\x03"
    ignored = pc.encode_event(pc.PROC_EVENT_COMM, 5, cpu=0, seq=1)
    c.ingest(junk)
    c.ingest(ignored)
    d = c.diagnostics()
    assert d["decode_problems"] == {"truncated_netlink_header": 1, "ignored_event_type": 1}
    assert d["loss_events"] == 0 and d["sequence"]["discontinuities"] == 0


def test_overrun_and_noop_messages_counted_not_data():
    hdr = pc.NLMSG_HDR.pack(16, pc.NLMSG_OVERRUN, 0, 0, 0) + pc.NLMSG_HDR.pack(16, pc.NLMSG_NOOP, 0, 0, 0)
    ev, prob = pc.decode(hdr)
    assert ev == [] and prob == {"netlink_overrun_message": 1, "netlink_noop_message": 1}


def test_multiple_loss_indications_coalesce_into_one_report(tmp_path):
    c, _ = make(tmp_path)
    run_listener(c, [pc.ConnectorOverflow(errno.ENOBUFS, "x")] * 3)
    d = c.diagnostics()
    assert d["loss_events"] == 3 and d["queue"]["loss_reports_coalesced"] == 2
    c.poll()
    assert c.diagnostics()["loss"]["reports_delivered"] == 1


def test_session_scope_vs_lifetime(tmp_path):
    c, _ = make(tmp_path)
    c._mark_loss("x", "transport_enobufs")
    # what _start() records for a new session (Batch 2: one atomic tuple (session, categories, epochs))
    c._session_base = (c._session, dict(c.c.loss_indications), c._transport_epoch, c._delivery_epoch)
    c._mark_loss("y", "socket_failure")
    d = c.diagnostics()["loss"]
    assert d["by_category"]["transport_enobufs"] == 1          # lifetime retained
    assert d["session"] == {"transport_enobufs": 0, "transport_truncation": 0, "socket_failure": 1,
                            "queue_overflow": 0}


def test_loss_events_equals_sum_of_categories(tmp_path):
    c, proc = make(tmp_path, max_queue=1)
    c._mark_loss("a", "transport_enobufs")
    for i in range(3):
        pid = 7400 + i
        probes.make_proc(proc, pid, 100, f"q{i}", pid, f"/bin/q{i}")
        c.ingest(pc.encode_fork(100, pid, 10 + i) + pc.encode_exec(pid, 20 + i))
    d = c.diagnostics()
    assert d["loss_events"] == sum(d["loss"]["by_category"][k] for k in LOSS_CATEGORIES)
    assert d["loss"]["by_category"]["queue_overflow"] == d["queue_dropped"] == 2


# ------------------------------------------------------------------ sequence tracking (advisory)
def test_sequence_normal_init_wrap_dup_interleaved():
    t = pc.SequenceTracker()
    for cpu, s in [(0, 5), (1, 900), (0, 6), (1, 901), (0, 7), (1, 905)]:   # interleaved CPU streams
        t.update(cpu, s)
    assert t.discontinuities == 1 and t.suspected_missing == 3
    t.update(1, 0xFFFFFFFF)                              # >= 2**31 ahead: read as backwards, never a huge gap
    assert t.discontinuities == 1 and t.out_of_order_or_duplicate == 1
    t2 = pc.SequenceTracker()
    for s in (0xFFFFFFFE, 0xFFFFFFFF, 0, 1):              # wraparound is continuous
        t2.update(3, s)
    assert t2.discontinuities == 0
    t2.update(3, 1)                                      # duplicate
    t2.update(3, 0)                                      # backwards
    assert t2.out_of_order_or_duplicate == 2 and t2.discontinuities == 0


def test_sequence_gap_suspected_and_reset_on_restart():
    t = pc.SequenceTracker()
    t.update(0, 10)
    t.update(0, 14)
    assert (t.discontinuities, t.suspected_missing) == (1, 3)
    t.reset()
    t.update(0, 500)                                     # new session baseline, not a gap
    assert t.discontinuities == 1 and t.snapshot()["status"] == "advisory"


def test_sequence_bounded_cpus():
    t = pc.SequenceTracker()
    t.MAX_CPUS = 2
    for cpu in range(5):
        t.update(cpu, 1)
    assert len(t.last) == 2 and t.untracked_cpu == 3


def test_filtered_types_consume_sequence_no_false_gap_and_acks_excluded(tmp_path):
    c, proc = make(tmp_path)
    probes.make_proc(proc, 7500, 100, "s", 7500, "/bin/s")
    msgs = (pc.encode_event(pc.PROC_EVENT_FORK, 1, cpu=1, seq=40, body=pc.FORK_BODY.pack(100, 100, 7500, 7500))
            + pc.encode_event(pc.PROC_EVENT_UID, 2, cpu=1, seq=41)
            + pc.encode_event(pc.PROC_EVENT_FORK, 3, cpu=1, seq=42, body=pc.FORK_BODY.pack(7500, 7500, 7501, 7502))
            + pc.control_message(pc.PROC_CN_MCAST_LISTEN))      # no proc_event header: carries no sequence
                                                                 # (real ACKs DO consume one: Batch 2 test)
    _ev, _p, seqs = pc.decode_ex(msgs)
    assert seqs == [(1, 40), (1, 41), (1, 42)]
    c.ingest(msgs)
    s = c.diagnostics()["sequence"]
    assert s["observed"] == 3 and s["discontinuities"] == 0


def test_sequence_gap_does_not_change_loss_or_health(tmp_path):
    c, _ = make(tmp_path)
    c.ingest(pc.encode_event(pc.PROC_EVENT_COMM, 1, cpu=0, seq=1))
    c.ingest(pc.encode_event(pc.PROC_EVENT_COMM, 2, cpu=0, seq=9))
    c.poll()
    d = c.diagnostics()
    assert d["sequence"]["discontinuities"] == 1 and d["sequence"]["suspected_missing_estimate"] == 7
    assert d["loss_events"] == 0 and c.health.status == CollectorStatus.RUNNING
    assert d["recovery"]["suspected_sequence_gaps"] is True


# ------------------------------------------------------------------ socket statistics
HDR = "sk               Eth Pid        Groups   Rmem     Wmem     Dump  Locks    Drops    Inode\n"


def row(eth, pid, drops, inode, rmem=0):
    return f"0000000000000000 {eth:<3} {pid:<10} 00000001 {rmem:<8} 0        0     2        {drops:<8} {inode}\n"


def write(tmp_path, text):
    p = tmp_path / "netlink"
    p.write_text(text)
    return str(p)


def test_socket_stats_identified_by_inode_and_port(tmp_path):
    p = write(tmp_path, HDR + row(11, 4321, 7, 999, 128) + row(11, 4321, 0, 1000) + row(0, 1, 3, 5))
    r = pc.read_netlink_socket_stats(p, 999, 4321)
    assert r == {"status": "available", "drops": 7, "rmem": 128, "inode": 999, "portid": 4321}


def test_socket_stats_pid_match_alone_is_not_identification(tmp_path):
    p = write(tmp_path, HDR + row(11, 4321, 7, 1000))
    assert pc.read_netlink_socket_stats(p, 999, 4321)["status"] == "not_found"


def test_socket_stats_ambiguous_and_mismatch(tmp_path):
    p = write(tmp_path, HDR + row(11, 1, 0, 999) + row(11, 2, 0, 999))
    assert pc.read_netlink_socket_stats(p, 999, None)["status"] == "ambiguous"
    p = write(tmp_path, HDR + row(16, 4321, 0, 999))       # same inode, different protocol (descriptor reuse)
    assert pc.read_netlink_socket_stats(p, 999, 4321)["status"] == "ambiguous"


def test_socket_stats_unsupported_missing_permission(tmp_path, monkeypatch):
    assert pc.read_netlink_socket_stats(write(tmp_path, "sk Eth Pid\n"), 1, 1)["status"] == "unsupported_format"
    assert pc.read_netlink_socket_stats(write(tmp_path, HDR + "0 11 x 0 0 0 0 0 0 1\n"), 1, 1)["status"] \
        == "unsupported_format"
    assert pc.read_netlink_socket_stats(str(tmp_path / "nope"), 1, 1)["status"] == "unavailable"
    assert pc.read_netlink_socket_stats(str(tmp_path / "nope"), None, 1)["status"] == "unavailable"

    def deny(*a, **k):
        raise PermissionError("denied")
    monkeypatch.setattr("builtins.open", deny)
    assert pc.read_netlink_socket_stats("/x", 1, 1) == {"status": "permission_denied"}


def test_collector_socket_stats_unavailable_not_zero_and_rate_limited(tmp_path):
    c, proc = make(tmp_path, rcvbuf=8192)
    r = c.diagnostics()["transport"]
    assert r["socket"]["status"] == "unavailable" and "drops" not in r["socket"]
    assert r["rcvbuf_requested"] == 8192 and r["socket"]["rcvbuf_effective"] is None

    class IdSock(ScriptSock):
        def identity(self):
            return {"inode": 999, "portid": 4321}

        def effective_rcvbuf(self):
            return 16384
    (Path(proc) / "net").mkdir()
    (Path(proc) / "net" / "netlink").write_text(HDR + row(11, 4321, 2, 999))
    c._sock = IdSock([])
    assert c.socket_stats()["status"] == "unavailable"      # cached (rate-limited) value
    r = c.socket_stats(force=True)
    assert r["status"] == "available" and r["drops"] == 2 and r["rcvbuf_effective"] == 16384
    c.clock.t += 10
    (Path(proc) / "net" / "netlink").write_text(HDR)          # socket disappeared from the table
    assert c.socket_stats()["status"] == "not_found"
    c._sock = ScriptSock([])                                   # no identity support
    c.clock.t += 10
    assert c.socket_stats()["status"] == "unsupported"


# ------------------------------------------------------------------ queue accounting
@pytest.mark.parametrize("instrument", [False, True])
def test_queue_accounting_always_available(tmp_path, instrument):
    c, proc = make(tmp_path, instrument=instrument, max_queue=3)
    for i in range(5):
        pid = 7600 + i
        probes.make_proc(proc, pid, 100, f"p{i}", pid, f"/bin/p{i}")
        c.ingest(pc.encode_fork(100, pid, 10 + i) + pc.encode_exec(pid, 20 + i))
    q = c.diagnostics()["queue"]
    assert (q["capacity"], q["depth"], q["enqueued"], q["dropped"], q["high_water"]) == (3, 3, 3, 2, 3)
    assert q["consistent"] and q["occupancy"] == 1.0 and q["loss_report_pending"]
    out = c.poll()
    q = c.diagnostics()["queue"]
    assert len(out) == 3 and q["removed"] == 3 and q["depth"] == 0 and q["consistent"]
    d = c.diagnostics()
    assert d["loss"]["by_category"]["transport_enobufs"] == 0   # queue overflow is not kernel loss
    assert d["recovery"]["unreconciled_queue_drops_in_session"] is True
    assert d["recovery"]["unreconciled_transport_loss_in_session"] is False


def test_concurrent_ingest_and_poll_keep_queue_invariant(tmp_path):
    c, proc = make(tmp_path, max_queue=50)
    pids = list(range(8000, 8300))
    for pid in pids:
        probes.make_proc(proc, pid, 100, "c", pid, "/bin/c")
    got = []
    stop = threading.Event()

    def poller():
        while not stop.is_set():
            got.extend(c.poll())
    th = threading.Thread(target=poller)
    th.start()
    for i, pid in enumerate(pids):
        c.ingest(pc.encode_fork(100, pid, 2 * i + 1) + pc.encode_exec(pid, 2 * i + 2))
    stop.set()
    th.join()
    got.extend(c.poll())
    q = c.diagnostics()["queue"]
    assert q["consistent"] and q["enqueued"] == q["removed"] == len(got)
    assert q["enqueued"] + q["dropped"] == len(pids)


def test_enrichment_failure_is_not_notification_loss(tmp_path):
    c, _ = make(tmp_path)
    c.ingest(pc.encode_fork(100, 9999, 1) + pc.encode_exec(9999, 2) + pc.encode_exit(9999, 3))   # no /proc entry
    d = c.diagnostics()
    assert d["loss_events"] == 0 and d["sequence"]["discontinuities"] == 0
    assert d["enrichment_attempts"]["exec"]["unavailable"] >= 1


def test_recovery_after_quiet_period_still_reports_unreconciled(tmp_path):
    c, _ = make(tmp_path, recovery_s=2.0)
    c._sock = ScriptSock([])
    c._mark_loss("x", "transport_enobufs")
    c.poll()
    assert c.health.status == CollectorStatus.DEGRADED
    c.clock.t += 3
    c.poll()
    assert c.health.status == CollectorStatus.RUNNING            # existing contract preserved
    r = c.diagnostics()["recovery"]
    # Batch 2: reconciliation exists. With no tracks, current-state reconciliation completes, but the quiet period
    # never restores history: the session's historical continuity stays incomplete and irrecoverable.
    assert r["current_state_reconciliation"] == "complete"
    assert r["historical_continuity"] == "incomplete" and r["irrecoverable_history"] is True
    assert r["last_loss_age_s"] == pytest.approx(3.0)
