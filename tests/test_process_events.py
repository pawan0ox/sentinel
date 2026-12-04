"""Phase 3C: CN_PROC protocol decoding, ProcessEventCollector semantics, enrichment, identity, de-duplication with
the polling ProcessCollector, loss/reconnect/shutdown, configuration and runtime fallback.

Deterministic tests use synthetic (and recorded WSL2) netlink payloads, an injected fake socket and a synthetic
/proc tree. Live tests use the real kernel; the end-to-end live capture test runs only where the namespace
self-test passes (native Linux) and is skipped otherwise (WSL2), with the reason reported.
"""
import errno
import json
import os
import shutil
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

from sentinel.collectors import (CollectorStatus, ProcessCollector, ProcessEventCollector,
                                 ProcessIdentityRegistry)
from sentinel.collectors import proc_connector as pc
from sentinel.config import SentinelConfig
from sentinel.normalize import Normalizer
from sentinel.runtime import SentinelRuntime, build_collectors
from sentinel.schema import EventType

from .conftest import linux_only

ME = os.getpid()


# ------------------------------------------------------------------------------------------------ fixtures
def make_proc(root: Path, pid: int, ppid: int, comm: str, start: int, uid=1000, state="S", exe=None):
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    fields = [state, str(ppid)] + ["0"] * 17 + [str(start)] + ["0"] * 10
    (d / "stat").write_text(f"{pid} ({comm}) " + " ".join(fields))
    (d / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{uid}\t{uid}\t{uid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (d / "cmdline").write_bytes(comm.encode() + b"\x00-x\x00")
    link = d / "exe"
    if link.is_symlink():
        link.unlink()
    if exe:
        os.symlink(exe, link)


@pytest.fixture
def proc(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    (root / "stat").write_text("cpu 0\nbtime 1700000000\n")
    (root / "uptime").write_text("1.00 0.50\n")  # boot ticks at subscription = 100 (CLK_TCK 100)
    make_proc(root, 1, 0, "init", 1, uid=0, exe="/sbin/init")
    make_proc(root, 100, 1, "bash", 50, exe="/usr/bin/bash")
    return root


class FakeSocket:
    """Scripted connector socket: items are bytes (a datagram) or an exception instance to raise."""

    def __init__(self, items=(), open_error=None):
        self.items = list(items)
        self.open_error = open_error
        self.opened = self.closed = False

    def open(self):
        if self.open_error:
            raise self.open_error
        self.opened = True

    def recv(self, timeout):
        if self.items:
            x = self.items.pop(0)
            if isinstance(x, BaseException):
                raise x
            return x
        time.sleep(min(timeout, 0.01))
        return None

    def effective_rcvbuf(self):
        return 212992

    def close(self):
        self.closed = True


class FakeChild:
    def __init__(self, pid):
        self.pid = pid

    def wait(self, timeout=None):
        return 0


CHILD = 4242


def compatible_items():
    return [pc.encode_fork(ME, CHILD, 1) + pc.encode_exit(CHILD, 2, status=37 << 8, ppid=ME)]


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def collector(proc, items=None, registry=None, clock=None, **kw):
    sock = FakeSocket(compatible_items() if items is None else items)
    c = ProcessEventCollector(proc, registry=registry, socket_factory=lambda: sock,
                              spawn_probe=lambda: FakeChild(CHILD), self_test_timeout_s=0.5,
                              clock=clock or Clock(), **kw)
    return c, sock


def started(proc, **kw):
    """Collector that passed the self-test, WITHOUT the listener thread (events fed via ingest())."""
    c, sock = collector(proc, **kw)
    ok, reason = c.availability()
    assert ok, reason
    c.health.status = CollectorStatus.RUNNING
    return c


def drain(c):
    return [(o.kind, o.data["pid"], o.data.get("enrichment")) for o in c.poll()]


# ------------------------------------------------------------------------------------------------ decoding
def test_decode_fork_exec_exit_in_one_datagram():
    evs, probs = pc.decode(pc.encode_fork(10, 11, 100, child_pid=11) + pc.encode_exec(11, 200)
                           + pc.encode_exit(11, 300, status=3 << 8, ppid=10))
    assert probs == {}
    f, e, x = evs
    assert isinstance(f, pc.ForkEvent) and (f.parent_tgid, f.child_tgid, f.timestamp_ns, f.is_thread) == (10, 11, 100, False)
    assert isinstance(e, pc.ExecEvent) and (e.tgid, e.timestamp_ns) == (11, 200)
    assert isinstance(x, pc.ExitEvent) and (x.tgid, x.exit_code, x.killed_by_signal, x.parent_tgid) == (11, 3, None, 10)


def test_decode_exit_signal_and_thread_flags():
    (x,), _ = pc.decode(pc.encode_exit(11, 5, status=9))
    assert x.exit_code is None and x.killed_by_signal == 9
    (f,), _ = pc.decode(pc.encode_fork(10, 10, 5, child_pid=12))
    assert f.is_thread


def test_decode_exit_without_parent_fields_older_kernels():
    body = pc.EXIT_BODY.pack(7, 7, 0, 17)
    msg = pc._frame(pc.PROC_EVENT_EXIT, body, 9)
    (x,), probs = pc.decode(msg)
    assert x.parent_tgid is None and probs == {}


@pytest.mark.parametrize("data,reason", [
    (b"\x01\x02", "truncated_netlink_header"),
    (pc.NLMSG_HDR.pack(9999, 3, 0, 0, 0) + b"x" * 40, "bad_netlink_length"),
    (pc.NLMSG_HDR.pack(20, 3, 0, 0, 0) + b"xxxx", "truncated_connector_message"),
    (pc._frame(pc.PROC_EVENT_FORK, b"\x00" * 8, 5), "truncated_fork"),
    (pc._frame(pc.PROC_EVENT_EXEC, b"\x00" * 4, 5), "truncated_exec"),
    (pc._frame(pc.PROC_EVENT_EXIT, b"\x00" * 8, 5), "truncated_exit"),
    (pc._frame(0x12345, b"\x00" * 8, 5), "unknown_event_type"),
    (pc._frame(pc.PROC_EVENT_COMM, b"\x00" * 24, 5), "ignored_event_type"),
    (pc.NLMSG_HDR.pack(16, pc.NLMSG_ERROR, 0, 0, 0), "netlink_error_message"),
])
def test_decode_malformed_messages_are_counted_never_raise(data, reason):
    evs, probs = pc.decode(data)
    assert evs == [] and probs == {reason: 1}


def test_decode_foreign_connector_and_bad_cn_length():
    ev = pc.EV_HDR.pack(pc.PROC_EVENT_EXEC, 0, 5) + pc.EXEC_BODY.pack(1, 1)
    cn = pc.CN_HDR.pack(7, 7, 0, 0, len(ev), 0) + ev
    assert pc.decode(pc.NLMSG_HDR.pack(16 + len(cn), 3, 0, 0, 0) + cn) == ([], {"foreign_connector_id": 1})
    cn = pc.CN_HDR.pack(1, 1, 0, 0, 500, 0) + ev
    assert pc.decode(pc.NLMSG_HDR.pack(16 + len(cn), 3, 0, 0, 0) + cn) == ([], {"bad_connector_length": 1})


def test_decode_invalid_timestamp_kept_and_flagged():
    (e,), probs = pc.decode(pc.encode_exec(11, 0))
    assert e.timestamp_ns is None and probs == {"invalid_timestamp": 1}


def test_decode_valid_message_after_garbage_tail_is_kept():
    evs, probs = pc.decode(pc.encode_exec(11, 5) + b"\x00\x01")
    assert len(evs) == 1 and probs == {"truncated_netlink_header": 1}


def test_recorded_wsl2_datagrams_decode():
    """Real kernel payloads recorded in WSL2 (6.6.87.2): FORK -> EXEC -> EXIT of one /bin/true child."""
    raw = [bytes.fromhex(h) for h in json.loads((Path(__file__).parent / "data" / "cn_proc_wsl2_recorded.json").read_text())]
    evs = [e for d in raw for e in pc.decode(d)[0]]
    assert [type(e).__name__ for e in evs] == ["ForkEvent", "ExecEvent", "ExitEvent"]
    f, e, x = evs
    assert f.child_tgid == e.tgid == x.tgid and x.exit_code == 0
    assert f.timestamp_ns < e.timestamp_ns < x.timestamp_ns


def test_control_message_layout():
    m = pc.control_message(pc.PROC_CN_MCAST_LISTEN)
    nlen, ntype, *_ = pc.NLMSG_HDR.unpack_from(m, 0)
    idx, val, _, _, clen, _ = pc.CN_HDR.unpack_from(m, 16)
    assert (nlen, ntype, idx, val, clen) == (len(m), pc.NLMSG_DONE, 1, 1, 4)
    assert struct.unpack_from("=I", m, 36)[0] == pc.PROC_CN_MCAST_LISTEN


# ------------------------------------------------------------------------------------------------ namespace self-test
def test_namespace_compatible_starts_running(proc):
    c, sock = collector(proc)
    c.start()
    try:
        assert c.health.status is CollectorStatus.RUNNING and c.namespace_compatible
        assert "compatible" in c.health.detail
    finally:
        c.stop()
    assert sock.closed


def test_namespace_mismatch_unavailable_and_publishes_nothing(proc):
    other = [pc.encode_fork(7164, 9000, 1) + pc.encode_exit(9000, 2, status=37 << 8, ppid=7164)]
    c, sock = collector(proc, items=other)
    c.start()
    assert c.health.status is CollectorStatus.UNAVAILABLE and c.namespace_compatible is False
    assert "PID namespace mismatch" in c.health.detail and sock.closed
    assert c.poll() == []
    assert c.health.to_dict()["diagnostics"]["namespace_compatible"] is False


def test_matching_pid_but_wrong_parent_or_exit_code_is_not_compatible(proc):
    items = [pc.encode_fork(ME + 1, CHILD, 1) + pc.encode_exit(CHILD, 2, status=0, ppid=ME + 1)]
    c, _ = collector(proc, items=items)
    assert c.availability()[0] is False


def test_no_events_unavailable(proc):
    c, _ = collector(proc, items=[])
    ok, reason = c.availability()
    assert not ok and "no proc connector events" in reason


def test_subscription_permission_error_unavailable(proc):
    sock = FakeSocket(open_error=PermissionError(errno.EPERM, "Operation not permitted"))
    c = ProcessEventCollector(proc, socket_factory=lambda: sock, spawn_probe=lambda: FakeChild(CHILD))
    c.start()
    assert c.health.status is CollectorStatus.UNAVAILABLE and "EPERM" in c.health.detail


def test_runtime_falls_back_to_polling_on_namespace_mismatch(proc, tmp_path):
    reg = ProcessIdentityRegistry()
    other = [pc.encode_fork(7164, 9000, 1)]
    pe = ProcessEventCollector(proc, registry=reg, socket_factory=lambda: FakeSocket(other),
                               spawn_probe=lambda: FakeChild(CHILD), self_test_timeout_s=0.3)
    poller = ProcessCollector(proc, registry=reg)
    cfg = SentinelConfig()
    cfg.storage.path = str(tmp_path / "s.db")
    rt = SentinelRuntime(cfg, collectors=[pe, poller])
    rt.start_collectors()
    rt.run_once()
    make_proc(proc, 300, 100, "python3", 600, exe="/usr/bin/python3")
    assert rt.run_once() >= 1  # the poller still publishes
    assert pe.health.status is CollectorStatus.UNAVAILABLE and pe.health.observations == 0
    rt.stop() if hasattr(rt, "stop") else None


# ------------------------------------------------------------------------------------------------ semantics & enrichment
def test_fork_exec_exit_enriched_creation_and_exit(proc):
    c = started(proc)
    make_proc(proc, 300, 100, "bash", 600, exe="/usr/bin/bash")           # just forked: parent's image
    c.ingest(pc.encode_fork(100, 300, 10))
    make_proc(proc, 300, 100, "curl", 600, exe="/usr/bin/curl")           # after execve
    c.ingest(pc.encode_exec(300, 20))
    c.ingest(pc.encode_exit(300, 30, status=0, ppid=100))
    obs = c.poll()
    assert [(o.kind, o.data["pid"]) for o in obs] == [("proc.exec", 300), ("proc.exit", 300)]
    cr, ex = obs[0].data, obs[1].data
    assert (cr["name"], cr["exe"], cr["starttime"], cr["ppid"], cr["parent_name"], cr["enrichment"], cr["source"]) == \
        ("curl", "/usr/bin/curl", 600, 100, "bash", "complete", "cn_proc")
    assert "exec_transition" not in cr and cr["identity"] == "pid+starttime"
    assert ex["exit_code"] == 0 and ex["starttime"] == 600
    ev = Normalizer().translate(obs[0])
    assert ev.event_type is EventType.PROCESS_CREATED and ev.process_name == "curl"
    assert ev.metadata["enrichment"] == "complete" and ev.metadata["source"] == "cn_proc"
    assert Normalizer().translate(obs[1]).metadata["exit_code"] == 0


def test_exec_after_process_vanished_is_partial_never_parent_name(proc):
    c = started(proc)
    make_proc(proc, 301, 100, "bash", 610, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 301, 10))
    shutil.rmtree(proc / "301")                                          # exec'd and exited before enrichment
    c.ingest(pc.encode_exec(301, 20) + pc.encode_exit(301, 30))
    obs = c.poll()
    cr = obs[0].data
    assert cr["name"] is None and cr["exe"] is None and cr["enrichment"] == "exec_unavailable"
    assert cr["starttime"] == 610 and cr["identity"] == "pid+starttime"  # identity from the fork snapshot
    assert obs[1].kind == "proc.exit"


def test_fully_unenriched_process_is_reported_honestly(proc):
    c = started(proc)
    c.ingest(pc.encode_fork(100, 302, 10) + pc.encode_exec(302, 20) + pc.encode_exit(302, 30))
    obs = c.poll()
    assert [o.kind for o in obs] == ["proc.exec", "proc.exit"]
    for o in obs:
        assert o.data["starttime"] is None and o.data["identity"] == "pid_only" and o.data["name"] is None
    assert obs[0].data["enrichment"] == "unavailable"
    assert c.c.enrichment_failed == {"fork:vanished": 1, "exec:vanished": 1, "exit:vanished": 1}


def test_fork_only_child_reported_after_grace_with_parent_image(proc):
    clk = Clock()
    c = started(proc, clock=clk)
    make_proc(proc, 303, 100, "bash", 620, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 303, 10))
    assert c.poll() == []                                                # still within grace: no claim yet
    clk.t += 0.3
    obs = c.poll()
    assert [(o.kind, o.data["name"], o.data["enrichment"]) for o in obs] == [("proc.exec", "bash", "fork_only")]
    c.ingest(pc.encode_exit(303, 40))
    assert [o.kind for o in c.poll()] == ["proc.exit"]                   # no second creation


def test_fork_only_child_exiting_within_grace(proc):
    c = started(proc)
    make_proc(proc, 304, 100, "bash", 630, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 304, 10) + pc.encode_exit(304, 20))
    assert drain(c) == [("proc.exec", 304, "fork_only"), ("proc.exit", 304, "complete")]


def test_exec_transition_of_reported_process(proc):
    clk = Clock()
    c = started(proc, clock=clk)
    make_proc(proc, 305, 100, "bash", 640, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 305, 10) + pc.encode_exec(305, 20))
    c.poll()
    make_proc(proc, 305, 100, "python3", 640, exe="/usr/bin/python3")
    c.ingest(pc.encode_exec(305, 30))
    (o,) = c.poll()
    assert o.data["exec_transition"] and o.data["previous_name"] == "bash" and o.data["name"] == "python3"


def test_exec_of_process_predating_subscription_is_a_transition(proc):
    c = started(proc)
    make_proc(proc, 100, 1, "vim", 50, exe="/usr/bin/vim")              # pid 100 started at tick 50 < 100
    c.ingest(pc.encode_exec(100, 20))
    (o,) = c.poll()
    assert o.data["exec_transition"] is True and o.data["previous_name"] is None


def test_exec_of_unknown_new_process_is_a_creation(proc):
    c = started(proc)
    make_proc(proc, 306, 100, "nc", 10_500, exe="/usr/bin/nc")          # started after subscription (tick 100): FORK lost
    c.ingest(pc.encode_exec(306, 20))
    (o,) = c.poll()
    assert "exec_transition" not in o.data and o.data["name"] == "nc"


def test_threads_are_ignored(proc):
    c = started(proc)
    c.ingest(pc.encode_fork(100, 100, 10, child_pid=101) + pc.encode_exit(100, 20, pid=101))
    assert c.poll() == [] and c.c.threads_ignored == 2


def test_duplicate_kernel_fork_is_counted_once(proc):
    c = started(proc)
    make_proc(proc, 307, 100, "bash", 650, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 307, 10))
    c.ingest(pc.encode_fork(100, 307, 10))
    c.ingest(pc.encode_exit(307, 20))
    assert [k for k, *_ in drain(c)] == ["proc.exec", "proc.exit"] and c.c.duplicate_kernel_events == 1


def test_late_fork_after_exit_does_not_create_a_process(proc):
    c = started(proc)
    c.ingest(pc.encode_exit(308, 50))
    c.ingest(pc.encode_fork(100, 308, 40))                               # delayed delivery, older timestamp
    obs = drain(c)
    assert [k for k, *_ in obs] == ["proc.exit"] and c.c.late_fork_after_exit == 1


def test_out_of_order_within_datagram_sorted_by_kernel_timestamp(proc):
    c = started(proc)
    make_proc(proc, 309, 100, "true", 660, exe="/usr/bin/true")
    c.ingest(pc.encode_exit(309, 30) + pc.encode_exec(309, 20) + pc.encode_fork(100, 309, 10))
    assert [k for k, *_ in drain(c)] == ["proc.exec", "proc.exit"]


def test_pid_reuse_gives_two_identities(proc):
    reg = ProcessIdentityRegistry()
    c = started(proc, registry=reg)
    make_proc(proc, 310, 100, "a", 700, exe="/bin/a")
    c.ingest(pc.encode_fork(100, 310, 10) + pc.encode_exec(310, 11) + pc.encode_exit(310, 12))
    make_proc(proc, 310, 100, "b", 900, exe="/bin/b")
    c.ingest(pc.encode_fork(100, 310, 20) + pc.encode_exec(310, 21) + pc.encode_exit(310, 22))
    obs = c.poll()
    assert [(o.kind, o.data["starttime"], o.data["name"]) for o in obs] == [
        ("proc.exec", 700, "a"), ("proc.exit", 700, "a"), ("proc.exec", 900, "b"), ("proc.exit", 900, "b")]


def test_stale_track_replaced_when_exit_was_missed_without_reported_loss(proc):
    """Missed EXIT with NO loss indication (loss reporting is not proof of completeness). The EXEC whose PID is now
    held by another instance is withheld and the stale track dropped: same policy as with reported loss."""
    c = started(proc)
    make_proc(proc, 312, 100, "a", 700, exe="/bin/a")
    c.ingest(pc.encode_fork(100, 312, 10) + pc.encode_exec(312, 11))
    make_proc(proc, 312, 100, "b", 950, exe="/bin/b")                    # EXIT of the first holder missed, unreported
    c.ingest(pc.encode_exec(312, 30))
    obs = c.poll()
    assert c.c.loss_events == 0
    assert [(o.data["starttime"], o.data["name"]) for o in obs] == [(700, "a")]
    assert c.c.stale_track_replaced == 1 and 312 not in c._tracks
    assert c.diagnostics()["attribution"]["exec_mismatch_ambiguous"] == 1


def test_stale_track_replaced_when_exit_was_missed(proc):
    """Missed EXIT WITH reported loss: an EXEC whose PID is now held by another instance cannot be attributed
    (delayed notification of the tracked process vs. missed FORK of the new one are indistinguishable): it is
    withheld, the stale track is dropped, nothing is attributed to the new holder from this event."""
    c = started(proc)
    make_proc(proc, 311, 100, "a", 700, exe="/bin/a")
    c.ingest(pc.encode_fork(100, 311, 10) + pc.encode_exec(311, 11))
    c._mark_loss("simulated ENOBUFS: EXIT of the first holder was lost")
    make_proc(proc, 311, 100, "b", 950, exe="/bin/b")
    c.ingest(pc.encode_exec(311, 30))
    obs = c.poll()
    assert [(o.data["starttime"], o.data["name"]) for o in obs] == [(700, "a")]
    assert c.c.stale_track_replaced == 1 and 311 not in c._tracks
    assert c.diagnostics()["attribution"]["exec_mismatch_ambiguous"] == 1


def test_parent_started_after_child_is_not_attributed(proc):
    c = started(proc)
    shutil.rmtree(proc / "100")
    make_proc(proc, 100, 1, "rootd", 9_000, uid=0, exe="/usr/sbin/rootd")  # PID 100 reused, younger than child
    make_proc(proc, 312, 100, "child", 700, exe="/bin/child")
    c.ingest(pc.encode_exec(312, 10))
    (o,) = c.poll()
    assert o.data["parent_name"] is None and o.data["ppid"] == 100


# ------------------------------------------------------------------------------------------------ dedup with polling
def test_event_first_then_poller_suppressed_create_and_exit(proc):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    c = started(proc, registry=reg)
    make_proc(proc, 320, 100, "curl", 800, exe="/usr/bin/curl")
    c.ingest(pc.encode_fork(100, 320, 10) + pc.encode_exec(320, 11))
    assert [k for k, *_ in drain(c)] == ["proc.exec"]
    assert [o for o in poller.poll() if o.data["pid"] == 320] == []      # poller sees it: suppressed
    shutil.rmtree(proc / "320")
    c.ingest(pc.encode_exit(320, 12))
    assert [k for k, *_ in drain(c)] == ["proc.exit"]
    assert [o for o in poller.poll() if o.data["pid"] == 320] == []
    assert poller.dedup_suppressed == 2 and reg.snapshot()["suppressed_by_source"] == {"process": 2}


def test_poller_first_then_event_suppressed(proc):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    make_proc(proc, 321, 100, "sleep", 810, exe="/usr/bin/sleep")
    assert [o.kind for o in poller.poll()] == ["proc.exec"]
    c = started(proc, registry=reg)
    c.ingest(pc.encode_exec(321, 11))                                    # transition? no: same image, created
    c.ingest(pc.encode_exit(321, 12))
    shutil.rmtree(proc / "321")
    c_obs = c.poll()
    p_obs = [o for o in poller.poll() if o.data["pid"] == 321]
    kinds = [o.kind for o in c_obs] + [o.kind for o in p_obs]
    assert kinds.count("proc.exit") == 1 and c.c.duplicates_suppressed + poller.dedup_suppressed >= 1


def test_exec_transition_deduplicated_across_sources(proc):
    reg = ProcessIdentityRegistry()
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    c = started(proc, registry=reg)
    make_proc(proc, 100, 1, "python3", 50, exe="/usr/bin/python3")      # bash (pid 100) execs python3
    c.ingest(pc.encode_exec(100, 20))
    t1 = [o for o in c.poll() if o.data.get("exec_transition")]
    t2 = [o for o in poller.poll() if o.data.get("exec_transition")]
    assert len(t1) + len(t2) == 1


def test_unenriched_event_and_later_poll_of_same_pid_not_duplicated(proc):
    clk = Clock()
    reg = ProcessIdentityRegistry(clock=clk)
    c = started(proc, registry=reg, clock=clk)
    c.ingest(pc.encode_fork(100, 330, 10) + pc.encode_exec(330, 11))    # unreadable at the time
    assert drain(c) == [("proc.exec", 330, "unavailable")]
    poller = ProcessCollector(proc, registry=reg)
    poller.start(); poller.poll()
    make_proc(proc, 330, 100, "x", 820, exe="/bin/x")
    assert [o for o in poller.poll() if o.data["pid"] == 330] == []
    assert reg.stats["suppressed_unenriched_match"] == 1


def test_unenriched_match_expires_so_pid_reuse_is_not_suppressed(proc):
    clk = Clock()
    reg = ProcessIdentityRegistry(clock=clk, unenriched_match_s=5)
    assert reg.claim("create", 330, None)
    clk.t += 6
    assert reg.claim("create", 330, 999)


def test_registry_ttl_and_eviction_bounds():
    clk = Clock()
    reg = ProcessIdentityRegistry(ttl_s=10, max_entries=3, clock=clk)
    for i in range(5):
        assert reg.claim("create", i, i)
    assert len(reg) == 3 and reg.stats["evicted"] == 2
    assert not reg.claim("create", 4, 4)
    clk.t += 11
    assert reg.claim("create", 4, 4) and reg.stats["expired"] == 3


def test_registry_never_suppresses_different_starttime():
    reg = ProcessIdentityRegistry()
    assert reg.claim("create", 5, 100) and reg.claim("create", 5, 200)
    assert reg.claim("exit", 5, 100) and not reg.claim("exit", 5, 100)


# ------------------------------------------------------------------------------------------------ loss / reconnect / shutdown
def test_enobufs_marks_degraded_and_recovers_after_quiet_period(proc):
    clk = Clock()
    items = compatible_items() + [pc.ConnectorOverflow(errno.ENOBUFS, "overflow")]
    c, sock = collector(proc, items=items, clock=clk, recovery_s=2)
    c.start()
    try:
        deadline = time.time() + 2
        while c.c.loss_events == 0 and time.time() < deadline:
            time.sleep(0.01)
        c.poll()
        assert c.health.status is CollectorStatus.DEGRADED and c.c.reconciliations == 1
        assert any("event loss" in w for w in c.health.warnings)
        clk.t += 1
        c.poll()
        assert c.health.status is CollectorStatus.DEGRADED
        clk.t += 1.5
        c.poll()
        assert c.health.status is CollectorStatus.RUNNING
    finally:
        c.stop()


def test_socket_failure_reconnects_and_flags_gap(proc):
    socks = [FakeSocket(compatible_items() + [OSError(errno.ECONNRESET, "reset")]), FakeSocket([])]
    made = []

    def factory():
        s = socks[len(made)] if len(made) < len(socks) else FakeSocket([])
        made.append(s)
        return s
    c = ProcessEventCollector(proc, socket_factory=factory, spawn_probe=lambda: FakeChild(CHILD),
                              self_test_timeout_s=0.5)
    c.start()
    try:
        deadline = time.time() + 3
        while c.c.reconnects == 0 and time.time() < deadline:
            time.sleep(0.01)
        assert c.c.reconnects == 1 and socks[0].closed and "reset" in c.last_error
        c.poll()
        assert c.health.status is CollectorStatus.DEGRADED and c.c.loss_events >= 1
    finally:
        c.stop()


def test_listener_survives_unexpected_errors(proc, monkeypatch):
    c, _ = collector(proc, items=compatible_items() + [b"x"])
    calls = []

    def boom(data):
        calls.append(1)
        raise RuntimeError("bug")
    c.start()
    monkeypatch.setattr(c, "ingest", boom)
    c._sock.items.append(b"\x00" * 60)
    deadline = time.time() + 2
    while c.c.listener_errors == 0 and time.time() < deadline:
        time.sleep(0.01)
    assert c.c.listener_errors >= 1 and c._thread.is_alive() and "RuntimeError" in c.last_error
    c.stop()


def test_clean_shutdown_joins_thread_and_closes_socket(proc):
    c, sock = collector(proc)
    c.start()
    t = c._thread
    c.stop()
    assert not t.is_alive() and sock.closed and c.health.status is CollectorStatus.STOPPED


def test_bounded_queue_drops_are_counted_as_loss(proc):
    c = started(proc, max_queue=2)
    for pid in range(400, 405):
        c.ingest(pc.encode_fork(100, pid, 10) + pc.encode_exec(pid, 11))
    obs = c.poll()
    assert len(obs) == 2 and c.c.queue_dropped == 3
    assert c.health.status is CollectorStatus.DEGRADED


def test_diagnostics_counters(proc):
    c = started(proc)
    c.ingest(pc.encode_fork(100, 410, 10) + pc._frame(0x12345, b"\x00" * 8, 5) + pc.encode_exit(410, 20))
    c.poll()
    d = c.health.to_dict()["diagnostics"]
    assert d["fork"] == 1 and d["exit"] == 1 and d["decode_problems"] == {"unknown_event_type": 1}
    assert d["emitted"] == {"proc.exec": 1, "proc.exit": 1} and d["namespace_compatible"] is True


# ------------------------------------------------------------------------------------------------ configuration
def test_disabled_by_default_and_wiring_when_enabled():
    cfg = SentinelConfig()
    assert cfg.collectors.process_events.enabled is False
    assert not any(isinstance(c, ProcessEventCollector) for c in build_collectors(cfg))
    cfg = SentinelConfig.model_validate({"collectors": {"process_events": {"enabled": True, "receive_buffer_bytes": 1 << 20}}})
    cols = build_collectors(cfg)
    pe = next(i for i, c in enumerate(cols) if isinstance(c, ProcessEventCollector))
    pp = next(i for i, c in enumerate(cols) if type(c) is ProcessCollector)
    assert pe < pp and cols[pe].registry is cols[pp].registry is not None and cols[pe].rcvbuf == 1 << 20


def test_config_rejects_unknown_and_invalid_fields():
    with pytest.raises(Exception):
        SentinelConfig.model_validate({"collectors": {"process_events": {"bogus": 1}}})
    with pytest.raises(Exception):
        SentinelConfig.model_validate({"collectors": {"process_events": {"receive_buffer_bytes": 10}}})


# ------------------------------------------------------------------------------------------------ live kernel
@linux_only
def test_live_self_test_never_publishes_wrong_identities():
    """Real kernel: either the self-test passes (native Linux: RUNNING) or it reports UNAVAILABLE with a reason
    (WSL2/containers). In the unavailable case nothing may be published."""
    c = ProcessEventCollector(registry=ProcessIdentityRegistry())
    c.start()
    try:
        if c.health.status is CollectorStatus.UNAVAILABLE:
            assert c.namespace_compatible is False or "cannot subscribe" in c.health.detail
            subprocess.run(["/bin/true"])
            assert c.poll() == []
        else:
            assert c.health.status is CollectorStatus.RUNNING and c.namespace_compatible
    finally:
        c.stop()


@linux_only
def test_live_end_to_end_short_lived_capture_native_only():
    c = ProcessEventCollector(registry=ProcessIdentityRegistry())
    c.start()
    try:
        if c.health.status is not CollectorStatus.RUNNING:
            pytest.skip(f"NOT TESTED here: {c.health.detail}")
        procs = [subprocess.Popen(["/bin/true"]) for _ in range(20)]
        for p in procs:
            p.wait()
        time.sleep(0.5)
        obs = c.poll()
        pids = {p.pid for p in procs}
        created = {o.data["pid"] for o in obs if o.kind == "proc.exec" and o.data["pid"] in pids}
        exited = {o.data["pid"] for o in obs if o.kind == "proc.exit" and o.data["pid"] in pids}
        assert created == pids and exited == pids
        assert not [o for o in obs if o.data["pid"] in pids and o.data.get("name") not in (None, "true")]
    finally:
        c.stop()
