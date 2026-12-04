"""Phase 3D.4A: field-level metadata diagnostics, availability classification, retrieval-attempt vs emitted-
observation counters, and backward compatibility. Deterministic: synthetic /proc tree + injected connector socket."""
import errno
import os
import shutil
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessCollector, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.collectors import proc_connector as pc
from sentinel.collectors import process as process_mod
from sentinel.collectors.process import (FIELD_AVAILABLE, FIELD_DISCARDED, FIELD_EMPTY, FIELD_EXITED, FIELD_IO_ERROR,
                                         FIELD_MALFORMED, FIELD_NOT_ATTEMPTED, FIELD_PERMISSION_DENIED,
                                         FIELD_UNCLASSIFIED, FIELD_VANISHED, METADATA_FIELDS, OK, UNREADABLE, VANISHED)
from sentinel.collectors.process_events import attempt_availability, observation_availability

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


def diag(c):
    return c.diagnostics()


# ---------------------------------------------------------------------------------------- inspect_fields outcomes
def test_complete_fields_and_inspect_compatibility(proc):
    make_proc(proc, 300, 100, "curl", 600, exe="/usr/bin/curl")
    pcol = ProcessCollector(proc)
    o, info, reason, f = pcol.inspect_fields(300)
    assert (o, reason) == (OK, None) and f == dict.fromkeys(METADATA_FIELDS, FIELD_AVAILABLE)
    assert pcol.inspect(300) == (o, info, reason)
    assert attempt_availability(info, f) == "complete"


def test_zero_valued_uid_and_ppid_are_available_not_missing(proc):
    make_proc(proc, 301, 0, "kworker", 5, uid=0, exe="/usr/sbin/kd")
    o, info, _, f = ProcessCollector(proc).inspect_fields(301)
    assert info.ppid == 0 and info.ruid == 0 and f["ppid"] == f["credentials"] == FIELD_AVAILABLE
    assert attempt_availability(info, f) == "complete"


def test_zombie_exe_and_cmdline_unavailable_exited_is_partial(proc):
    make_proc(proc, 302, 100, "worker", 610, state="Z", exe=None, cmdline=b"")
    o, info, _, f = ProcessCollector(proc).inspect_fields(302)
    assert o == OK and info.exe is None and info.cmdline == ""                     # unchanged ProcInfo
    assert f["exe"] == FIELD_EXITED and f["cmdline"] == FIELD_EXITED
    assert f["name"] == f["starttime"] == f["ppid"] == f["credentials"] == FIELD_AVAILABLE
    assert attempt_availability(info, f) == "partial"


def test_empty_cmdline_of_live_process_is_a_valid_empty_value(proc):
    make_proc(proc, 303, 2, "kthreadd", 3, state="S", exe=None, cmdline=b"")
    _, info, _, f = ProcessCollector(proc).inspect_fields(303)
    assert f["cmdline"] == FIELD_EMPTY and f["exe"] == FIELD_UNCLASSIFIED   # exe ENOENT, not a zombie: no inference
    assert attempt_availability(info, f) == "partial"


def test_vanished_process_no_usable_metadata(proc):
    o, info, reason, f = ProcessCollector(proc).inspect_fields(999)
    assert (o, info, reason) == (VANISHED, None, "vanished")
    assert f["name"] == f["starttime"] == f["ppid"] == FIELD_VANISHED
    assert f["credentials"] == f["cmdline"] == f["exe"] == FIELD_NOT_ATTEMPTED
    assert attempt_availability(info, f) == "unavailable"


def test_permission_denied_on_status_discards_stat_fields(proc, monkeypatch):
    make_proc(proc, 304, 100, "x", 620, exe="/bin/x")
    real = ProcessCollector._read_at                       # Phase 3D.4B interception point (was Path.read_text)

    def deny(pid, dfd, name):
        if name == "status" and pid == 304:
            raise PermissionError(errno.EACCES, "denied")
        return real(pid, dfd, name)
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(deny))
    o, info, reason, f = ProcessCollector(proc).inspect_fields(304)
    assert (o, info, reason) == (UNREADABLE, None, "permission_denied")
    assert f["credentials"] == FIELD_PERMISSION_DENIED
    assert f["name"] == f["starttime"] == f["ppid"] == FIELD_DISCARDED          # read, but not usable (D3 visible)
    # Phase 3D.4B order stat -> exe -> status -> cmdline: exe was read (then discarded), cmdline never attempted
    assert f["exe"] == FIELD_DISCARDED and f["cmdline"] == FIELD_NOT_ATTEMPTED


def test_exe_permission_denied_and_io_error(proc, monkeypatch):
    make_proc(proc, 305, 100, "x", 630, exe="/bin/x")
    for err, expected in ((errno.EACCES, FIELD_PERMISSION_DENIED), (errno.EIO, FIELD_IO_ERROR)):
        def fail(path, *a, _e=err, **kw):
            raise OSError(_e, os.strerror(_e))
        monkeypatch.setattr(process_mod.os, "readlink", fail)
        o, info, _, f = ProcessCollector(proc).inspect_fields(305)
        assert o == OK and info.exe is None and f["exe"] == expected


def test_malformed_stat_and_malformed_status(proc):
    make_proc(proc, 306, 100, "x", 640, exe="/bin/x")
    (proc / "306" / "stat").write_text("306 (x")
    o, _, reason, f = ProcessCollector(proc).inspect_fields(306)
    assert (o, reason) == (UNREADABLE, "malformed") and f["starttime"] == FIELD_MALFORMED
    make_proc(proc, 307, 100, "y", 650, exe="/bin/y")
    (proc / "307" / "status").write_text("Name:\ty\n")
    o, _, reason, f = ProcessCollector(proc).inspect_fields(307)
    assert reason == "malformed" and f["credentials"] == FIELD_MALFORMED and f["starttime"] == FIELD_DISCARDED


def test_no_additional_proc_reads(proc, monkeypatch):
    """Diagnostics add no reads. Phase 3D.4B (authorized change): one directory open, then the same four
    metadata accesses relative to it, in the order stat, exe, status, cmdline."""
    make_proc(proc, 308, 100, "x", 660, exe="/bin/x")
    pcol = ProcessCollector(proc)              # constructor reads /proc/stat (btime): not part of an inspection
    calls = []
    od, ra, rl = ProcessCollector._open_dir, ProcessCollector._read_at, ProcessCollector._readlink_at
    monkeypatch.setattr(ProcessCollector, "_open_dir", staticmethod(lambda b: (calls.append("opendir"), od(b))[1]))
    monkeypatch.setattr(ProcessCollector, "_read_at",
                        staticmethod(lambda p, d, n: (calls.append(n), ra(p, d, n))[1]))
    monkeypatch.setattr(ProcessCollector, "_readlink_at",
                        staticmethod(lambda p, d, n: (calls.append(n), rl(p, d, n))[1]))
    pcol.inspect_fields(308)
    assert calls == ["opendir", "stat", "exe", "status", "cmdline"]


# ---------------------------------------------------------------------------------------- collector counters
def test_attempt_counters_by_stage_complete_path(proc):
    c = collector(proc)
    make_proc(proc, 400, 100, "bash", 700, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 400, 10))
    make_proc(proc, 400, 100, "curl", 700, exe="/usr/bin/curl")
    c.ingest(pc.encode_exec(400, 11))
    c.ingest(pc.encode_exit(400, 12))
    c.poll()
    d = diag(c)
    assert d["enrichment_attempts"]["fork"] == {"total": 1, "complete": 1, "partial": 0, "unavailable": 0}
    assert d["enrichment_attempts"]["exec"] == {"total": 1, "complete": 1, "partial": 0, "unavailable": 0}
    assert d["enrichment_attempts"]["exit"]["total"] == 0                           # identity known: no exit attempt
    assert d["enrichment_fields"]["exec"]["exe"] == {FIELD_AVAILABLE: 1}
    em = d["emitted_observations"]
    assert em["create"] == {"total": 1, "complete": 1, "partial": 0, "unavailable": 0, "historical": 0}
    assert em["exit"]["total"] == 1 and em["exit"]["complete"] == 1
    assert em["exit"]["historical"] == 1          # exit metadata is the exec-time snapshot, not read at exit


def test_partial_attempt_still_carries_legacy_complete_label(proc):
    """D1 is documented, not changed: the legacy 'enrichment' label stays 'complete' while the new diagnostics
    classify the same metadata as partial (exe unavailable)."""
    c = collector(proc)
    make_proc(proc, 401, 100, "worker", 710, state="Z", exe=None, cmdline=b"")
    c.ingest(pc.encode_fork(100, 401, 10) + pc.encode_exec(401, 11))
    (o,) = c.poll()
    assert o.data["enrichment"] == "complete"                                       # unchanged label
    d = diag(c)
    assert d["enrichment_attempts"]["exec"]["partial"] == 1
    assert d["enrichment_fields"]["exec"]["exe"] == {FIELD_EXITED: 1}
    assert d["emitted_observations"]["create"]["partial"] == 1 and d["emitted_observations"]["create"]["complete"] == 0


def test_failed_attempts_and_unavailable_emission(proc):
    c = collector(proc)
    c.ingest(pc.encode_fork(100, 402, 10) + pc.encode_exec(402, 11) + pc.encode_exit(402, 12))
    c.poll()
    d = diag(c)
    for stage in ("fork", "exec", "exit"):
        assert d["enrichment_attempts"][stage] == {"total": 1, "complete": 0, "partial": 0, "unavailable": 1}
        assert d["enrichment_fields"][stage]["starttime"] == {FIELD_VANISHED: 1}
        assert d["enrichment_fields"][stage]["exe"] == {FIELD_NOT_ATTEMPTED: 1}
    em = d["emitted_observations"]
    assert em["create"]["unavailable"] == 1 and em["exit"]["unavailable"] == 1
    assert em["create"]["historical"] == 0 and em["exit"]["historical"] == 0
    assert d["enrichment_failed"] == {"fork:vanished": 1, "exec:vanished": 1, "exit:vanished": 1}   # legacy intact


def test_failed_exec_retrieval_then_emission_with_historical_metadata(proc):
    """The exec attempt fails, yet the emitted creation carries the fork-time identity (historical). Phase 3D.4C
    corrected D4 (this test previously asserted the exit carried the pre-exec name 'bash' as complete metadata): the
    exit now carries identity only, the fork snapshot only as explicitly historical previous_image."""
    c = collector(proc)
    make_proc(proc, 403, 100, "bash", 720, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 403, 10))
    shutil.rmtree(proc / "403")
    c.ingest(pc.encode_exec(403, 11) + pc.encode_exit(403, 12))
    obs = c.poll()
    d = diag(c)
    assert d["enrichment_attempts"]["exec"] == {"total": 1, "complete": 0, "partial": 0, "unavailable": 1}
    em = d["emitted_observations"]
    assert em["create"] == {"total": 1, "complete": 0, "partial": 1, "unavailable": 0, "historical": 1}
    assert obs[0].data["enrichment"] == "exec_unavailable" and obs[0].data["starttime"] == 720
    assert em["exit"] == {"total": 1, "complete": 0, "partial": 1, "unavailable": 0, "historical": 1}
    assert obs[1].data["name"] is None and obs[1].data["exe"] is None             # D4 corrected: no stale image
    assert obs[1].data["previous_image"] == {"name": "bash", "exe": "/usr/bin/bash", "cmdline": "bash -x",
                                             "observed_at": "fork"}
    assert d["lifecycle"]["exit_image_unknown"] == 1


def test_fork_only_emission_is_historical(proc):
    c = collector(proc)
    make_proc(proc, 404, 100, "bash", 730, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 404, 10) + pc.encode_exit(404, 20))
    c.poll()
    em = diag(c)["emitted_observations"]
    assert em["create"]["historical"] == 1 and em["create"]["complete"] == 1


def test_exit_metadata_from_exit_attempt_is_current(proc):
    c = collector(proc)
    make_proc(proc, 405, 100, "z", 740, state="Z", exe=None, cmdline=b"")
    c.ingest(pc.encode_exit(405, 30))                                               # untracked: read at exit
    c.poll()
    d = diag(c)
    assert d["enrichment_attempts"]["exit"]["partial"] == 1
    assert d["emitted_observations"]["exit"] == {"total": 1, "complete": 0, "partial": 1, "unavailable": 0,
                                                 "historical": 0}


def test_exec_transition_counted_separately(proc):
    c = collector(proc)
    make_proc(proc, 406, 100, "bash", 750, exe="/usr/bin/bash")
    c.ingest(pc.encode_fork(100, 406, 10) + pc.encode_exec(406, 11))
    c.poll()
    make_proc(proc, 406, 100, "python3", 750, exe="/usr/bin/python3")
    c.ingest(pc.encode_exec(406, 20))
    c.poll()
    em = diag(c)["emitted_observations"]
    assert em["exec_transition"]["total"] == 1 and em["exec_transition"]["complete"] == 1
    assert em["create"]["total"] == 1


def test_suppressed_observation_not_counted_as_emitted(proc):
    reg = ProcessIdentityRegistry()
    assert reg.claim("create", 407, 760, source="process")                          # poller already emitted it
    c = collector(proc, registry=reg)
    make_proc(proc, 407, 100, "x", 760, exe="/bin/x")
    c.ingest(pc.encode_fork(100, 407, 10) + pc.encode_exec(407, 11))
    assert c.poll() == []
    d = diag(c)
    assert d["duplicates_suppressed"] == 1 and d["emitted_observations"]["create"]["total"] == 0
    assert d["enrichment_attempts"]["exec"]["complete"] == 1                         # the attempt itself is counted
    assert d["emitted"] == {}


def test_counters_are_bounded_and_low_cardinality(proc):
    c = collector(proc)
    for pid in range(500, 560):
        c.ingest(pc.encode_fork(100, pid, 10) + pc.encode_exec(pid, 11) + pc.encode_exit(pid, 12))
    c.poll()
    d = diag(c)
    assert set(d["enrichment_fields"]) == {"fork", "exec", "exit"}
    for stage in d["enrichment_fields"].values():
        assert set(stage) == set(METADATA_FIELDS)
        for outcomes in stage.values():
            assert set(outcomes) <= set(process_mod.FIELD_OUTCOMES)                # no pid / path / message keys


def test_diagnostic_snapshot_isolation(proc):
    c = collector(proc)
    c.ingest(pc.encode_fork(100, 600, 10))
    d = diag(c)
    d["enrichment_attempts"]["fork"]["total"] = 999
    d["enrichment_fields"]["fork"]["starttime"]["vanished"] = 999
    d["emitted_observations"]["create"]["total"] = 999
    d2 = diag(c)
    assert d2["enrichment_attempts"]["fork"]["total"] == 1
    assert d2["enrichment_fields"]["fork"]["starttime"] == {FIELD_VANISHED: 1}
    assert d2["emitted_observations"]["create"]["total"] == 0


def test_backward_compatible_diagnostics_and_observation_keys(proc):
    c = collector(proc)
    make_proc(proc, 601, 100, "curl", 770, exe="/usr/bin/curl")
    c.ingest(pc.encode_fork(100, 601, 10) + pc.encode_exec(601, 11))
    (o,) = c.poll()
    d = diag(c)
    legacy = {"source", "namespace_compatible", "namespace_reason", "connected", "rcvbuf", "events_received", "fork",
              "exec", "exit", "threads_ignored", "decode_problems", "enrichment_ok", "enrichment_failed", "emitted",
              "duplicates_suppressed", "duplicate_kernel_events", "late_fork_after_exit", "stale_track_replaced",
              "loss_events", "queue_dropped", "reconnect_attempts", "reconnects", "reconciliations",
              "listener_errors", "tracked", "last_error"}
    assert legacy <= set(d) and d["enrichment_ok"] == 2 and d["emitted"] == {"proc.exec": 1}
    # Additive evidence fields must never include diagnostic counters.
    assert set(o.data) == {"pid", "ppid", "name", "starttime", "start_time", "ruid", "euid", "rgid", "egid", "cmdline",
                           "exe", "state", "self", "source", "enrichment", "kernel_timestamp_ns", "identity",
                           "parent_name", "parent_starttime", "metadata_availability"}
    assert type(o.data["parent_starttime"]) is int
    assert o.data["metadata_availability"] == "complete"


def test_observation_availability_contract():
    assert observation_availability(None, None, None) == "unavailable"
    assert observation_availability(None, None, 123) == "partial"                    # identity only
