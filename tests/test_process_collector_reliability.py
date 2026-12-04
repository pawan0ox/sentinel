"""Phase 3A: ProcessCollector correctness under zombies, unreadable/disappearing /proc entries, malformed procfs
data, PID reuse and parent-child identity.

Mocked procfs trees (tmp_path) give deterministic coverage; the real-process tests use the host kernel and are
Linux-only. Every test asserts on the emitted observations and their contents.
"""
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from sentinel.collectors import ProcessCollector
from sentinel.collectors.process import (OK, UNREADABLE, VANISHED, MalformedProcData, parse_stat,
                                         parse_status_ids)
from sentinel.normalize import Normalizer
from sentinel.schema import EventType

from .conftest import linux_only


def make_proc(root: Path, pid: int, ppid: int, comm: str, uid=1000, euid=None, start=100, state="S",
              exe: str | None = None):
    d = root / str(pid)
    d.mkdir(parents=True, exist_ok=True)
    euid = uid if euid is None else euid
    fields = [state, str(ppid)] + ["0"] * 17 + [str(start)] + ["0"] * 10
    (d / "stat").write_text(f"{pid} ({comm}) " + " ".join(fields))
    (d / "status").write_text(f"Name:\t{comm}\nUid:\t{uid}\t{euid}\t{euid}\t{euid}\nGid:\t{uid}\t{uid}\t{uid}\t{uid}\n")
    (d / "cmdline").write_bytes(b"" if state == "Z" else comm.encode() + b"\x00--flag\x00")
    link = d / "exe"
    if link.is_symlink():
        link.unlink()
    if exe is not None:
        os.symlink(exe, link)
    return d


@pytest.fixture
def proc(tmp_path):
    root = tmp_path / "proc"
    root.mkdir()
    (root / "stat").write_text("cpu 0 0\nbtime 1700000000\n")
    make_proc(root, 1, 0, "init", uid=0, start=1, exe="/sbin/init")
    make_proc(root, 100, 1, "bash", start=50, exe="/usr/bin/bash")
    return root


def started(root):
    c = ProcessCollector(root)
    c.start()
    assert {o.kind for o in c.poll()} == {"proc.baseline"}
    return c


def kinds(obs):
    return [(o.kind, o.data["pid"]) for o in obs]


# ------------------------------------------------------------------------------------- 1-2 creation / termination
def test_normal_creation_event_contents(proc):
    c = started(proc)
    make_proc(proc, 200, 100, "python3", start=500, exe="/usr/bin/python3")
    obs = c.poll()
    assert kinds(obs) == [("proc.exec", 200)]
    d = obs[0].data
    assert (d["ppid"], d["parent_name"], d["starttime"], d["exe"], d["cmdline"], d["state"]) == \
        (100, "bash", 500, "/usr/bin/python3", "python3 --flag", "S")
    assert "exec_transition" not in d
    ev = Normalizer().translate(obs[0])
    assert ev.event_type is EventType.PROCESS_CREATED


def test_normal_termination_emitted_once(proc):
    c = started(proc)
    make_proc(proc, 200, 100, "python3", start=500, exe="/usr/bin/python3")
    c.poll()
    shutil.rmtree(proc / "200")
    obs = c.poll()
    assert kinds(obs) == [("proc.exit", 200)] and obs[0].data["exe"] == "/usr/bin/python3"
    assert c.poll() == []


# ------------------------------------------------------------------------------------- 3-4 zombies
def test_zombie_detected_and_no_false_creation(proc):
    """The Phase 2 defect: a process becoming a zombie (exe unreadable, cmdline empty) produced an
    exec-transition proc.exec. Now: no event while zombie, one proc.exit when reaped."""
    c = started(proc)
    make_proc(proc, 200, 100, "worker", start=500, exe="/usr/bin/worker")
    assert kinds(c.poll()) == [("proc.exec", 200)]
    make_proc(proc, 200, 100, "worker", start=500, state="Z", exe=None)  # exits, not yet reaped
    assert c.poll() == []
    assert c.poll() == []  # still a zombie on the next cycle: still nothing
    shutil.rmtree(proc / "200")  # reaped
    obs = c.poll()
    assert kinds(obs) == [("proc.exit", 200)]
    assert obs[0].data["state"] == "Z" and obs[0].data["exe"] == "/usr/bin/worker"  # last known path kept


def test_zombie_transition_between_cycles_with_comm_unchanged_and_exe_gone(proc):
    c = started(proc)
    make_proc(proc, 100, 1, "bash", start=50, state="Z", exe=None)  # baseline process becomes a zombie
    obs = c.poll()
    assert [o for o in obs if o.kind == "proc.exec"] == []
    assert obs == []


def test_process_first_seen_as_zombie_is_a_genuine_creation(proc):
    """A process that ran and exited (unreaped) between polls really existed: reported once, not dropped."""
    c = started(proc)
    make_proc(proc, 300, 100, "quick", start=600, state="Z", exe=None)
    obs = c.poll()
    assert kinds(obs) == [("proc.exec", 300)] and obs[0].data["state"] == "Z" and obs[0].data["exe"] is None
    assert c.poll() == []


def test_zombie_with_comm_change_is_not_an_exec(proc):
    c = started(proc)
    make_proc(proc, 100, 1, "bash-defunct", start=50, state="Z", exe=None)
    assert c.poll() == []


# ------------------------------------------------------------------------------------- 5 unreadable exe
def test_unreadable_exe_is_not_an_exec_and_process_is_kept(proc):
    c = started(proc)
    make_proc(proc, 100, 1, "bash", start=50, exe=None)  # exe link unreadable (EACCES/ENOENT), process alive
    assert c.poll() == []
    make_proc(proc, 100, 1, "bash", start=50, exe="/usr/bin/bash")  # readable again
    assert c.poll() == []


def test_new_process_with_unreadable_exe_is_reported(proc):
    c = started(proc)
    make_proc(proc, 400, 1, "sshd", uid=0, start=700, exe=None)  # other user's process: exe EACCES
    obs = c.poll()
    assert kinds(obs) == [("proc.exec", 400)] and obs[0].data["exe"] is None


def test_genuine_exec_with_readable_paths_still_detected(proc):
    c = started(proc)
    make_proc(proc, 100, 1, "bash", start=50, exe="/usr/bin/curl")  # same comm, different readable exe
    obs = c.poll()
    assert kinds(obs) == [("proc.exec", 100)] and obs[0].data["exec_transition"] is True
    make_proc(proc, 100, 1, "curl", start=50, exe="/usr/bin/curl")  # comm change => exec
    obs = c.poll()
    assert obs[0].data["exec_transition"] and obs[0].data["previous_name"] == "bash"


def test_exec_detected_by_comm_change_even_if_exe_unreadable(proc):
    c = started(proc)
    make_proc(proc, 100, 1, "passwd", start=50, exe=None)  # execve of an unreadable setuid binary
    obs = c.poll()
    assert kinds(obs) == [("proc.exec", 100)] and obs[0].data["previous_name"] == "bash"


# ------------------------------------------------------------------------------------- 6 permission denied
@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root ignores file permissions")
@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="POSIX permissions")
def test_permission_denied_does_not_fabricate_exit_or_creation(proc):
    c = started(proc)
    (proc / "100" / "status").chmod(0)
    try:
        assert c.poll() == []
        assert c.last_unreadable == {100: "permission_denied"} and c.read_failures["permission_denied"] == 1
        assert c.inspect(100)[0] == UNREADABLE
    finally:
        (proc / "100" / "status").chmod(0o644)
    assert c.poll() == []  # readable again: same process, nothing new


def test_permission_denied_on_unknown_pid_is_not_reported_until_readable(proc, monkeypatch):
    c = started(proc)
    make_proc(proc, 500, 100, "hidden", start=800, exe="/usr/bin/hidden")
    # Phase 3D.4B: reads go through the descriptor-relative ProcessCollector._read_at (was Path.read_text)
    real = ProcessCollector._read_at

    def deny(pid, dfd, name):
        if pid == 500:
            raise PermissionError(13, "Permission denied")
        return real(pid, dfd, name)
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(deny))
    assert c.poll() == []
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(real))
    assert kinds(c.poll()) == [("proc.exec", 500)]  # exactly once, when first readable


# ------------------------------------------------------------------------------------- 7 disappearing
def test_process_disappearing_during_inspection_is_a_single_exit(proc, monkeypatch):
    c = started(proc)
    make_proc(proc, 200, 100, "python3", start=500, exe="/usr/bin/python3")
    c.poll()
    real = ProcessCollector._read_at                     # Phase 3D.4B interception point (was Path.read_text)

    def vanish_after_stat(pid, dfd, name):
        data = real(pid, dfd, name)
        if name == "stat" and pid == 200:
            shutil.rmtree(proc / "200")  # process exits and is reaped between the stat and later reads
        return data
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(vanish_after_stat))
    obs = c.poll()
    assert kinds(obs) == [("proc.exit", 200)]
    assert c.last_unreadable == {}
    monkeypatch.setattr(ProcessCollector, "_read_at", staticmethod(real))
    assert c.poll() == []


def test_exe_vanishing_with_directory_is_classified_vanished(proc, monkeypatch):
    c = ProcessCollector(proc)
    make_proc(proc, 200, 100, "python3", start=500, exe="/usr/bin/python3")
    real = ProcessCollector._readlink_at                 # Phase 3D.4B interception point (was os.readlink(path))

    def gone(pid, dfd, name):
        if pid == 200 and name == "exe":
            shutil.rmtree(proc / "200")
            raise FileNotFoundError(2, "No such file or directory")
        return real(pid, dfd, name)
    monkeypatch.setattr(ProcessCollector, "_readlink_at", staticmethod(gone))
    assert c.inspect(200) == (VANISHED, None, "vanished")


# ------------------------------------------------------------------------------------- 8 malformed stat
@pytest.mark.parametrize("text", [
    "",                                                    # empty (read raced with exit)
    "200 (python3",                                        # truncated before ')'
    "200 (python3) S 100",                                 # truncated field list
    "200 (python3) Q 100 " + " ".join(["0"] * 17) + " 500",  # unknown state
    "200 (python3) S x " + " ".join(["0"] * 17) + " 500",    # non-numeric ppid
    "200 (python3) S 100 " + " ".join(["0"] * 17) + " -5",   # negative starttime
])
def test_malformed_stat_rejected(text):
    with pytest.raises(MalformedProcData):
        parse_stat(text)


def test_malformed_status_rejected():
    for text in ("Name:\tx\n", "Uid:\t1000\nGid:\t1\t1\n", "Uid:\tabc\t1\nGid:\t1\t1\n"):
        with pytest.raises(MalformedProcData):
            parse_status_ids(text)


def test_malformed_stat_of_known_process_does_not_fabricate_events(proc):
    c = started(proc)
    good = (proc / "100" / "stat").read_text()
    (proc / "100" / "stat").write_text(good[:20])
    assert c.poll() == []
    assert c.last_unreadable == {100: "malformed"}
    (proc / "100" / "stat").write_text(good)
    assert c.poll() == []


def test_stat_parsing_keeps_spaces_and_parentheses_in_comm():
    assert parse_stat("42 (a) b (c)) Z 7 " + " ".join(["0"] * 17) + " 999 0") == ("a) b (c)", "Z", 7, 999)


# ------------------------------------------------------------------------------------- 9 PID reuse
def test_pid_reuse_with_different_start_time_is_exit_plus_new_process(proc):
    c = started(proc)
    make_proc(proc, 200, 100, "old", start=500, exe="/usr/bin/old")
    c.poll()
    make_proc(proc, 200, 100, "new", start=900, exe="/usr/bin/new")  # old exited, PID reused
    obs = c.poll()
    assert sorted(kinds(obs)) == [("proc.exec", 200), ("proc.exit", 200)]
    ex = next(o for o in obs if o.kind == "proc.exec").data
    xt = next(o for o in obs if o.kind == "proc.exit").data
    assert (ex["starttime"], ex["name"], ex["exe"]) == (900, "new", "/usr/bin/new") and "exec_transition" not in ex
    assert (xt["starttime"], xt["name"]) == (500, "old")


def test_pid_reuse_never_inherits_previous_exe(proc):
    c = started(proc)
    make_proc(proc, 100, 1, "bash", start=999, exe=None)  # different process, unreadable exe
    obs = c.poll()
    ex = next(o for o in obs if o.kind == "proc.exec").data
    assert ex["exe"] is None and ex["starttime"] == 999


# ------------------------------------------------------------------------------------- 10 parent-child identity
def test_parent_attributed_when_valid(proc):
    c = started(proc)
    make_proc(proc, 200, 100, "child", start=500, exe="/bin/child")
    assert c.poll()[0].data["parent_name"] == "bash"


def test_reused_parent_pid_not_linked_to_older_child(proc):
    """Child (start 500) was forked by bash (PID 100, start 50), which then exited; PID 100 was reused by a
    root process started at 900. The newer process cannot be the parent: the child is attributed to the
    previous holder of the PID (bash), and no false root-parent relationship is created."""
    c = started(proc)
    shutil.rmtree(proc / "100")
    make_proc(proc, 100, 1, "rootd", uid=0, start=900, exe="/usr/sbin/rootd")
    make_proc(proc, 200, 100, "child", start=500, exe="/bin/x")
    obs = c.poll()
    child = next(o for o in obs if o.kind == "proc.exec" and o.data["pid"] == 200)
    assert child.data["parent_name"] == "bash"


def test_parent_started_after_child_is_rejected_when_no_valid_candidate():
    from sentinel.collectors.process import ProcInfo
    child = ProcInfo(200, 100, "child", 500, 0, 0, 0, 0, "", None, "S")
    newer = ProcInfo(100, 1, "rootd", 900, 1000, 1000, 1000, 1000, "", None, "S")
    older = ProcInfo(100, 1, "bash", 50, 1000, 1000, 1000, 1000, "", None, "S")
    assert ProcessCollector._parent_of(child, {100: newer}) is None
    assert ProcessCollector._parent_of(child, {100: newer}, {100: older}) is older
    equal = ProcInfo(100, 1, "same-tick", 500, 0, 0, 0, 0, "", None, "S")
    assert ProcessCollector._parent_of(child, {100: equal}) is equal  # same clock tick: allowed


def test_no_elevation_inferred_from_reused_parent_pid(proc):
    """Root child whose only ppid candidate started later (a reused PID) gets no parent and no
    priv.elevated_child inferred from an unrelated process."""
    c = ProcessCollector(proc)
    shutil.rmtree(proc / "100")
    c.start()
    c.poll()
    make_proc(proc, 100, 1, "userd", uid=1000, start=900, exe="/usr/bin/userd")
    make_proc(proc, 200, 100, "rootchild", uid=0, start=500, exe="/bin/x")  # was not yet readable at baseline
    obs = c.poll()
    child = next(o for o in obs if o.kind == "proc.exec" and o.data["pid"] == 200)
    assert child.data["parent_name"] is None
    assert not any(o.kind == "priv.elevated_child" for o in obs)


def test_parent_that_exited_in_same_interval_still_attributed(proc):
    c = started(proc)
    shutil.rmtree(proc / "100")  # bash exits; its child (forked earlier) is now visible
    make_proc(proc, 200, 100, "child", start=500, exe="/bin/child")
    obs = c.poll()
    assert next(o for o in obs if o.kind == "proc.exec").data["parent_name"] == "bash"


def test_elevated_child_requires_valid_parent(proc):
    c = started(proc)
    make_proc(proc, 300, 100, "sudo", uid=1000, euid=0, start=600, exe="/usr/bin/sudo")
    assert [o.kind for o in c.poll()] == ["proc.exec", "priv.elevated_child"]


# ------------------------------------------------------------------------------------- 11 repeated polling
def test_repeated_polling_produces_no_duplicates(proc):
    c = started(proc)
    make_proc(proc, 200, 100, "python3", start=500, exe="/usr/bin/python3")
    assert kinds(c.poll()) == [("proc.exec", 200)]
    for _ in range(5):
        assert c.poll() == []


# ------------------------------------------------------------------------------------- 12 transient recovery
def test_recovery_after_transient_failures_over_several_cycles(proc):
    c = started(proc)
    stat = (proc / "100" / "stat").read_text()
    for _ in range(3):
        (proc / "100" / "stat").write_text("")  # unreadable for several cycles
        assert c.poll() == []
    (proc / "100" / "stat").write_text(stat)
    assert c.poll() == []
    assert c.read_failures == {"malformed": 3}
    shutil.rmtree(proc / "100")  # then a genuine exit
    assert kinds(c.poll()) == [("proc.exit", 100)]


def test_unexpected_error_is_not_swallowed(proc, monkeypatch):
    c = ProcessCollector(proc)

    def bug(text):
        raise KeyError("programming error")
    monkeypatch.setattr("sentinel.collectors.process.parse_stat", bug)
    with pytest.raises(KeyError):
        c.inspect(100)


def test_read_proc_backward_compatible(proc):
    c = ProcessCollector(proc)
    assert c.read_proc(100).name == "bash" and c.read_proc(4242) is None
    assert c.inspect(100)[0] == OK


# ------------------------------------------------------------------------------------- real processes (Linux)
@linux_only
def test_real_zombie_produces_no_false_creation_and_single_exit():
    c = ProcessCollector(emit_baseline=False)
    c.start()
    c.poll()
    p = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(0.3)"])
    time.sleep(0.15)
    first = [o for o in c.poll() if o.data["pid"] == p.pid]
    assert [o.kind for o in first] == ["proc.exec"]
    deadline = time.time() + 5
    while time.time() < deadline:  # wait until it is a zombie (exited, not reaped: no wait() yet)
        if Path(f"/proc/{p.pid}/stat").read_text().rsplit(")", 1)[1].split()[0] == "Z":
            break
        time.sleep(0.02)
    zombie_obs = [o for o in c.poll() if o.data["pid"] == p.pid]
    assert zombie_obs == [], [(o.kind, o.data) for o in zombie_obs]
    p.wait()  # reap
    exit_obs = [o for o in c.poll() if o.data["pid"] == p.pid]
    assert [o.kind for o in exit_obs] == ["proc.exit"] and exit_obs[0].data["state"] == "Z"
    assert exit_obs[0].data["exe"]  # last known executable path kept


@linux_only
def test_real_many_zombies_zero_false_creations():
    c = ProcessCollector(emit_baseline=False)
    c.start()
    c.poll()
    procs = [subprocess.Popen(["sleep", "0.2"]) for _ in range(20)]
    time.sleep(0.05)
    seen = c.poll()
    pids = {p.pid for p in procs}
    time.sleep(0.6)  # all exited, none reaped
    transitions = [o for o in c.poll() if o.data["pid"] in pids and o.kind == "proc.exec"
                   and o.data.get("exec_transition")]
    for p in procs:
        p.wait()
    exits = [o for o in c.poll() if o.data["pid"] in pids]
    assert transitions == []
    assert {o.data["pid"] for o in exits if o.kind == "proc.exit"} == {o.data["pid"] for o in seen if o.data["pid"] in pids}
