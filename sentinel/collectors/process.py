"""Process Collector (procfs polling).

Interface: ``/proc/<pid>/{stat,status,cmdline,exe}``. Each poll takes a
snapshot and diffs it against the previous one. Processes are keyed by
``(pid, starttime)`` so PID reuse is not mistaken for the same process.

Also produces privilege observations, because credential changes are only
visible through the process table:

* ``priv.cred_change``   - same process, real/effective UID changed (setuid()).
* ``priv.elevated_child`` - new process runs with euid 0 while its parent did not.
* ``priv.setuid_exec``   - new process whose effective UID differs from its real UID.

Robustness (Phase 3A):

* Each ``/proc/<pid>`` read is classified as OK, VANISHED (ENOENT/ESRCH: the process
  is gone - a genuine termination if it was known) or UNREADABLE (permission denied,
  another OSError, malformed/incomplete stat or status). A known process whose entry
  is unreadable is carried forward unchanged, so a transient failure never fabricates
  a ``proc.exit`` + ``proc.exec`` pair; an unreadable unknown PID is not reported
  until it can be read.
* An unreadable or vanished ``exe`` link (zombies, kernel threads, EACCES on other
  users' processes) keeps the last known path and is never treated as an execve.
  Polling infers an exec transition from two *readable* and different ``exe``
  paths, or from a changed process name accompanied by a changed, non-empty
  command line. A name-only change with an unchanged/empty command line is not
  sufficient: Linux tasks, including kernel workers, can rename themselves.
* Zombies (stat state ``Z``) stay in the table until reaped; ``proc.exit`` is emitted
  once, when the entry disappears.
* A parent is attributed only if it started no later than the child, so a reused
  parent PID is not linked to an unrelated child.

Known limitation (documented): polling misses processes that start and exit
between polls. A netlink proc-connector or eBPF ``sched_process_exec`` source
is the planned replacement and would emit the same observation kinds.
"""
from __future__ import annotations

import errno
import os
from dataclasses import dataclass, replace
from typing import Callable
from datetime import datetime, timezone
from pathlib import Path

from .base import Collector, RawObservation

VALID_STATES = frozenset("RSDZTtXxKWPI")
OK, VANISHED, UNREADABLE = "ok", "vanished", "unreadable"
REJECTED = "rejected"   # reason: the caller's accept() check rejected the instance after stat (no further reads)
_GONE_ERRNOS = frozenset({errno.ENOENT, errno.ESRCH})

# Phase 3D.4A field-level diagnostics (see ProcessCollector.inspect_fields). "credentials" covers ruid/euid/rgid/egid,
# which come from one read of /proc/<pid>/status.
METADATA_FIELDS = ("name", "starttime", "ppid", "credentials", "cmdline", "exe")
# Evidence notes: the reads are not atomic. "state" comes from this attempt's earlier stat read and is NOT verified
# current state; outcomes based on it are consistent with, not proof of, the cause of a later empty/failed read.
FIELD_AVAILABLE = "available"              # read succeeded, value present (uid/ppid 0 are valid values)
FIELD_EMPTY = "empty"                      # cmdline read succeeded and returned empty while the earlier stat state was
                                           # not Z: consistent with a legitimately empty argv (kernel thread, cleared
                                           # argv); the process may also have exited after the stat read
FIELD_EXITED = "unavailable_exited"        # empty cmdline / ENOENT on exe while the earlier stat state was Z (zombie):
                                           # consistent with exited-process metadata being gone; an inference
FIELD_VANISHED = "vanished"                # stat/status: ENOENT/ESRCH; cmdline/exe: ENOENT/ESRCH AND the /proc/<pid>
                                           # directory no longer exists
FIELD_PERMISSION_DENIED = "permission_denied"   # EACCES/EPERM on this field's read
FIELD_MALFORMED = "malformed"              # read succeeded but content unparseable / undecodable
FIELD_IO_ERROR = "io_error"                # any other OSError on this field's read
FIELD_UNCLASSIFIED = "unclassified"        # read failed, evidence does not identify why (e.g. exe ENOENT, directory
                                           # present, earlier state not Z: kernel thread or a race)
FIELD_DISCARDED = "discarded"              # read and parsed OK, but dropped because a later required read failed
FIELD_NOT_ATTEMPTED = "not_attempted"      # never read: an earlier required read failed, or (Phase 3D.4D) the
                                           # caller rejected the instance after stat. NOT a read failure
FIELD_OUTCOMES = (FIELD_AVAILABLE, FIELD_EMPTY, FIELD_EXITED, FIELD_VANISHED, FIELD_PERMISSION_DENIED, FIELD_MALFORMED,
                  FIELD_IO_ERROR, FIELD_UNCLASSIFIED, FIELD_DISCARDED, FIELD_NOT_ATTEMPTED)
FIELD_PRESENT = frozenset({FIELD_AVAILABLE, FIELD_EMPTY})

# Phase 3D.4B identity classification of one inspection (exactly one per attempt)
IDENTITY_UNVERIFIED = "unverified"   # no expected starttime supplied; identity = whatever the bound read observed
IDENTITY_MATCH = "match"             # observed starttime == expected starttime
IDENTITY_MISMATCH = "mismatch"       # observed starttime != expected: the PID belongs to another process instance
IDENTITY_UNAVAILABLE = "unavailable"  # no starttime could be read (vanished / unreadable / malformed stat)
IDENTITY_OUTCOMES = (IDENTITY_UNVERIFIED, IDENTITY_MATCH, IDENTITY_MISMATCH, IDENTITY_UNAVAILABLE)


class MalformedProcData(ValueError):
    """procfs content without the expected structure (truncated or corrupted)."""


@dataclass(frozen=True)
class ProcInfo:
    pid: int
    ppid: int
    name: str
    starttime: int          # clock ticks since boot (stat field 22)
    ruid: int
    euid: int
    rgid: int
    egid: int
    cmdline: str
    exe: str | None
    state: str

    @property
    def key(self) -> tuple[int, int]:
        return (self.pid, self.starttime)


@dataclass(frozen=True)
class InspectResult:
    """Result of one identity-bound inspection (Phase 3D.4B).

    ``starttime`` / ``ppid`` / ``state`` come from the stat read through the bound /proc/<pid> directory and are
    returned even when the metadata snapshot is discarded (``info is None``) because a later read failed: they
    describe the process instance that held the PID when the directory was opened. They are NOT evidence that
    this instance is the subject of any kernel event; ``identity == "match"`` only means its starttime equals the
    expected starttime supplied by the caller (itself an earlier observation). Starttime has clock-tick granularity
    (typically 10 ms), so equality is strong but not absolute evidence of the same instance."""
    outcome: str
    info: "ProcInfo | None"
    reason: str | None
    fields: dict
    starttime: int | None
    identity: str
    ppid: int | None = None
    state: str | None = None


@dataclass(frozen=True)
class StatResult:
    """Result of a descriptor-bound stat-only inspection (Phase 3D.4E; used for parent lookup).

    outcome OK -> name/starttime/ppid/state are those of the process instance that held the PID when /proc/<pid>
    was opened; otherwise they are None and ``reason`` says why (vanished, permission_denied, malformed, os_error_*).
    Only stat is read: no exe, status (credentials) or cmdline. It describes the CURRENT holder of the PID; it does
    not establish any relationship to another process."""
    outcome: str
    reason: str | None
    name: str | None = None
    starttime: int | None = None
    ppid: int | None = None
    state: str | None = None


def parse_stat(text: str) -> tuple[str, str, int, int]:
    """Return (comm, state, ppid, starttime) from /proc/<pid>/stat content.

    comm may contain spaces and parentheses, so it is delimited by the first '(' and the
    LAST ')'. Raises MalformedProcData if the content is truncated or not well formed."""
    lpar, rpar = text.find("("), text.rfind(")")
    if lpar < 0 or rpar < lpar:
        raise MalformedProcData("stat: comm not delimited")
    comm = text[lpar + 1 : rpar]
    rest = text[rpar + 2 :].split()
    # rest[0] = state (field 3), rest[1] = ppid (field 4), starttime = field 22 -> rest[19]
    if len(rest) < 20:
        raise MalformedProcData(f"stat: {len(rest)} fields after comm, need >= 20")
    if rest[0] not in VALID_STATES:
        raise MalformedProcData(f"stat: unknown state {rest[0]!r}")
    try:
        ppid, start = int(rest[1]), int(rest[19])
    except ValueError:
        raise MalformedProcData("stat: non-numeric ppid/starttime") from None
    if ppid < 0 or start < 0:
        raise MalformedProcData("stat: negative ppid/starttime")
    return comm, rest[0], ppid, start


def parse_status_ids(text: str) -> tuple[int, int, int, int]:
    uids = gids = None
    for line in text.splitlines():
        try:
            if line.startswith("Uid:"):
                uids = [int(x) for x in line.split()[1:3]]
            elif line.startswith("Gid:"):
                gids = [int(x) for x in line.split()[1:3]]
        except ValueError:
            raise MalformedProcData(f"status: non-numeric id line {line!r}") from None
    if uids is None or gids is None or len(uids) < 2 or len(gids) < 2:
        raise MalformedProcData("status: Uid/Gid lines missing or incomplete")
    return uids[0], uids[1], gids[0], gids[1]


class ProcessCollector(Collector):
    name = "process"

    def __init__(self, proc_root: str | Path = "/proc", emit_baseline: bool = True, registry=None) -> None:
        super().__init__()
        # Phase 3C: optional ProcessIdentityRegistry shared with ProcessEventCollector; when set, lifecycle facts
        # already emitted by the event source are suppressed here (counted in dedup_suppressed)
        self.registry = registry
        self.dedup_suppressed = 0
        self.proc_root = Path(proc_root)
        self.emit_baseline = emit_baseline
        self._prev: dict[tuple[int, int], ProcInfo] | None = None
        self._self_pid = os.getpid()
        self._clk_tck = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
        self._btime = self._read_btime()
        # observability: unreadable PIDs of the latest snapshot and running failure totals
        self.last_unreadable: dict[int, str] = {}   # pid -> reason
        self.read_failures: dict[str, int] = {}     # reason -> count since construction

    def availability(self) -> tuple[bool, str]:
        if (self.proc_root / "self").exists() or any(p.name.isdigit() for p in self.proc_root.iterdir()):
            return True, f"procfs polling at {self.proc_root}"
        return False, f"{self.proc_root} is not a procfs mount"

    def _read_btime(self) -> int | None:
        try:
            for line in (self.proc_root / "stat").read_text().splitlines():
                if line.startswith("btime"):
                    return int(line.split()[1])
        except OSError:
            pass
        return None

    def start_time_iso(self, starttime: int) -> str | None:
        if self._btime is None:
            return None
        return datetime.fromtimestamp(self._btime + starttime / self._clk_tck, timezone.utc).isoformat()

    @staticmethod
    def _classify_oserror(exc: OSError) -> tuple[str, str]:
        if exc.errno in _GONE_ERRNOS:
            return VANISHED, "vanished"
        if exc.errno in (errno.EACCES, errno.EPERM):
            return UNREADABLE, "permission_denied"
        return UNREADABLE, f"os_error_{errno.errorcode.get(exc.errno, exc.errno)}"

    def inspect(self, pid: int) -> tuple[str, ProcInfo | None, str | None]:
        """Read one process: (OK, info, None), (VANISHED, None, "vanished") or
        (UNREADABLE, None, reason). Only OSError and malformed content are handled;
        anything else is a programming error and propagates."""
        return self.inspect_fields(pid)[:3]

    @staticmethod
    def _field_reason(exc: OSError) -> str:
        if exc.errno in _GONE_ERRNOS:
            return FIELD_VANISHED
        if exc.errno in (errno.EACCES, errno.EPERM):
            return FIELD_PERMISSION_DENIED
        return FIELD_IO_ERROR

    # -- descriptor-relative primitives (single interception point for tests) ---------------------------------
    @staticmethod
    def _open_dir(base: Path) -> int:
        return os.open(base, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)

    @staticmethod
    def _read_at(pid: int, dfd: int, name: str) -> bytes:
        """Read a whole file relative to the bound /proc/<pid> directory descriptor."""
        fd = os.open(name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=dfd)
        try:
            chunks = []
            while True:
                b = os.read(fd, 65536)
                if not b:
                    return b"".join(chunks)
                chunks.append(b)
        finally:
            os.close(fd)

    @staticmethod
    def _readlink_at(pid: int, dfd: int, name: str) -> str:
        return os.readlink(name, dir_fd=dfd)

    @staticmethod
    def _gone(exc: OSError, dfd: int) -> bool:
        """Whether a failed read means the instance bound to ``dfd`` is gone. Never consults the numeric
        /proc/<pid> path (a replacement process may hold it).

        ESRCH: the kernel reports the bound task gone (verified on WSL2 procfs: reads through a held descriptor fail
        with ESRCH after reap). ENOENT (e.g. a zombie's exe, or a deleted directory in synthetic trees): one
        descriptor-relative probe of ``stat``, on this failure path only; if ``stat`` is no longer reachable through
        the same descriptor the instance is gone, otherwise only the field is unavailable. Other errors (EACCES, EIO,
        ...) are not disappearance."""
        if exc.errno == errno.ESRCH:
            return True
        if exc.errno not in _GONE_ERRNOS:
            return False
        try:
            os.stat("stat", dir_fd=dfd, follow_symlinks=False)
            return False
        except OSError as probe:
            return probe.errno in _GONE_ERRNOS

    def inspect_stat(self, pid: int) -> StatResult:
        """Phase 3D.4E: open /proc/<pid> once, read only ``stat`` relative to that descriptor, close it. One directory
        open and one metadata access; no retries. The full inspection contract is unchanged."""
        base = self.proc_root / str(pid)
        try:
            dfd = self._open_dir(base)
        except OSError as exc:
            return StatResult(*self._classify_oserror(exc))
        try:
            comm, state, ppid, start = parse_stat(self._read_at(pid, dfd, "stat").decode())
        except OSError as exc:
            return StatResult(*self._classify_oserror(exc))
        except (MalformedProcData, UnicodeDecodeError):
            return StatResult(UNREADABLE, "malformed")
        finally:
            os.close(dfd)
        return StatResult(OK, None, comm, start, ppid, state)

    def inspect_fields(self, pid: int) -> tuple[str, ProcInfo | None, str | None, dict[str, str]]:
        """``inspect()`` plus the outcome of every metadata field (Phase 3D.4A diagnostics); see
        ``inspect_identity()`` for the read sequence (no read is added for diagnostics)."""
        r = self.inspect_identity(pid)
        return r.outcome, r.info, r.reason, r.fields

    def inspect_identity(self, pid: int, expected_starttime: int | None = None,
                         accept: "Callable[[int, int, str], bool] | None" = None) -> InspectResult:
        """Identity-bound inspection (Phase 3D.4B).

        /proc/<pid> is opened ONCE and every read is made relative to that descriptor, in the order
        stat -> exe -> status -> cmdline. A procfs directory descriptor stays bound to the process instance it was
        opened for: once that instance is reaped, reads through it fail (ESRCH) instead of returning data of a
        process that later received the same PID. Established: the fields of one result were read from ONE process
        instance. ``stat`` (identity) is read first, the volatile ``exe`` link immediately after.

        NOT established: (1) that the instance is the subject of any kernel event (the caller must decide; see
        ProcessEventCollector) — ``identity == "match"`` only means its starttime equals ``expected_starttime``;
        (2) image consistency: an execve during the reads keeps pid and starttime, so name/exe/cmdline/credentials
        may straddle an exec; (3) atomicity: the fields are a sequence of reads; (4) liveness: the process may exit
        between or after successful reads — a successful result does not mean it is still alive, and an exit only
        produces ``vanished`` if it makes a later read fail. ``expected_starttime`` only classifies the result; it
        never changes which data is returned. A held descriptor does not keep the process alive.

        ``accept(starttime, ppid, state)`` (Phase 3D.4D, optional): called after the stat read; if it returns False
        the remaining reads (exe, status, cmdline) are skipped because the caller will discard the metadata anyway.
        The result then has outcome UNREADABLE, reason "rejected", ``info`` None, the stat identity (starttime, ppid,
        state) set, stat fields ``discarded`` and the skipped fields ``not_attempted``. Without ``accept`` the full
        read sequence is unchanged."""
        base = self.proc_root / str(pid)
        f = dict.fromkeys(METADATA_FIELDS, FIELD_NOT_ATTEMPTED)
        stat_fields = ("name", "starttime", "ppid")
        try:
            dfd = self._open_dir(base)
        except OSError as exc:
            outcome, reason = self._classify_oserror(exc)
            f.update(dict.fromkeys(stat_fields, self._field_reason(exc)))
            return InspectResult(outcome, None, reason, f, None, IDENTITY_UNAVAILABLE)
        try:
            return self._inspect_bound(pid, dfd, expected_starttime, f, accept)
        finally:
            os.close(dfd)

    def _inspect_bound(self, pid: int, dfd: int, expected: int | None, f: dict, accept=None) -> InspectResult:
        stat_fields = ("name", "starttime", "ppid")
        try:
            comm, state, ppid, start = parse_stat(self._read_at(pid, dfd, "stat").decode())
        except OSError as exc:
            outcome, reason = self._classify_oserror(exc)
            f.update(dict.fromkeys(stat_fields, self._field_reason(exc)))
            return InspectResult(outcome, None, reason, f, None, IDENTITY_UNAVAILABLE)
        except (MalformedProcData, UnicodeDecodeError):
            f.update(dict.fromkeys(stat_fields, FIELD_MALFORMED))
            return InspectResult(UNREADABLE, None, "malformed", f, None, IDENTITY_UNAVAILABLE)
        identity = IDENTITY_UNVERIFIED if expected is None else (
            IDENTITY_MATCH if start == expected else IDENTITY_MISMATCH)
        f.update(dict.fromkeys(stat_fields, FIELD_AVAILABLE))
        if accept is not None and not accept(start, ppid, state):
            f.update(dict.fromkeys(stat_fields, FIELD_DISCARDED))       # exe/status/cmdline stay not_attempted
            return InspectResult(UNREADABLE, None, REJECTED, f, start, identity, ppid, state)

        def discard_read() -> None:
            for k, v in f.items():
                if v == FIELD_AVAILABLE or v == FIELD_EMPTY:
                    f[k] = FIELD_DISCARDED

        # exe: the most volatile field (unreadable once the process exits), read right after identity
        try:
            exe: str | None = self._readlink_at(pid, dfd, "exe")
            f["exe"] = FIELD_AVAILABLE
        except OSError as exc:
            if self._gone(exc, dfd):
                discard_read()
                f["exe"] = FIELD_VANISHED
                return InspectResult(VANISHED, None, "vanished", f, start, identity, ppid, state)
            exe = None
            if exc.errno in _GONE_ERRNOS:
                # ENOENT, instance still present: a zombie (earlier stat state Z) or e.g. a kernel thread. Neither is
                # a reason to drop or re-create the process.
                f["exe"] = FIELD_EXITED if state == "Z" else FIELD_UNCLASSIFIED
            else:
                f["exe"] = self._field_reason(exc)          # EACCES: another user's process without CAP_SYS_PTRACE
        try:
            ruid, euid, rgid, egid = parse_status_ids(self._read_at(pid, dfd, "status").decode())
        except OSError as exc:
            outcome, reason = self._classify_oserror(exc)
            discard_read()
            f["credentials"] = self._field_reason(exc)
            return InspectResult(outcome, None, reason, f, start, identity, ppid, state)
        except (MalformedProcData, UnicodeDecodeError):
            discard_read()
            f["credentials"] = FIELD_MALFORMED
            return InspectResult(UNREADABLE, None, "malformed", f, start, identity, ppid, state)
        f["credentials"] = FIELD_AVAILABLE
        try:
            cmdline = self._read_at(pid, dfd, "cmdline").replace(b"\x00", b" ").decode(errors="replace").strip()
            # empty argv: consistent with legitimate (kernel thread, cleared argv) unless the earlier stat read of
            # this attempt saw a zombie (state Z), whose argument memory is gone (evidence, not proof: not atomic)
            f["cmdline"] = FIELD_AVAILABLE if cmdline else (FIELD_EXITED if state == "Z" else FIELD_EMPTY)
        except OSError as exc:
            if self._gone(exc, dfd):
                discard_read()
                f["cmdline"] = FIELD_VANISHED
                return InspectResult(VANISHED, None, "vanished", f, start, identity, ppid, state)
            cmdline = ""
            f["cmdline"] = FIELD_UNCLASSIFIED if exc.errno in _GONE_ERRNOS else self._field_reason(exc)
        info = ProcInfo(pid, ppid, comm, start, ruid, euid, rgid, egid, cmdline[:4096], exe, state)
        return InspectResult(OK, info, None, f, start, identity, ppid, state)

    def read_proc(self, pid: int) -> ProcInfo | None:
        """Backward-compatible wrapper: the ProcInfo, or None if vanished/unreadable."""
        return self.inspect(pid)[1]

    def snapshot(self) -> dict[tuple[int, int], ProcInfo]:
        """Readable processes keyed by (pid, starttime). PIDs that exist but could not be read
        are recorded in ``self.last_unreadable`` so the diff can carry them forward."""
        snap: dict[tuple[int, int], ProcInfo] = {}
        unreadable: dict[int, str] = {}
        for entry in self.proc_root.iterdir():
            if not entry.name.isdigit():
                continue
            pid = int(entry.name)
            outcome, info, reason = self.inspect(pid)
            if outcome == OK:
                snap[info.key] = info
            elif outcome == UNREADABLE:
                unreadable[pid] = reason
                self.read_failures[reason] = self.read_failures.get(reason, 0) + 1
        self.last_unreadable = unreadable
        return snap

    @staticmethod
    def _parent_of(p: ProcInfo, *tables: dict[int, ProcInfo]) -> ProcInfo | None:
        """Parent by ppid, accepted only if it started no later than the child (a process
        created after the child cannot be its parent: guards against a reused parent PID)."""
        for t in tables:
            cand = t.get(p.ppid)
            if cand is not None and cand.starttime <= p.starttime:
                return cand
        return None

    def _claim(self, kind: str, p: ProcInfo, observation: RawObservation, *extra,
               continuity_generation: int | None = None) -> bool:
        if self.registry is None or self.registry.claim(kind, p.pid, p.starttime, *extra,
                                                        continuity_generation=continuity_generation,
                                                        source=self.name, observation=observation
                                                        if self.delivery_acknowledgements else None):
            return True
        self.dedup_suppressed += 1
        return False

    def _data(self, p: ProcInfo, **extra) -> dict:
        d = {
            "pid": p.pid, "ppid": p.ppid, "name": p.name, "starttime": p.starttime,
            "start_time": self.start_time_iso(p.starttime),
            "ruid": p.ruid, "euid": p.euid, "rgid": p.rgid, "egid": p.egid,
            "cmdline": p.cmdline, "exe": p.exe, "state": p.state,
            "self": p.pid == self._self_pid,
        }
        d.update(extra)
        return d

    def _poll(self) -> list[RawObservation]:
        # The registry token belongs to this poll's observation window.  If a transport boundary is published while
        # procfs is being scanned, facts from that scan remain conservatively pre-boundary even if claimed later.
        claim_generation = self.registry.continuity_generation() if self.registry is not None else None
        cur = self.snapshot()
        out: list[RawObservation] = []
        if self._prev is None:
            self._prev = cur
            if self.emit_baseline:
                out.extend(RawObservation("proc.baseline", self._data(p)) for p in sorted(cur.values(), key=lambda p: p.pid))
            return out
        prev = self._prev
        # carry forward known processes whose /proc entry exists but could not be read this poll
        if self.last_unreadable:
            cur_pids = {k[0] for k in cur}
            for old in prev.values():
                if old.pid in self.last_unreadable and old.pid not in cur_pids:
                    cur[old.key] = old
        # an unreadable exe link (zombie, EACCES) never erases the path known for the same process
        for key, new in list(cur.items()):
            old = prev.get(key)
            if old is not None and new.exe is None and old.exe is not None:
                cur[key] = replace(new, exe=old.exe)
        by_pid = {p.pid: p for p in cur.values()}
        prev_by_pid = {p.pid: p for p in prev.values()}
        # new processes, in PID order so parents usually precede children
        for key in sorted(cur.keys() - prev.keys()):
            p = cur[key]
            parent = self._parent_of(p, by_pid, prev_by_pid)
            observation = RawObservation("proc.exec", self._data(
                p, parent_name=parent.name if parent else None, parent_starttime=parent.starttime if parent else None,
                continuity_generation=claim_generation))
            if self._claim("create", p, observation, continuity_generation=claim_generation):
                out.append(observation)
            if parent is not None and p.euid == 0 and parent.euid != 0:
                out.append(RawObservation("priv.elevated_child", self._data(
                    p, from_uid=parent.euid, to_uid=p.euid, parent_name=parent.name)))
            elif p.euid != p.ruid:
                out.append(RawObservation("priv.setuid_exec", self._data(p, from_uid=p.ruid, to_uid=p.euid)))
        # changes within the same process
        for key in cur.keys() & prev.keys():
            old, new = prev[key], cur[key]
            if (old.ruid, old.euid) != (new.ruid, new.euid):
                out.append(RawObservation("priv.cred_change", self._data(
                    new, from_uid=old.euid, to_uid=new.euid, from_ruid=old.ruid)))
            exe_changed = old.exe is not None and new.exe is not None and old.exe != new.exe
            # When exe is unavailable, require corroboration from argv as well as comm.
            # Kernel workers can change comm while retaining an empty cmdline.
            name_and_cmdline_changed = (
                old.name != new.name
                and bool(new.cmdline)
                and old.cmdline != new.cmdline
            )
            if new.state != "Z" and (exe_changed or name_and_cmdline_changed):
                # Polling infers image transitions from executable-path changes, or
                # corroborated name/argv changes when the executable path is unavailable.
                parent = self._parent_of(new, by_pid)
                observation = RawObservation("proc.exec", self._data(
                    new, exec_transition=True, previous_name=old.name, parent_name=parent.name if parent else None,
                    parent_starttime=parent.starttime if parent else None, continuity_generation=claim_generation))
                if self._claim("exec", new, observation, new.name, new.exe, continuity_generation=claim_generation):
                    out.append(observation)
        for key in sorted(prev.keys() - cur.keys()):
            observation = RawObservation("proc.exit", self._data(prev[key], continuity_generation=claim_generation))
            if self._claim("exit", prev[key], observation, continuity_generation=claim_generation):
                out.append(observation)
        self._prev = cur
        return out
