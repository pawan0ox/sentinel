"""Linux process connector (CN_PROC) protocol layer: netlink socket, subscription and strict decoding.

Wire format (one netlink datagram may hold several messages; native byte order):

    nlmsghdr (16)   len u32, type u16, flags u16, seq u32, pid u32
    cn_msg   (20)   idx u32, val u32, seq u32, ack u32, len u16, flags u16      (idx/val = CN_IDX_PROC/CN_VAL_PROC)
    proc_event (16 + body)   what u32, cpu u32, timestamp_ns u64, union body
        FORK  (16)  parent_pid, parent_tgid, child_pid, child_tgid
        EXEC  (8)   pid, tgid
        EXIT  (16 or 24)  pid, tgid, exit_code (wait status), exit_signal [, parent_pid, parent_tgid]

PIDs are those of the kernel's *initial* PID namespace. Inside a nested PID namespace (WSL2 distributions,
containers) they do not correspond to the local /proc: callers must verify compatibility before using them
(see ProcessEventCollector.namespace_self_test). Phase 3B verified that unprivileged subscription works on
6.6.87.2; older kernels may require CAP_NET_ADMIN.
"""
from __future__ import annotations

import errno
import os
import select
import socket
import struct
from dataclasses import dataclass

NETLINK_CONNECTOR = 11
CN_IDX_PROC = 1
CN_VAL_PROC = 1
NLMSG_NOOP = 1
NLMSG_DONE = 3
NLMSG_ERROR = 2
NLMSG_OVERRUN = 4   # defined by netlink; not expected from CN_PROC (counted as a decode problem, never data)
PROC_CN_MCAST_LISTEN = 1
PROC_CN_MCAST_IGNORE = 2

PROC_EVENT_NONE = 0x0
ACK_CPU_UNNUMBERED = 0xFFFFFFFF   # ev->cpu = -1 as set by cn_proc_ack() before send_msg() renumbers it
PROC_EVENT_FORK = 0x1
PROC_EVENT_EXEC = 0x2
PROC_EVENT_UID = 0x4
PROC_EVENT_GID = 0x40
PROC_EVENT_SID = 0x80
PROC_EVENT_PTRACE = 0x100
PROC_EVENT_COMM = 0x200
PROC_EVENT_NONZERO_EXIT = 0x20000000
PROC_EVENT_COREDUMP = 0x40000000
PROC_EVENT_EXIT = 0x80000000
KNOWN_IGNORED = frozenset({PROC_EVENT_UID, PROC_EVENT_GID, PROC_EVENT_SID, PROC_EVENT_PTRACE, PROC_EVENT_COMM,
                           PROC_EVENT_NONZERO_EXIT, PROC_EVENT_COREDUMP})

NLMSG_HDR = struct.Struct("=IHHII")
CN_HDR = struct.Struct("=IIIIHH")
EV_HDR = struct.Struct("=IIQ")
FORK_BODY = struct.Struct("=IIII")
EXEC_BODY = struct.Struct("=II")
EXIT_BODY = struct.Struct("=IIII")
EXIT_PARENT = struct.Struct("=II")
ACK_BODY = struct.Struct("=I")


@dataclass(frozen=True)
class ForkEvent:
    cpu: int
    timestamp_ns: int | None
    parent_pid: int
    parent_tgid: int
    child_pid: int
    child_tgid: int

    @property
    def is_thread(self) -> bool:
        return self.child_pid != self.child_tgid


@dataclass(frozen=True)
class ExecEvent:
    cpu: int
    timestamp_ns: int | None
    pid: int
    tgid: int


@dataclass(frozen=True)
class ExitEvent:
    cpu: int
    timestamp_ns: int | None
    pid: int
    tgid: int
    exit_status: int            # raw wait status (task->exit_code)
    exit_signal: int            # signal sent to the parent (usually SIGCHLD); NOT the terminating signal
    parent_pid: int | None
    parent_tgid: int | None

    @property
    def is_thread(self) -> bool:
        return self.pid != self.tgid

    @property
    def exit_code(self) -> int | None:
        return None if self.exit_status & 0x7F else (self.exit_status >> 8) & 0xFF

    @property
    def killed_by_signal(self) -> int | None:
        sig = self.exit_status & 0x7F
        return sig or None


@dataclass(frozen=True)
class AckEvent:
    err: int


ProcEvent = ForkEvent | ExecEvent | ExitEvent | AckEvent


def decode(data: bytes) -> tuple[list[ProcEvent], dict[str, int]]:
    """Decode one datagram. Returns (events, problems) where problems counts every message that was not turned
    into an event and why. Never raises on malformed input."""
    events, problems, _seqs = decode_ex(data)
    return events, problems


def decode_ex(data: bytes) -> tuple[list[ProcEvent], dict[str, int], list[tuple[int, int]]]:
    """decode() plus Phase 3D.6B sequence metadata: (cpu, cn_msg.seq) for EVERY CN_PROC proc_event message whose
    connector and event headers are intact, including types that are ignored or unknown (they consume kernel
    sequence numbers too).

    Phase 3D.6 Batch 2 correction: PROC_EVENT_NONE acknowledgements ARE included. Upstream v6.16 cn_proc_ack() sets
    msg->seq = rcvd_seq and ev->cpu = -1 but then calls send_msg(), which overwrites both with the per-CPU counter
    and smp_processor_id() — so an ACK (ours or another listener's, all are broadcast) consumes a per-CPU number;
    excluding it created false discontinuities. An ACK still carrying cpu == 0xFFFFFFFF (a kernel that does not
    renumber it) is excluded because it has no per-CPU sequence. Used only as ADVISORY evidence (SequenceTracker)."""
    seqs: list[tuple[int, int]] = []
    events: list[ProcEvent] = []
    problems: dict[str, int] = {}

    def bad(reason: str) -> None:
        problems[reason] = problems.get(reason, 0) + 1

    off = 0
    n = len(data)
    while off < n:
        if n - off < NLMSG_HDR.size:
            bad("truncated_netlink_header")
            break
        nlen, ntype, _flags, _seq, _pid = NLMSG_HDR.unpack_from(data, off)
        if nlen < NLMSG_HDR.size or nlen > n - off:
            bad("bad_netlink_length")
            break
        end = off + nlen
        nxt = off + ((nlen + 3) & ~3)
        if ntype == NLMSG_ERROR:
            bad("netlink_error_message")
        elif ntype == NLMSG_NOOP:
            bad("netlink_noop_message")
        elif ntype == NLMSG_OVERRUN:
            bad("netlink_overrun_message")
        elif nlen < NLMSG_HDR.size + CN_HDR.size + EV_HDR.size:
            bad("truncated_connector_message")
        else:
            c = off + NLMSG_HDR.size
            idx, val, cseq, _a, clen, _f = CN_HDR.unpack_from(data, c)
            p = c + CN_HDR.size
            if (idx, val) != (CN_IDX_PROC, CN_VAL_PROC):
                bad("foreign_connector_id")
            elif clen < EV_HDR.size or p + clen > end:
                bad("bad_connector_length")
            else:
                what, cpu, ts = EV_HDR.unpack_from(data, p)
                b, blen = p + EV_HDR.size, clen - EV_HDR.size
                tsv = ts if ts > 0 else None
                if not (what == PROC_EVENT_NONE and cpu == ACK_CPU_UNNUMBERED):
                    seqs.append((cpu, cseq))
                if ts == 0 and what != PROC_EVENT_NONE:
                    bad("invalid_timestamp")  # event still delivered, ordered by arrival
                if what == PROC_EVENT_FORK:
                    if blen < FORK_BODY.size:
                        bad("truncated_fork")
                    else:
                        events.append(ForkEvent(cpu, tsv, *FORK_BODY.unpack_from(data, b)))
                elif what == PROC_EVENT_EXEC:
                    if blen < EXEC_BODY.size:
                        bad("truncated_exec")
                    else:
                        events.append(ExecEvent(cpu, tsv, *EXEC_BODY.unpack_from(data, b)))
                elif what == PROC_EVENT_EXIT:
                    if blen < EXIT_BODY.size:
                        bad("truncated_exit")
                    else:
                        pid, tgid, status, sig = EXIT_BODY.unpack_from(data, b)
                        ppid = ptgid = None
                        if blen >= EXIT_BODY.size + EXIT_PARENT.size:
                            ppid, ptgid = EXIT_PARENT.unpack_from(data, b + EXIT_BODY.size)
                        events.append(ExitEvent(cpu, tsv, pid, tgid, status, sig, ppid, ptgid))
                elif what == PROC_EVENT_NONE:
                    events.append(AckEvent(ACK_BODY.unpack_from(data, b)[0] if blen >= ACK_BODY.size else 0))
                elif what in KNOWN_IGNORED:
                    bad("ignored_event_type")
                else:
                    bad("unknown_event_type")
        if nxt <= off:
            break
        off = nxt
    return events, problems, seqs


def _frame(what: int, body: bytes, ts: int, cpu: int = 0, seq: int = 0) -> bytes:
    ev = EV_HDR.pack(what, cpu, ts) + body
    cn = CN_HDR.pack(CN_IDX_PROC, CN_VAL_PROC, seq, 0, len(ev), 0) + ev
    return NLMSG_HDR.pack(NLMSG_HDR.size + len(cn), NLMSG_DONE, 0, 0, 0) + cn


def encode_fork(parent_tgid: int, child_tgid: int, ts: int, parent_pid: int | None = None,
                child_pid: int | None = None) -> bytes:
    """Synthetic message builder (tests / recorded-data replay)."""
    return _frame(PROC_EVENT_FORK, FORK_BODY.pack(parent_pid or parent_tgid, parent_tgid, child_pid or child_tgid,
                                                  child_tgid), ts)


def encode_exec(tgid: int, ts: int, pid: int | None = None) -> bytes:
    return _frame(PROC_EVENT_EXEC, EXEC_BODY.pack(pid or tgid, tgid), ts)


def encode_exit(tgid: int, ts: int, status: int = 0, ppid: int = 1, pid: int | None = None) -> bytes:
    return _frame(PROC_EVENT_EXIT, EXIT_BODY.pack(pid or tgid, tgid, status, 17) + EXIT_PARENT.pack(ppid, ppid), ts)


def encode_event(what: int, ts: int, cpu: int = 0, seq: int = 0, body: bytes | None = None) -> bytes:
    """Synthetic message with explicit cpu / connector seq (tests of sequence and filtering handling)."""
    if body is None:
        body = {PROC_EVENT_FORK: FORK_BODY.pack(1, 1, 2, 2), PROC_EVENT_EXEC: EXEC_BODY.pack(2, 2),
                PROC_EVENT_EXIT: EXIT_BODY.pack(2, 2, 0, 17) + EXIT_PARENT.pack(1, 1)}.get(what, bytes(16))
    return _frame(what, body, ts, cpu, seq)


def control_message(op: int, port: int = 0) -> bytes:
    body = ACK_BODY.pack(op)
    cn = CN_HDR.pack(CN_IDX_PROC, CN_VAL_PROC, 0, 0, len(body), 0) + body
    return NLMSG_HDR.pack(NLMSG_HDR.size + len(cn), NLMSG_DONE, 0, 0, port) + cn


RECV_BUFSIZE = 1 << 16


def read_netlink_socket_stats(path: str, inode: int | None, portid: int | None,
                              protocol: int = NETLINK_CONNECTOR) -> dict:
    """Phase 3D.6C on-demand socket evidence from /proc/net/netlink (the reader's network namespace, which is the
    socket's: the collector creates it in its own process). The row is identified by socket INODE and must also
    agree on protocol and port id; never by PID alone. Returns {"status": ...}: available | not_found | ambiguous |
    unsupported_format | permission_denied | unavailable. Counter fields are present only when available (absence
    is never reported as zero). Drops is the kernel's cumulative sk_drops for this socket."""
    if inode is None:
        return {"status": "unavailable", "reason": "socket identity unknown"}
    try:
        with open(path, encoding="ascii", errors="replace") as fh:
            lines = fh.read().splitlines()
    except PermissionError:
        return {"status": "permission_denied"}
    except OSError as exc:
        return {"status": "unavailable", "reason": f"{type(exc).__name__}: {exc}"}
    hdr = lines[0].split() if lines else []
    if any(k not in hdr for k in ("Eth", "Pid", "Rmem", "Drops", "Inode")):
        return {"status": "unsupported_format", "reason": "missing columns"}
    ix = {k: hdr.index(k) for k in ("Eth", "Pid", "Rmem", "Drops", "Inode")}
    rows = []
    for ln in lines[1:]:
        f = ln.split()
        if len(f) < len(hdr):
            continue
        try:
            vals = {k: int(f[i]) for k, i in ix.items()}
        except ValueError:
            return {"status": "unsupported_format", "reason": "non-numeric field"}
        if vals["Inode"] == inode:
            rows.append(vals)
    if not rows:
        return {"status": "not_found"}
    if len(rows) > 1:
        return {"status": "ambiguous", "reason": f"{len(rows)} rows share the inode"}
    r = rows[0]
    if r["Eth"] != protocol or (portid is not None and r["Pid"] != portid):
        return {"status": "ambiguous", "reason": "inode matched a row with a different protocol or port id"}
    return {"status": "available", "drops": r["Drops"], "rmem": r["Rmem"], "inode": r["Inode"], "portid": r["Pid"]}


class SequenceTracker:
    """Phase 3D.6B ADVISORY discontinuity detection over CN_PROC cn_msg.seq, tracked PER CPU (proc events are
    numbered by a per-CPU kernel counter; there is no global sequence). Bounded: one entry per CPU id, capped.

    What it measures (Batch 2 wording): discontinuities among the per-CPU sequence numbers of the messages THIS
    socket received and decoded. A forward jump means numbers were assigned by the kernel on that CPU that this
    socket did not receive as decodable messages. Upstream v6.16 assigns the number before per-socket filtering
    (cn_filter), so a socket that subscribed with a filter would see gaps without any loss; Sentinel subscribes
    without a filter, but the exact Kali build is not verified. It is therefore NOT confirmed loss, and
    ``unobserved_sequence_numbers`` (alias kept: ``suspected_missing_estimate``) is a count of unreceived NUMBERS,
    not a verified count of missing lifecycle notifications.
    A value at or behind the last one counts as out_of_order_or_duplicate, never as a gap. u32 wraparound: a
    difference of 2**31 or more is read as backwards. Scopes: lifetime totals; ``new_session()`` and
    ``new_generation()`` (new socket subscription) clear the per-CPU baselines and record bases so session- and
    generation-scoped figures are reported separately; the first value per CPU after either only sets a baseline.
    Owner: the listener (collector state lock + queue lock)."""

    MAX_CPUS = 4096
    _KEYS = ("observed", "discontinuities", "suspected_missing", "out_of_order_or_duplicate", "untracked_cpu")

    def __init__(self) -> None:
        self.last: dict[int, int] = {}
        self.observed = 0
        self.discontinuities = 0
        self.suspected_missing = 0
        self.out_of_order_or_duplicate = 0
        self.untracked_cpu = 0
        self._session_base = self._totals()
        self._generation_base = self._totals()

    def _totals(self) -> dict:
        return {k: getattr(self, k) for k in self._KEYS}

    def reset(self) -> None:                         # Batch 1 API: same as new_generation()
        self.new_generation()

    def new_generation(self) -> None:
        self.last.clear()
        self._generation_base = self._totals()

    def new_session(self) -> None:
        self.last.clear()
        self._session_base = self._generation_base = self._totals()

    def update(self, cpu: int, seq: int) -> None:
        self.observed += 1
        prev = self.last.get(cpu)
        if prev is None:
            if len(self.last) >= self.MAX_CPUS:
                self.untracked_cpu += 1
            else:
                self.last[cpu] = seq
            return
        d = (seq - prev) & 0xFFFFFFFF
        if d == 0 or d >= 1 << 31:
            self.out_of_order_or_duplicate += 1
            return
        if d > 1:
            self.discontinuities += 1
            self.suspected_missing += d - 1
        self.last[cpu] = seq

    def snapshot(self) -> dict:
        t = self._totals()

        def scoped(base):
            return {"observed": t["observed"] - base["observed"],
                    "discontinuities": t["discontinuities"] - base["discontinuities"],
                    "unobserved_sequence_numbers": t["suspected_missing"] - base["suspected_missing"],
                    "out_of_order_or_duplicate": t["out_of_order_or_duplicate"] - base["out_of_order_or_duplicate"]}
        return {"status": "advisory", "scope": "per_cpu",
                "meaning": "discontinuities among received per-CPU sequence numbers; not a lost-notification count",
                "observed": self.observed, "cpus_tracked": len(self.last), "discontinuities": self.discontinuities,
                "unobserved_sequence_numbers": self.suspected_missing,
                "suspected_missing_estimate": self.suspected_missing,     # Batch 1 key (same value; see meaning)
                "out_of_order_or_duplicate": self.out_of_order_or_duplicate, "untracked_cpu": self.untracked_cpu,
                "session": scoped(self._session_base), "generation": scoped(self._generation_base)}


class ConnectorOverflow(OSError):
    """The kernel dropped messages for this socket (ENOBUFS). The number lost is not reported."""


class ConnectorSocket:
    """Thin wrapper over the netlink connector socket. ``recv`` returns None on timeout, raises
    ConnectorOverflow on ENOBUFS and lets other OSErrors propagate (socket failure)."""

    def __init__(self, rcvbuf: int | None = None) -> None:
        self.rcvbuf = rcvbuf
        self.sock: socket.socket | None = None
        # Phase 3D.6B: socket-owned transport evidence, read by the listener after each recv (same thread).
        self.last_truncated = False    # the last returned datagram was cut (MSG_TRUNC): its tail is lost

    def open(self) -> None:
        s = socket.socket(socket.AF_NETLINK, socket.SOCK_DGRAM, NETLINK_CONNECTOR)
        try:
            if self.rcvbuf:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, self.rcvbuf)
            s.bind((0, CN_IDX_PROC))
            s.send(control_message(PROC_CN_MCAST_LISTEN))
        except OSError:
            s.close()
            raise
        self.sock = s

    def effective_rcvbuf(self) -> int | None:
        s = self.sock                                # local reference: close() may run concurrently
        if s is None:
            return None
        try:
            return s.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
        except (OSError, ValueError):
            return None

    def identity(self) -> dict | None:
        """(inode, netlink port id) of the open socket, for unambiguous /proc/net/netlink correlation. Safe against a
        concurrent close() by the listener: one local reference is used; a closed socket (fileno() == -1, EBADF) or
        an invalidated descriptor yields None (temporarily unavailable), never a wrong identity."""
        s = self.sock
        if s is None:
            return None
        try:
            fd = s.fileno()
            if fd < 0:
                return None
            ino = os.fstat(fd).st_ino
            name = s.getsockname()
            port = name[0] if isinstance(name, tuple) and name else None   # netlink: (port id, groups)
        except (OSError, ValueError):
            return None
        if self.sock is not s:                       # replaced/closed while reading: the values may not belong to it
            return None
        return {"inode": ino, "portid": port}

    def recv(self, timeout: float) -> bytes | None:
        if self.sock is None:
            raise OSError(errno.EBADF, "connector socket closed")
        r, _, _ = select.select([self.sock], [], [], timeout)
        if not r:
            return None
        try:
            data, _anc, flags, _addr = self.sock.recvmsg(RECV_BUFSIZE)
            self.last_truncated = bool(flags & socket.MSG_TRUNC)
            return data
        except OSError as exc:
            if exc.errno == errno.ENOBUFS:
                raise ConnectorOverflow(errno.ENOBUFS, "connector receive buffer overflow") from None
            raise

    def close(self) -> None:
        s, self.sock = self.sock, None
        if s is not None:
            try:
                s.send(control_message(PROC_CN_MCAST_IGNORE))
            except OSError:
                pass
            s.close()


def supported_platform() -> tuple[bool, str]:
    if not hasattr(socket, "AF_NETLINK"):
        return False, "netlink sockets not supported on this platform"
    if not os.path.isdir("/proc"):
        return False, "no /proc"
    return True, "netlink available"
