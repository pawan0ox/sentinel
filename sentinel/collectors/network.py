"""Network Collector (procfs socket tables).

Interface: ``/proc/net/{tcp,tcp6,udp,udp6}`` for sockets, ``/proc/<pid>/fd/*``
symlinks (``socket:[inode]``) to associate sockets with processes.

Limitations (documented):
* Polling: connections shorter than the poll interval can be missed.
* Without root, only sockets of processes readable by the current user can be
  attributed to a PID; others are emitted with ``attribution="unresolved"``.
"""
from __future__ import annotations

import ipaddress
import os
import socket
import struct
from dataclasses import dataclass
from pathlib import Path

from .base import Collector, RawObservation

TCP_STATES = {
    "01": "ESTABLISHED", "02": "SYN_SENT", "03": "SYN_RECV", "04": "FIN_WAIT1", "05": "FIN_WAIT2",
    "06": "TIME_WAIT", "07": "CLOSE", "08": "CLOSE_WAIT", "09": "LAST_ACK", "0A": "LISTEN", "0B": "CLOSING",
}


def decode_addr(hexaddr: str) -> tuple[str, int]:
    """Decode '0100007F:1F90' (v4) or 32-hex-char v6 address from /proc/net/*."""
    host, port = hexaddr.split(":")
    raw = bytes.fromhex(host)
    if len(raw) == 4:
        ip = socket.inet_ntop(socket.AF_INET, raw[::-1])
    elif len(raw) == 16:
        words = struct.unpack("<4I", raw)
        ip = socket.inet_ntop(socket.AF_INET6, struct.pack(">4I", *words))
        mapped = ipaddress.IPv6Address(ip).ipv4_mapped
        if mapped is not None:
            ip = str(mapped)
    else:
        raise ValueError(f"bad address {hexaddr}")
    return ip, int(port, 16)


def classify_ip(ip: str) -> str:
    a = ipaddress.ip_address(ip)
    if a.is_loopback:
        return "loopback"
    if a.is_unspecified:
        return "unspecified"
    if a.is_link_local:
        return "link_local"
    if a.is_multicast:
        return "multicast"
    if a.is_private:
        return "private"
    return "public"


@dataclass(frozen=True)
class SockEntry:
    proto: str
    local_ip: str
    local_port: int
    remote_ip: str
    remote_port: int
    state: str
    uid: int
    inode: int

    @property
    def key(self) -> tuple:
        return (self.proto, self.local_ip, self.local_port, self.remote_ip, self.remote_port, self.inode)


def parse_table(text: str, proto: str) -> list[SockEntry]:
    out = []
    for line in text.splitlines()[1:]:
        f = line.split()
        if len(f) < 10:
            continue
        try:
            lip, lport = decode_addr(f[1])
            rip, rport = decode_addr(f[2])
            state = TCP_STATES.get(f[3], f[3]) if proto.startswith("tcp") else ("LISTEN" if rport == 0 else "ESTABLISHED")
            out.append(SockEntry(proto, lip, lport, rip, rport, state, int(f[7]), int(f[9])))
        except (ValueError, IndexError):
            continue
    return out


class NetworkCollector(Collector):
    name = "network"

    def __init__(self, proc_root: str | Path = "/proc", protocols: tuple[str, ...] = ("tcp", "tcp6", "udp", "udp6"),
                 emit_baseline: bool = False) -> None:
        super().__init__()
        self.proc_root = Path(proc_root)
        self.protocols = protocols
        self.emit_baseline = emit_baseline
        self._prev: set[tuple] | None = None

    def availability(self) -> tuple[bool, str]:
        if (self.proc_root / "net" / "tcp").exists():
            return True, "procfs socket tables + fd inode mapping"
        return False, f"{self.proc_root}/net/tcp not present"

    def read_sockets(self) -> list[SockEntry]:
        entries: list[SockEntry] = []
        for proto in self.protocols:
            try:
                entries.extend(parse_table((self.proc_root / "net" / proto).read_text(), proto))
            except OSError:
                continue
        return entries

    def inode_owners(self) -> dict[int, tuple[int, str]]:
        """Map socket inode -> (pid, comm), tracking inspection limitations."""
        owners: dict[int, tuple[int, str]] = {}

        denied = 0
        vanished = 0
        other_errors = 0

        for entry in self.proc_root.iterdir():
            if not entry.name.isdigit():
                continue

            pid = int(entry.name)
            fd_dir = entry / "fd"

            try:
                fds = os.listdir(fd_dir)
            except PermissionError:
                denied += 1
                continue
            except FileNotFoundError:
                vanished += 1
                continue
            except OSError:
                other_errors += 1
                continue

            comm = None

            for fd in fds:
                try:
                    target = os.readlink(fd_dir / fd)
                except PermissionError:
                    denied += 1
                    continue
                except FileNotFoundError:
                    vanished += 1
                    continue
                except OSError:
                    other_errors += 1
                    continue

                if not (
                    target.startswith("socket:[")
                    and target.endswith("]")
                ):
                    continue

                try:
                    inode = int(target[8:-1])
                except ValueError:
                    continue

                if comm is None:
                    try:
                        comm = (entry / "comm").read_text().strip()
                    except OSError:
                        comm = "?"

                owners[inode] = (pid, comm)

        details = ["procfs sockets"]

        if denied:
            details.append(
                f"{denied} permission-restricted inspections"
            )

        if vanished:
            details.append(f"{vanished} vanished entries")

        if other_errors:
            details.append(
                f"{other_errors} other inspection errors"
            )

        if denied or vanished or other_errors:
            details.append("attribution partial")

        self.health.detail = "; ".join(details)

        return owners

    def _poll(self) -> list[RawObservation]:
        socks = [s for s in self.read_sockets() if s.state in ("ESTABLISHED", "SYN_SENT", "LISTEN") and s.inode != 0]
        cur = {s.key: s for s in socks}
        first = self._prev is None
        prev = self._prev or set()
        self._prev = set(cur)
        if first and not self.emit_baseline:
            return []
        new = [cur[k] for k in cur.keys() - prev]
        if not new:
            return []
        owners = self.inode_owners()
        out = []
        for s in new:
            pid, comm = owners.get(s.inode, (None, None))
            kind = "sock.listen" if s.state == "LISTEN" else "sock.connect"
            # Direction heuristic: a connection whose local port is also LISTENing is inbound.
            listening_ports = {x.local_port for x in socks if x.state == "LISTEN" and x.proto[:3] == s.proto[:3]}
            direction = "listen" if kind == "sock.listen" else ("inbound" if s.local_port in listening_ports else "outbound")
            out.append(RawObservation(kind, {
                "proto": s.proto, "local_ip": s.local_ip, "local_port": s.local_port,
                "remote_ip": s.remote_ip, "remote_port": s.remote_port, "state": s.state,
                "uid": s.uid, "inode": s.inode, "pid": pid, "process_name": comm,
                "direction": direction, "remote_scope": classify_ip(s.remote_ip),
                "attribution": "fd_inode" if pid is not None else "unresolved", "baseline": first,
            }))
        return out
