"""Response layer: executes actions chosen by the Policy Engine.

Safe by default. In ``audit`` mode (the default) BLOCK is recorded as
"would block" and nothing is done to the host. In ``enforce`` mode BLOCK is
implemented as SIGSTOP (suspend; reversible with SIGCONT) subject to guards:

* never PID 1, never configured protected PIDs, never Sentinel itself or its
  own ancestors;
* never processes running as root when ``protect_root_processes`` is set;
* if ``allowed_process_names`` is non-empty, only those names (lab safety);
* the target's identity must match exactly: (pid, starttime) from the Context
  Graph, re-verified *after* opening a pidfd, and the signal is sent through
  that pidfd (``pidfd_send_signal``) - so PID reuse cannot redirect it;
* the name must still match (defence in depth).
Only the incident's anchor process is suspended; its descendants keep running.

KILL / QUARANTINE / ISOLATE are planned and deliberately not implemented.
"""
from __future__ import annotations

import logging
import os
import signal
from dataclasses import dataclass
from pathlib import Path

from .config import EnforcementConfig

log = logging.getLogger("sentinel.response")


@dataclass
class ResponseOutcome:
    executed: bool
    detail: str


class Responder:
    def __init__(self, cfg: EnforcementConfig, proc_root: str = "/proc") -> None:
        self.cfg = cfg
        self.proc_root = Path(proc_root)

    def _self_lineage(self) -> set[int]:
        pids, pid = set(), os.getpid()
        for _ in range(64):
            pids.add(pid)
            try:
                stat = (self.proc_root / str(pid) / "stat").read_text()
                pid = int(stat[stat.rindex(")") + 2 :].split()[1])
            except (OSError, ValueError, IndexError):
                break
            if pid <= 1:
                break
        return pids

    def _starttime(self, pid: int) -> int | None:
        try:
            stat = (self.proc_root / str(pid) / "stat").read_text()
            return int(stat[stat.rindex(")") + 2 :].split()[19])
        except (OSError, ValueError, IndexError):
            return None

    def _guard(self, pid: int | None, name: str | None, starttime: int | None = None) -> str | None:
        if pid is None:
            return "no attributable process"
        if pid <= 1 or pid in self.cfg.protected_pids:
            return f"pid {pid} is protected"
        if pid in self._self_lineage():
            return "refusing to act on Sentinel or its ancestors"
        if starttime is None:
            return "process identity (pid, starttime) unknown; refusing to act on a bare pid"
        current = self._starttime(pid)
        if current is None:
            return f"pid {pid} no longer exists"
        if current != starttime:
            return f"pid {pid} was reused (starttime {current} != expected {starttime})"
        try:
            comm = (self.proc_root / str(pid) / "comm").read_text().strip()
            status = (self.proc_root / str(pid) / "status").read_text()
        except OSError:
            return f"pid {pid} no longer exists"
        if name and comm != name[:15]:
            return f"pid {pid} is now '{comm}', expected '{name}' (pid reuse?)"
        euid = next((int(l.split()[2]) for l in status.splitlines() if l.startswith("Uid:")), None)
        if self.cfg.protect_root_processes and euid == 0:
            return f"pid {pid} runs as root and protect_root_processes is set"
        if self.cfg.allowed_process_names and comm not in self.cfg.allowed_process_names:
            return f"'{comm}' not in enforcement.allowed_process_names"
        return None

    def block(self, pid: int | None, name: str | None, starttime: int | None = None) -> ResponseOutcome:
        if self.cfg.mode != "enforce":
            refusal = self._guard(pid, name, starttime)
            return ResponseOutcome(False, f"audit mode: would SIGSTOP pid {pid}" + (f" (guard would refuse: {refusal})" if refusal else ""))
        # Race-free path: open a pidfd first, then verify identity. The pidfd pins *this* process,
        # so a pid reused after verification cannot receive the signal.
        if pid is None or not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
            return ResponseOutcome(False, "refused: " + ("no attributable process" if pid is None else "pidfd unsupported"))
        try:
            fd = os.pidfd_open(pid)
        except OSError as exc:
            return ResponseOutcome(False, f"refused: pid {pid} not available ({exc.strerror})")
        try:
            refusal = self._guard(pid, name, starttime)
            if refusal:
                return ResponseOutcome(False, f"refused: {refusal}")
            signal.pidfd_send_signal(fd, signal.SIGSTOP)
        except OSError as exc:
            return ResponseOutcome(False, f"SIGSTOP failed: {exc}")
        finally:
            os.close(fd)
        log.warning("BLOCK executed: SIGSTOP pid %s (%s)", pid, name)
        return ResponseOutcome(True, f"SIGSTOP sent to pid {pid} ({name}); resume with: kill -CONT {pid}")
