"""File Collector (inotify via ctypes; no third-party dependency).

Watches configured files and directories (optionally recursively).

Important, documented limitation: inotify reports *what* changed but not
*who* changed it - there is no PID or UID in an inotify event. File events are
therefore emitted with ``pid=None`` and ``attribution="none"``. Any link between
a file event and a process made later by the Context/Detection engines is
explicitly marked as temporal (low-confidence) evidence. fanotify (needs
CAP_SYS_ADMIN) or eBPF LSM hooks would provide attribution and are planned.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import struct
import sys
from pathlib import Path

from .base import Collector, RawObservation

IN_ACCESS = 0x00000001
IN_MODIFY = 0x00000002
IN_ATTRIB = 0x00000004
IN_CLOSE_WRITE = 0x00000008
IN_OPEN = 0x00000020
IN_MOVED_FROM = 0x00000040
IN_MOVED_TO = 0x00000080
IN_CREATE = 0x00000100
IN_DELETE = 0x00000200
IN_DELETE_SELF = 0x00000400
IN_MOVE_SELF = 0x00000800
IN_Q_OVERFLOW = 0x00004000
IN_IGNORED = 0x00008000
IN_ISDIR = 0x40000000
IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000

CHANGE_MASK = IN_CLOSE_WRITE | IN_ATTRIB | IN_MOVED_FROM | IN_MOVED_TO | IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF
ACCESS_MASK = IN_OPEN

_HDR = struct.Struct("iIII")


def mask_to_kind(mask: int) -> str | None:
    if mask & IN_CREATE:
        return "created"
    if mask & (IN_DELETE | IN_DELETE_SELF):
        return "deleted"
    if mask & IN_MOVED_TO:
        return "renamed_to"
    if mask & IN_MOVED_FROM:
        return "renamed_from"
    if mask & IN_CLOSE_WRITE:
        return "modified"
    if mask & IN_ATTRIB:
        return "attrib"
    if mask & IN_OPEN:
        return "opened"
    return None


def parse_events(buf: bytes) -> list[tuple[int, int, int, str]]:
    """Parse raw inotify buffer into (wd, mask, cookie, name) tuples."""
    out = []
    off = 0
    while off + _HDR.size <= len(buf):
        wd, mask, cookie, length = _HDR.unpack_from(buf, off)
        off += _HDR.size
        name = buf[off : off + length].split(b"\x00", 1)[0].decode(errors="replace")
        off += length
        out.append((wd, mask, cookie, name))
    return out


class FileCollector(Collector):
    name = "file"

    def __init__(
        self,
        paths: list[str],
        access_paths: list[str] | None = None,
        recursive: bool = True,
        max_watches: int = 2048,
        exclude_names: tuple[str, ...] = (".git", "__pycache__", "node_modules"),
    ) -> None:
        super().__init__()
        self.paths = [str(Path(p).expanduser()) for p in paths]
        self.access_paths = [str(Path(p).expanduser()) for p in (access_paths or [])]
        self.recursive = recursive
        self.max_watches = max_watches
        self.exclude_names = exclude_names
        self._fd: int | None = None
        self._libc = None
        self._wd_path: dict[int, str] = {}
        self._path_wd: dict[str, int] = {}
        self._wd_mask: dict[int, int] = {}
        self._missing: set[str] = set()

    def availability(self) -> tuple[bool, str]:
        if not sys.platform.startswith("linux"):
            return False, "inotify requires Linux"
        lib = ctypes.util.find_library("c")
        if not lib:
            return False, "libc not found"
        self._libc = ctypes.CDLL(lib, use_errno=True)
        if not hasattr(self._libc, "inotify_init1"):
            return False, "inotify_init1 unavailable"
        return True, "inotify (no PID attribution)"

    def _start(self) -> None:
        fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        self._fd = fd
        for p in self.paths:
            self._add_tree(p, CHANGE_MASK)
        for p in self.access_paths:
            self._add_watch(p, CHANGE_MASK | ACCESS_MASK)
        self.health.detail = f"inotify, {len(self._wd_path)} watches (no PID attribution)"

    def _stop(self) -> None:
        if self._fd is not None:
            os.close(self._fd)
            self._fd = None
        self._wd_path.clear(); self._path_wd.clear(); self._wd_mask.clear()

    def _add_watch(self, path: str, mask: int) -> bool:
        if self._fd is None:
            return False
        if path in self._path_wd:
            return True
        if len(self._wd_path) >= self.max_watches:
            self.warn(f"watch limit {self.max_watches} reached; {path} not watched")
            return False
        wd = self._libc.inotify_add_watch(self._fd, os.fsencode(path), ctypes.c_uint32(mask))
        if wd < 0:
            e = ctypes.get_errno()
            if e == errno.ENOENT:
                self._missing.add(path)
            else:
                self.warn(f"cannot watch {path}: {os.strerror(e)}")
            return False
        self._missing.discard(path)
        self._wd_path[wd] = path
        self._path_wd[path] = wd
        self._wd_mask[wd] = mask
        return True

    def _add_tree(self, root: str, mask: int) -> None:
        if not self._add_watch(root, mask):
            return
        if not self.recursive or not os.path.isdir(root):
            return
        for dirpath, dirnames, _ in os.walk(root, onerror=lambda e: None):
            dirnames[:] = [d for d in dirnames if d not in self.exclude_names]
            for d in dirnames:
                if not self._add_watch(os.path.join(dirpath, d), mask):
                    if len(self._wd_path) >= self.max_watches:
                        return

    def _poll(self) -> list[RawObservation]:
        if self._fd is None:
            return []
        # re-arm watches for paths that were missing or replaced (e.g. editor rename-over)
        for p in list(self._missing):
            if os.path.exists(p):
                mask = CHANGE_MASK | (ACCESS_MASK if p in self.access_paths else 0)
                self._add_tree(p, mask)
        chunks = []
        while True:
            try:
                data = os.read(self._fd, 65536)
            except BlockingIOError:
                break
            if not data:
                break
            chunks.append(data)
        out: list[RawObservation] = []
        seen: set[tuple[str, str]] = set()
        cookies: dict[int, str] = {}
        for wd, mask, cookie, name in parse_events(b"".join(chunks)):
            if mask & IN_Q_OVERFLOW:
                self.warn("inotify queue overflow; some file events were lost")
                continue
            base = self._wd_path.get(wd)
            if mask & IN_IGNORED:
                if base is not None:
                    self._wd_path.pop(wd, None); self._path_wd.pop(base, None); self._wd_mask.pop(wd, None)
                    self._missing.add(base)
                continue
            if base is None:
                continue
            path = os.path.join(base, name) if name else base
            kind = mask_to_kind(mask)
            if kind is None:
                continue
            if mask & IN_ISDIR and kind == "created" and self.recursive:
                self._add_tree(path, self._wd_mask.get(wd, CHANGE_MASK))
            if kind == "renamed_from":
                cookies[cookie] = path
                continue
            if (path, kind) in seen:  # coalesce duplicates within one poll
                continue
            seen.add((path, kind))
            data = {"path": path, "kind": kind, "is_dir": bool(mask & IN_ISDIR), "mask": mask,
                    "watch_root": base, "attribution": "none"}
            if kind == "renamed_to":
                data["old_path"] = cookies.pop(cookie, None)
            out.append(RawObservation("fs.event", data))
        for old in cookies.values():  # moved out of the watched tree
            out.append(RawObservation("fs.event", {"path": old, "kind": "deleted", "is_dir": False, "mask": IN_MOVED_FROM,
                                                    "watch_root": None, "attribution": "none", "moved_out": True}))
        return out

    @property
    def watch_count(self) -> int:
        return len(self._wd_path)
