"""Linux file collector with fanotify-first attribution and inotify fallback.

Fanotify provides kernel-reported PIDs for descriptor-backed open/access,
modify and attribute events. Entry lifecycle events (create/delete/rename)
remain available through the inotify backend and are not fabricated by
fanotify. Inotify events explicitly carry no process attribution.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import errno
import os
import stat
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
        backend: str = "inotify",
    ) -> None:
        super().__init__()
        self.paths = [str(Path(p).expanduser()) for p in paths]
        self.access_paths = [str(Path(p).expanduser()) for p in (access_paths or [])]
        self.recursive = recursive
        self.max_watches = max_watches
        self.exclude_names = exclude_names
        if backend not in ("auto", "fanotify", "inotify"):
            raise ValueError("backend must be auto, fanotify, or inotify")
        self.backend = backend
        self.active_backend: str | None = None
        self._fanotify_fd: int | None = None
        self._fanotify_libc = None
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
        if self.backend in ("auto", "fanotify"):
            try:
                self._start_fanotify()
                self.active_backend = "fanotify"
                self.health.detail = "fanotify (kernel-reported PID attribution)"
                return
            except (OSError, RuntimeError) as exc:
                self._close_fanotify()
                if self.backend == "fanotify":
                    raise
                self.warn(f"fanotify unavailable; falling back to inotify: {exc}")
        fd = self._libc.inotify_init1(IN_NONBLOCK | IN_CLOEXEC)
        if fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        self._fd = fd
        for p in self.paths:
            self._add_tree(p, CHANGE_MASK)
        for p in self.access_paths:
            self._add_watch(p, CHANGE_MASK | ACCESS_MASK)
        self.active_backend = "inotify"
        self.health.detail = f"inotify, {len(self._wd_path)} watches (no PID attribution)"

    def _stop(self) -> None:
        self._close_fanotify()
        self.active_backend = None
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
        if self.active_backend == "fanotify":
            return self._poll_fanotify()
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


    # Descriptor-based fanotify notifications. Entry lifecycle events (create,
    # delete, rename) require FAN_REPORT_FID and are intentionally not inferred.
    FAN_ACCESS = 0x00000001
    FAN_MODIFY = 0x00000002
    FAN_ATTRIB = 0x00000004
    FAN_CLOSE_WRITE = 0x00000008
    FAN_OPEN = 0x00000020
    FAN_Q_OVERFLOW = 0x00004000
    FAN_EVENT_ON_CHILD = 0x08000000
    FAN_CLOEXEC = 0x00000001
    FAN_NONBLOCK = 0x00000002
    FAN_CLASS_NOTIF = 0x00000000
    FAN_MARK_ADD = 0x00000001
    FANOTIFY_METADATA_VERSION = 3
    FAN_EVENT = struct.Struct("=IBBHQii")
    AT_FDCWD = -100

    def _start_fanotify(self) -> None:
        if not sys.platform.startswith("linux"):
            raise RuntimeError("fanotify requires Linux")
        lib = ctypes.util.find_library("c")
        if not lib:
            raise RuntimeError("libc not found")
        libc = ctypes.CDLL(lib, use_errno=True)
        if not hasattr(libc, "fanotify_init") or not hasattr(libc, "fanotify_mark"):
            raise RuntimeError("fanotify_init/fanotify_mark unavailable")
        libc.fanotify_init.argtypes = [ctypes.c_uint, ctypes.c_uint]
        libc.fanotify_init.restype = ctypes.c_int
        libc.fanotify_mark.argtypes = [ctypes.c_int, ctypes.c_uint, ctypes.c_uint64,
                                       ctypes.c_int, ctypes.c_char_p]
        libc.fanotify_mark.restype = ctypes.c_int
        event_fd = libc.fanotify_init(self.FAN_CLASS_NOTIF | self.FAN_CLOEXEC | self.FAN_NONBLOCK,
                                      os.O_RDONLY)
        if event_fd < 0:
            e = ctypes.get_errno()
            raise OSError(e, os.strerror(e))
        self._fanotify_fd = event_fd
        self._fanotify_libc = libc
        # Inode marks keep the kernel event source scoped to configured trees.
        # Mount marks would enqueue descriptors for unrelated files on the same
        # filesystem before the userspace path filter could discard them.
        child_mask = (self.FAN_ACCESS | self.FAN_MODIFY |
                      self.FAN_CLOSE_WRITE | self.FAN_OPEN | self.FAN_EVENT_ON_CHILD)
        file_mask = self.FAN_ACCESS | self.FAN_MODIFY | self.FAN_CLOSE_WRITE | self.FAN_OPEN
        roots = self.paths + self.access_paths
        if not roots:
            raise RuntimeError("no configured file paths")

        marked_inodes: set[tuple[int, int]] = set()
        marked = 0

        def mark_path(path: str, *, is_dir: bool) -> None:
            nonlocal marked
            info = os.stat(path)
            identity = (info.st_dev, info.st_ino)
            if identity in marked_inodes:
                return
            if marked >= self.max_watches:
                self.warn(f"fanotify inode mark limit {self.max_watches} reached; {path} not marked")
                return
            mask = child_mask if is_dir else file_mask
            result = libc.fanotify_mark(event_fd, self.FAN_MARK_ADD, mask,
                                        self.AT_FDCWD, os.fsencode(path))
            if result < 0:
                e = ctypes.get_errno()
                raise OSError(e, os.strerror(e), path)
            marked_inodes.add(identity)
            marked += 1

        for root in roots:
            try:
                if os.path.isdir(root):
                    mark_path(root, is_dir=True)
                    if self.recursive:
                        for dirpath, dirnames, _ in os.walk(root, onerror=lambda exc: None):
                            dirnames[:] = [name for name in dirnames if name not in self.exclude_names]
                            for dirname in dirnames:
                                child = os.path.join(dirpath, dirname)
                                try:
                                    mark_path(child, is_dir=True)
                                except OSError as exc:
                                    self.warn(f"fanotify cannot mark directory {child}: {exc}")
                else:
                    mark_path(root, is_dir=False)
            except OSError as exc:
                self.warn(f"fanotify cannot mark configured path {root}: {exc}")

        if not marked:
            raise RuntimeError("no configured path could be marked")
        self.health.detail = f"fanotify, {marked} inode mark(s), kernel-reported PID"

    def _close_fanotify(self) -> None:
        if self._fanotify_fd is not None:
            try:
                os.close(self._fanotify_fd)
            except OSError:
                pass
            self._fanotify_fd = None
        self._fanotify_libc = None

    def _within_configured_path(self, path: str) -> bool:
        for root in self.paths + self.access_paths:
            try:
                root_abs = os.path.abspath(root)
                if os.path.commonpath((root_abs, os.path.abspath(path))) == root_abs:
                    return True
            except (OSError, ValueError):
                continue
        return False

    def _poll_fanotify(self) -> list[RawObservation]:
        if self._fanotify_fd is None:
            return []
        chunks = []
        while True:
            try:
                data = os.read(self._fanotify_fd, 65536)
            except BlockingIOError:
                break
            if not data:
                break
            chunks.append(data)
        buf = b"".join(chunks)
        out: list[RawObservation] = []
        seen: set[tuple[str, str, int]] = set()
        offset = 0
        while offset + self.FAN_EVENT.size <= len(buf):
            event_len, version, _reserved, metadata_len, mask, event_fd, pid = self.FAN_EVENT.unpack_from(buf, offset)
            if (event_len < self.FAN_EVENT.size or metadata_len < self.FAN_EVENT.size
                    or metadata_len > event_len or offset + event_len > len(buf)):
                self.warn("malformed fanotify record; remaining batch discarded")
                break
            offset += event_len
            if mask & self.FAN_Q_OVERFLOW:
                self.warn("fanotify queue overflow; some file events were lost")
                continue
            if version != self.FANOTIFY_METADATA_VERSION:
                self.warn(f"unsupported fanotify metadata version {version}")
                continue
            if event_fd < 0:
                continue
            try:
                path = os.readlink(f"/proc/self/fd/{event_fd}")
                if path.endswith(" (deleted)") or not self._within_configured_path(path):
                    continue
                kind = ("modified" if mask & (self.FAN_MODIFY | self.FAN_CLOSE_WRITE)
                        else "attrib" if mask & self.FAN_ATTRIB
                        else "opened" if mask & (self.FAN_OPEN | self.FAN_ACCESS) else None)
                if kind is None:
                    continue
                key = (path, kind, pid)
                if key in seen:
                    continue
                seen.add(key)
                try:
                    is_dir = stat.S_ISDIR(os.stat(path).st_mode)
                except OSError:
                    is_dir = False
                out.append(RawObservation("fs.event", {
                    "path": path, "kind": kind, "is_dir": is_dir,
                    "attribution": "kernel_pid", "attribution_confidence": "kernel_reported",
                    "pid": pid if pid > 0 else None, "backend": "fanotify",
                }))
            except OSError:
                continue
            finally:
                try:
                    os.close(event_fd)
                except OSError:
                    pass
        return out
