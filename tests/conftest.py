import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from sentinel.schema import EventType, SecurityEvent  # noqa: E402

IS_LINUX = sys.platform.startswith("linux")
linux_only = pytest.mark.skipif(not IS_LINUX, reason="requires Linux procfs/inotify")

T0 = datetime(2026, 1, 1, 12, 0, 0, tzinfo=timezone.utc)


def at(seconds: float) -> datetime:
    return T0 + timedelta(seconds=seconds)


def ev(event_type: EventType, t: float = 0.0, **kw) -> SecurityEvent:
    """Build a SecurityEvent for unit tests of upper layers (never used at runtime)."""
    kw.setdefault("source", "test")
    return SecurityEvent(event_type=event_type, timestamp=at(t), **kw)


def proc(pid: int, ppid: int, name: str, t: float = 0.0, uid: int = 1000, euid: int | None = None,
         exe: str | None = None, cmdline: str | None = None, event_type: EventType = EventType.PROCESS_CREATED,
         starttime: int | None = None) -> SecurityEvent:
    meta = {"starttime": starttime if starttime is not None else pid * 10, "euid": uid if euid is None else euid,
            "ruid": uid, "exe": exe or f"/usr/bin/{name}", "cmdline": cmdline or name}
    return ev(event_type, t, pid=pid, ppid=ppid, uid=uid, process_name=name, target=meta["exe"], metadata=meta)
