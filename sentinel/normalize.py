"""Event Translation / Normalization layer (Component Explanation §2).

Converts Linux-specific ``RawObservation`` structures into ``SecurityEvent``
objects so that upper layers never depend on procfs/inotify/sysfs details.
Translation is pure: it does not judge maliciousness. Observations that cannot
be translated are counted and dropped, never guessed.
"""
from __future__ import annotations

import logging
from collections.abc import Callable

from pydantic import ValidationError

from .collectors.base import RawObservation
from .schema import EventType, Priority, SecurityEvent

log = logging.getLogger("sentinel.normalize")

_FS_KIND = {
    "created": EventType.FILE_CREATED,
    "modified": EventType.FILE_MODIFIED,
    "deleted": EventType.FILE_DELETED,
    "renamed_to": EventType.FILE_RENAMED,
    "attrib": EventType.FILE_ATTRIB,
    "opened": EventType.FILE_ACCESSED,
}


def _proc_common(d: dict) -> dict:
    meta = {k: d.get(k) for k in ("cmdline", "exe", "starttime", "start_time", "euid", "ruid", "egid", "rgid",
                                   "parent_name", "exec_transition", "previous_name", "state", "self",
                                   # Phase 3C (event-driven source); absent for polling observations
                                   "source", "enrichment", "identity", "exit_code", "exit_signal",
                                   "kernel_timestamp_ns",
                                   # Phase 3D.4C historical/lifecycle qualifiers (event source only; never read by
                                   # detection, policy or the Context Graph's current-process attributes)
                                   "previous_image", "fork_parent_pid", "loss_during_lifetime", "parent_starttime",
                                   "transport_gap_during_lifetime", "identity_attribution", "fork_observed",
                                   "continuity_generation", "metadata_availability", "historical_metadata") if d.get(k) is not None}
    return dict(pid=d["pid"], ppid=d.get("ppid"), uid=d.get("ruid"), process_name=d.get("name"), metadata=meta)


def _proc(event_type: EventType) -> Callable[[RawObservation], SecurityEvent]:
    def f(o: RawObservation) -> SecurityEvent:
        c = _proc_common(o.data)
        return SecurityEvent(event_type=event_type, timestamp=o.observed_at, source=o.collector or "process",
                             target=o.data.get("exe") or o.data.get("name"), **c)
    return f


def _priv(o: RawObservation) -> SecurityEvent:
    c = _proc_common(o.data)
    mechanism = {"priv.cred_change": "credential_change", "priv.elevated_child": "elevated_child",
                 "priv.setuid_exec": "setuid_exec"}[o.kind]
    fu, tu = o.data.get("from_uid"), o.data.get("to_uid")
    # Audit K3: a root->user drop (sshd, daemons) is not an escalation and must not score as one.
    direction = "elevation" if tu == 0 and fu != 0 else "drop" if fu == 0 and tu != 0 else "lateral"
    c["metadata"].update(mechanism=mechanism, from_uid=fu, to_uid=tu, direction=direction)
    return SecurityEvent(event_type=EventType.PRIVILEGE_CHANGE, timestamp=o.observed_at, source=o.collector or "process",
                         target=f"uid:{o.data.get('to_uid')}", **c)


def _fs(o: RawObservation) -> SecurityEvent | None:
    et = _FS_KIND.get(o.data.get("kind", ""))
    if et is None:
        return None
    meta = {k: v for k, v in o.data.items() if k not in ("path",) and v is not None}
    return SecurityEvent(event_type=et, timestamp=o.observed_at, source=o.collector or "file",
                         pid=o.data.get("pid"), target=o.data["path"], metadata=meta)


def _sock(o: RawObservation) -> SecurityEvent:
    d = o.data
    et = EventType.NETWORK_LISTEN if o.kind == "sock.listen" else EventType.NETWORK_CONNECTION
    target = f"{d['remote_ip']}:{d['remote_port']}" if et is EventType.NETWORK_CONNECTION else f"{d['local_ip']}:{d['local_port']}"
    meta = {k: d[k] for k in ("proto", "local_ip", "local_port", "remote_ip", "remote_port", "state", "inode",
                              "direction", "remote_scope", "attribution", "baseline")}
    return SecurityEvent(event_type=et, timestamp=o.observed_at, source=o.collector or "network",
                         pid=d.get("pid"), uid=d.get("uid"), process_name=d.get("process_name"),
                         target=target, metadata=meta,
                         priority=Priority.LOW if d.get("baseline") else None)


def _usb(event_type: EventType) -> Callable[[RawObservation], SecurityEvent]:
    def f(o: RawObservation) -> SecurityEvent:
        d = o.data
        ident = f"{d.get('idVendor')}:{d.get('idProduct')}"
        meta = {k: v for k, v in d.items() if v is not None}
        return SecurityEvent(event_type=event_type, timestamp=o.observed_at, source=o.collector or "usb",
                             target=f"usb:{ident}:{d.get('serial') or d.get('sysfs_name')}", metadata=meta)
    return f


TRANSLATORS: dict[str, Callable[[RawObservation], SecurityEvent | None]] = {
    "proc.baseline": _proc(EventType.PROCESS_OBSERVED),
    "proc.exec": _proc(EventType.PROCESS_CREATED),
    "proc.exit": _proc(EventType.PROCESS_EXITED),
    "priv.cred_change": _priv,
    "priv.elevated_child": _priv,
    "priv.setuid_exec": _priv,
    "fs.event": _fs,
    "sock.connect": _sock,
    "sock.listen": _sock,
    "usb.present": _usb(EventType.USB_OBSERVED),
    "usb.add": _usb(EventType.USB_CONNECTED),
    "usb.remove": _usb(EventType.USB_DISCONNECTED),
}


class Normalizer:
    def __init__(self) -> None:
        self.translated = 0
        self.failed = 0
        self.unknown = 0
        self.discarded = 0

    def translate(self, obs: RawObservation) -> SecurityEvent | None:
        fn = TRANSLATORS.get(obs.kind)
        if fn is None:
            self.unknown += 1
            log.debug("no translator for %s", obs.kind)
            return None
        try:
            ev = fn(obs)
        except (ValidationError, KeyError, TypeError, ValueError) as exc:
            self.failed += 1
            log.warning("translation failed for %s: %s", obs.kind, exc)
            return None
        if ev is not None:
            self.translated += 1
        else:
            self.discarded += 1
        return ev

    def translate_many(self, observations: list[RawObservation]) -> list[SecurityEvent]:
        return [e for e in (self.translate(o) for o in observations) if e is not None]
