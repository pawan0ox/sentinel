"""Built-in v0.1 detection rules.

Rules consume the shared event stream plus the Shared Security Context; they
never talk to collectors. Every detection lists the events it rests on and
the confidence of each reasoning step (observed / inferred / temporal).
"""
from __future__ import annotations

import os
from collections import Counter, deque
from datetime import datetime, timedelta

from ..context import ContextEngine
from ..context.graph import Confidence, Node
from ..schema import EventType, SecurityEvent
from .base import FILE_EVENTS, Detection, EvidenceLink, Rule, Severity


def node_created_at(ctx: ContextEngine, node: Node) -> tuple[datetime | None, str | None]:
    """Best known start time of a process node, plus the event id that introduced it."""
    ev_id = node.attrs.get("created_event")
    st = node.attrs.get("start_time")
    if st:
        return datetime.fromisoformat(st), ev_id
    ev = ctx.get_event(ev_id) if ev_id else None
    return (ev.timestamp if ev else node.first_seen), ev_id


def shell_label(n: Node) -> str:
    return f"{n.label}(pid {n.attrs.get('pid')})"


def is_elevation(e: SecurityEvent) -> bool:
    """True for gains of privilege. Events without a direction (older recordings) fall back to the uid check."""
    d = e.metadata.get("direction")
    if d is not None:
        return d == "elevation"
    return e.metadata.get("to_uid") == 0 and e.metadata.get("from_uid") != 0


def chain_text(nodes: list[Node]) -> str:
    return " -> ".join(f"{n.label}({n.attrs.get('pid')})" for n in reversed(nodes))


class UsbShellNetworkRule(Rule):
    rule_id = "SEN-001"
    title = "USB connection followed by shell and outbound network activity"
    description = ("New USB device, then a command shell/interpreter starts, then that shell (or a descendant) opens an "
                   "outbound connection, all within the sequence window. Original plan example rule 1.")
    severity = Severity.HIGH
    triggers = frozenset({EventType.NETWORK_CONNECTION})

    def evaluate(self, event: SecurityEvent, ctx: ContextEngine) -> list[Detection]:
        if event.pid is None or event.metadata.get("direction") != "outbound":
            return []
        process = ctx.process_key_for_event(event)
        if process is None:
            return []
        chain = ctx.ancestry(event.pid, key=process)
        shell = next((n for n in chain if self.cls.is_shell_like(n.label)), None)
        if shell is None:
            return []
        shell_at, shell_ev = node_created_at(ctx, shell)
        if shell_at is None:
            return []
        window = timedelta(seconds=self.cfg.sequence_window_seconds)
        skew = timedelta(seconds=self.cfg.clock_skew_tolerance_seconds)
        usbs = ctx.recent(since=shell_at - window, until=shell_at + skew, event_types=[EventType.USB_CONNECTED])
        if not usbs or event.timestamp - usbs[-1].timestamp > window:
            return []
        usb = usbs[-1]
        gap = (shell_at - usb.timestamp).total_seconds()
        order = (f"{shell_label(shell)} started {gap:.0f}s after USB {usb.target} connected" if gap >= 0 else
                 f"{shell_label(shell)} start and USB {usb.target} connection are within clock tolerance "
                 f"({-gap:.1f}s); order uncertain")
        media = self.cls.from_removable_media(shell.attrs.get("exe"), shell.attrs.get("cmdline"),
                                              *(n.attrs.get("cmdline") for n in chain))
        links = [
            EvidenceLink(f"shell/interpreter executed from removable-media path ({media})", Confidence.INFERRED) if media
            else EvidenceLink(f"{order}; no kernel-level link between device and process", Confidence.TEMPORAL),
            EvidenceLink(f"socket owned by {shell.label}" if shell.attrs.get("pid") == event.pid
                         else f"socket owned by descendant: {chain_text(chain[:chain.index(shell) + 1])}",
                         Confidence.OBSERVED if shell.attrs.get("pid") == event.pid else Confidence.INFERRED),
        ]
        ids = [usb.event_id] + ([shell_ev] if shell_ev else []) + [event.event_id]
        return [Detection(
            rule_id=self.rule_id, title=self.title, severity=self.severity, timestamp=event.timestamp,
            explanation=f"USB {usb.target} -> {shell.label}(pid {shell.attrs.get('pid')}) -> outbound {event.target}",
            event_ids=ids, links=links, anchor_pid=shell.attrs.get("pid"), pids=sorted({shell.attrs.get("pid"), event.pid}),
            uid=shell.attrs.get("uid"), process_name=shell.label, dedup_key=shell.key,
            indicators={"usb_activity": [usb.event_id], "suspicious_process": [shell_ev] if shell_ev else [],
                        "suspicious_network": [event.event_id]})]


class UntrustedPrivilegeSensitiveFileRule(Rule):
    rule_id = "SEN-002"
    title = "Untrusted process gains privileges and sensitive files change"
    description = ("A process launched from an untrusted location (or its descendant) changes privilege, and a sensitive "
                   "file is accessed/modified afterwards. Original plan example rule 2 (High Risk).")
    severity = Severity.CRITICAL
    triggers = FILE_EVENTS | {EventType.PRIVILEGE_CHANGE}

    def evaluate(self, event: SecurityEvent, ctx: ContextEngine) -> list[Detection]:
        if event.event_type in FILE_EVENTS and not self.cls.is_sensitive(event.target):
            return []
        window = timedelta(seconds=self.cfg.privilege_file_window_seconds)
        since = event.timestamp - window
        privs = [p for p in ctx.recent(since=since, event_types=[EventType.PRIVILEGE_CHANGE])
                 if p.pid is not None and is_elevation(p)]
        files = [f for f in ctx.recent(since=since, event_types=FILE_EVENTS) if self.cls.is_sensitive(f.target)]
        if not privs or not files:
            return []
        out: list[Detection] = []
        for p in privs:
            process = ctx.process_key_for_event(p)
            if process is None:
                continue
            chain = ctx.ancestry(p.pid, key=process)
            untrusted = next(((n, why) for n in chain if (why := self.cls.untrusted_location(n.attrs.get("exe")))), None)
            if untrusted is None:
                continue
            unode, why = untrusted
            lineage = {unode.key} | {n.key for n in ctx.descendants(unode.attrs["pid"], key=unode.key)}
            matched: list[tuple[SecurityEvent, Confidence]] = []
            for f in files:
                if f.pid is not None:
                    if ctx.process_key_for_event(f) in lineage:
                        matched.append((f, Confidence.OBSERVED))
                elif p.timestamp <= f.timestamp <= p.timestamp + window:
                    matched.append((f, Confidence.TEMPORAL))
            if not matched:
                continue
            _, u_ev = node_created_at(ctx, unode)
            same = unode.key == process
            links = [EvidenceLink(f"{unode.label}: {why}", Confidence.OBSERVED),
                     EvidenceLink(f"privilege change ({p.metadata.get('mechanism')}, uid {p.metadata.get('from_uid')} -> "
                                  f"{p.metadata.get('to_uid')}) in " + ("the same process" if same else chain_text(chain)),
                                  Confidence.OBSERVED if same else Confidence.INFERRED)]
            best = Confidence.OBSERVED if any(c is Confidence.OBSERVED for _, c in matched) else Confidence.TEMPORAL
            links.append(EvidenceLink(
                f"{len(matched)} sensitive file event(s) " + ("by the same lineage" if best is Confidence.OBSERVED else
                f"within {window.total_seconds():.0f}s after the privilege change; file events carry no PID (inotify)"), best))
            fids = [f.event_id for f, _ in matched]
            out.append(Detection(
                rule_id=self.rule_id, title=self.title, severity=self.severity, timestamp=event.timestamp,
                explanation=f"{unode.label}(pid {unode.attrs.get('pid')}) [{why}] -> privilege change -> "
                            f"{', '.join(sorted({f.target for f, _ in matched}))}",
                event_ids=([u_ev] if u_ev else []) + [p.event_id] + fids, links=links,
                anchor_pid=unode.attrs.get("pid"), pids=sorted(x for x in {unode.attrs.get("pid"), p.pid} if x is not None),
                uid=unode.attrs.get("uid"), process_name=unode.label, dedup_key=unode.key,
                indicators={"suspicious_process": [u_ev] if u_ev else [], "privilege_change": [p.event_id],
                            "sensitive_file_access": fids}))
        return out


class ServiceSpawnsShellRule(Rule):
    rule_id = "SEN-003"
    title = "Service process spawned a shell or administrative utility"
    description = ("A network-facing service (web server, database) has a shell, interpreter, network tool or admin "
                   "utility in its descendants. Concept document policy example.")
    severity = Severity.HIGH
    triggers = frozenset({EventType.PROCESS_CREATED})

    def evaluate(self, event: SecurityEvent, ctx: ContextEngine) -> list[Detection]:
        name = event.process_name
        if event.pid is None or not name or not (self.cls.is_shell_like(name) or name in self.cls.admin):
            return []
        key = ctx.process_key_for_event(event)
        if key is None:
            return []
        chain = ctx.ancestry(event.pid, key=key)
        for depth, anc in enumerate(chain[1 : 1 + self.cfg.service_ancestor_depth], start=1):
            if anc.label in self.cls.servers:
                path = chain[: depth + 1]
                return [Detection(
                    rule_id=self.rule_id, title=self.title, severity=self.severity, timestamp=event.timestamp,
                    explanation=f"{anc.label} -> ... -> {name}: {chain_text(path)}",
                    event_ids=[event.event_id], anchor_pid=event.pid, pids=[n.attrs.get("pid") for n in path],
                    uid=event.uid, process_name=name, dedup_key=f"{anc.key}:{key}:{name}",
                    links=[EvidenceLink(f"process ancestry {chain_text(path)}",
                                        Confidence.OBSERVED if depth == 1 else Confidence.INFERRED)],
                    indicators={"suspicious_process": [event.event_id]})]
        return []


class MassFileModificationRule(Rule):
    rule_id = "SEN-004"
    title = "Mass file modification (ransomware-like pattern)"
    description = "Many distinct files changed under one watched tree within a short window."
    severity = Severity.HIGH
    triggers = frozenset({EventType.FILE_CREATED, EventType.FILE_MODIFIED, EventType.FILE_RENAMED, EventType.FILE_DELETED})

    def __init__(self, cfg, classifier) -> None:
        super().__init__(cfg, classifier)
        # Audit B4: per-root sliding window. Scanning the whole context window on every file event was
        # quadratic - and slowest exactly during the burst this rule exists to catch.
        self._windows: dict[str, deque[SecurityEvent]] = {}
        self._paths: dict[str, Counter[str]] = {}
        self._reported: dict[str, int] = {}

    def evaluate(self, event: SecurityEvent, ctx: ContextEngine) -> list[Detection]:
        if not event.target:
            return []
        root = event.metadata.get("watch_root") or os.path.dirname(event.target)
        since = event.timestamp - timedelta(seconds=self.cfg.mass_modification_window_seconds)
        win = self._windows.setdefault(root, deque())
        counts = self._paths.setdefault(root, Counter())
        win.append(event)
        counts[event.target] += 1
        while win and win[0].timestamp < since:
            old = win.popleft()
            counts[old.target] -= 1
            if counts[old.target] <= 0:
                del counts[old.target]
        if not win:
            self._windows.pop(root, None); self._paths.pop(root, None); self._reported.pop(root, None)
            return []
        threshold = self.cfg.mass_modification_threshold
        n = len(counts)
        if n < threshold:
            self._reported.pop(root, None)
            return []
        # report when the threshold is crossed, then once per further `threshold` distinct files (bounded updates)
        last = self._reported.get(root)
        if last is not None and n < last + threshold:
            return []
        self._reported[root] = n
        evs = list(win)
        paths = set(counts)
        renamed = sum(1 for e in evs if e.event_type is EventType.FILE_RENAMED)
        attributed = {e.pid for e in evs if e.pid is not None}
        return [Detection(
            rule_id=self.rule_id, title=self.title, severity=self.severity, timestamp=event.timestamp,
            explanation=f"{len(paths)} distinct files changed under {root} in "
                        f"{self.cfg.mass_modification_window_seconds:.0f}s ({renamed} renames)",
            event_ids=[e.event_id for e in evs][-200:], dedup_key=root,
            anchor_pid=next(iter(attributed)) if len(attributed) == 1 else None, pids=sorted(attributed),
            links=[EvidenceLink(f"{len(paths)} file changes observed via inotify", Confidence.OBSERVED),
                   EvidenceLink("responsible process: " + (f"pid {sorted(attributed)}" if attributed else
                                "unknown (inotify provides no PID)"),
                                Confidence.OBSERVED if attributed else Confidence.TEMPORAL)],
            indicators={"mass_file_modification": [e.event_id for e in evs][-200:]})]


class ShellExternalConnectionRule(Rule):
    rule_id = "SEN-005"
    title = "Shell, interpreter or network tool opened an external connection"
    description = "Possible reverse shell / command-and-control indicator. Requires a PID-attributed socket."
    severity = Severity.MEDIUM
    triggers = frozenset({EventType.NETWORK_CONNECTION})

    def evaluate(self, event: SecurityEvent, ctx: ContextEngine) -> list[Detection]:
        if event.pid is None or event.metadata.get("direction") != "outbound" or not self.cls.external(event):
            return []
        key = ctx.process_key_for_event(event)
        node = ctx.graph.nodes.get(key) if key is not None else None
        name = (node.label if node else None) or event.process_name
        if not self.cls.is_shell_like(name):
            return []
        _, created = node_created_at(ctx, node) if node else (None, None)
        return [Detection(
            rule_id=self.rule_id, title=self.title, severity=self.severity, timestamp=event.timestamp,
            explanation=f"{name}(pid {event.pid}) -> {event.target} ({event.metadata.get('remote_scope')})",
            event_ids=([created] if created else []) + [event.event_id], anchor_pid=event.pid, pids=[event.pid],
            uid=event.uid, process_name=name, dedup_key=f"{key or event.event_id}:{event.target}",
            links=[EvidenceLink("socket inode found in the process's fd table", Confidence.OBSERVED)],
            indicators={"suspicious_process": [created] if created else [], "suspicious_network": [event.event_id]})]


class UntrustedExecutionRule(Rule):
    rule_id = "SEN-006"
    title = "Execution from an untrusted location"
    description = "A binary was executed from a world-writable or temporary location (e.g. /tmp, /dev/shm)."
    severity = Severity.LOW
    triggers = frozenset({EventType.PROCESS_CREATED})

    def evaluate(self, event: SecurityEvent, ctx: ContextEngine) -> list[Detection]:
        why = self.cls.untrusted_location(event.metadata.get("exe"))
        if event.pid is None or not why:
            return []
        key = ctx.process_key_for_event(event)
        return [Detection(
            rule_id=self.rule_id, title=self.title, severity=self.severity, timestamp=event.timestamp,
            explanation=f"{event.process_name}(pid {event.pid}): {why}", event_ids=[event.event_id],
            anchor_pid=event.pid, pids=[event.pid], uid=event.uid, process_name=event.process_name,
            dedup_key=key or event.event_id,
            links=[EvidenceLink(f"/proc/{event.pid}/exe = {event.metadata.get('exe')}", Confidence.OBSERVED)],
            indicators={"suspicious_process": [event.event_id]})]


class UnexpectedPrivilegeChangeRule(Rule):
    rule_id = "SEN-007"
    title = "Unexpected privilege elevation to root"
    description = "A process not on the expected-privileged list obtained effective UID 0."
    severity = Severity.HIGH
    triggers = frozenset({EventType.PRIVILEGE_CHANGE})

    def evaluate(self, event: SecurityEvent, ctx: ContextEngine) -> list[Detection]:
        if event.pid is None or event.metadata.get("to_uid") != 0 or event.metadata.get("from_uid") == 0:
            return []
        name = event.process_name
        if name in self.cls.expected_priv:
            return []
        key = ctx.process_key_for_event(event)
        return [Detection(
            rule_id=self.rule_id, title=self.title, severity=self.severity, timestamp=event.timestamp,
            explanation=f"{name}(pid {event.pid}) uid {event.metadata.get('from_uid')} -> 0 via "
                        f"{event.metadata.get('mechanism')}",
            event_ids=[event.event_id], anchor_pid=event.pid, pids=[event.pid], uid=event.uid, process_name=name,
            dedup_key=key or event.event_id,
            links=[EvidenceLink("credential change observed in /proc/<pid>/status", Confidence.OBSERVED)],
            indicators={"privilege_change": [event.event_id], "suspicious_process": [event.event_id]})]


BUILTIN_RULES: list[type[Rule]] = [
    UsbShellNetworkRule, UntrustedPrivilegeSensitiveFileRule, ServiceSpawnsShellRule, MassFileModificationRule,
    ShellExternalConnectionRule, UntrustedExecutionRule, UnexpectedPrivilegeChangeRule,
]
