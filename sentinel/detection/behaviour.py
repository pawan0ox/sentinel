"""Opt-in contextual hypotheses with explicit relationship provenance."""
from __future__ import annotations

from collections import OrderedDict
from dataclasses import dataclass
from datetime import datetime

from ..config import DetectionConfig
from ..context.behaviour import BehaviourHistory, Fact, FILE_WRITES
from ..context.graph import Confidence
from ..schema import EventType as Kind, SecurityEvent
from .base import Classifier, Detection, EvidenceLink, Severity


@dataclass(frozen=True)
class Hypothesis:
    title: str
    severity: Severity
    indicators: tuple[str, ...]
    basis: str
    limitation: str


RULES = {
    "SEN-101": Hypothesis("Removable-device executable observed", Severity.MEDIUM,
                          ("usb_activity", "suspicious_process"),
                          "A verified device identity links the executable observation to an earlier attachment.",
                          "The person who initiated either activity is unknown."),
    "SEN-103": Hypothesis("Writable shell observed under a service", Severity.HIGH,
                          ("suspicious_process", "suspicious_process"),
                          "The exact parent identity on the child matches an earlier service process observation.",
                          "Legitimate service maintenance can exhibit this sequence."),
    "SEN-104": Hypothesis("Writable executable followed by repeated sensitive file changes", Severity.HIGH,
                          ("suspicious_process", "sensitive_file_access", "sensitive_file_access"),
                          "Two distinct sensitive paths have writes attributed to the same exact process as the executable.",
                          "File contents, user intent and change authorization are unavailable."),
    "SEN-105": Hypothesis("Writable shell followed by attributed outbound activity", Severity.HIGH,
                          ("suspicious_process", "suspicious_network"),
                          "The newly observed outbound connection and shell execution share a verified process identity.",
                          "Network payload and destination reputation are unavailable."),
    "SEN-106": Hypothesis("Observed writable file later executed", Severity.MEDIUM,
                          ("suspicious_process", "suspicious_process"),
                          "A verified file identity links the creation and later executable observations.",
                          "The file producer is unknown unless independently attributed."),
    "SEN-107": Hypothesis("Writable executable followed by unexpected elevation", Severity.HIGH,
                          ("suspicious_process", "privilege_change"),
                          "A recorded change from a non-root UID to root follows execution under the same exact identity.",
                          "The authorization and mechanism for the elevation are unavailable."),
}


class BehaviourDetector:
    def __init__(self, config: DetectionConfig, classifier: Classifier):
        self.config = config
        self.classifier = classifier
        self.history = BehaviourHistory(config.behaviour)
        self.enabled = {key: rule for key, rule in RULES.items() if key not in config.disabled_rules}
        self.recent_alerts: OrderedDict[tuple, datetime] = OrderedDict()
        self.suppressed = 0

    def describe(self) -> list[dict]:
        return [{"rule_id": key, "title": rule.title, "severity": rule.severity.value,
                 "description": rule.basis, "triggers": ["contextual.evidence"]}
                for key, rule in self.enabled.items()]

    def handle(self, event: SecurityEvent) -> list[Detection]:
        fact = self.history.add(event)
        if fact is None or fact.kind in (Kind.PROCESS_EXITED, Kind.USB_DISCONNECTED):
            return []
        possible = {other.event_id: other for key in fact.keys() if key[0] != "pid"
                    for other in self.history.related(key) if other.kind is Kind.PROCESS_CREATED}
        out = []
        for run in sorted(possible.values(), key=lambda f: (f.timestamp, f.event_id)):
            if run.identity and (self.classifier.untrusted_location(run.exe) or run.device_id):
                for rule_id, chain, confidence in self._matches(run):
                    if fact in chain:
                        detected = self._detection(rule_id, run, chain, confidence)
                        if detected:
                            out.append(detected)
        return out

    def _matches(self, run: Fact):
        same = self.history.related(("process", run.identity))
        writable = self.classifier.untrusted_location(run.exe)
        shell = self.classifier.is_shell_like(run.actor)
        if writable and shell and run.parent:
            parents = self.history.related(("process", run.parent))
            parent = max((p for p in parents if p.identity == run.parent and p.before(run)
                          and p.kind in (Kind.PROCESS_CREATED, Kind.PROCESS_OBSERVED)),
                         key=lambda p: (p.timestamp, p.event_id), default=None)
            if parent and parent.actor in self.classifier.servers and self.history.valid_at(parent, run.timestamp):
                yield "SEN-103", (parent, run), Confidence.OBSERVED
        if writable:
            writes = {}
            for item in sorted(same, key=lambda f: (f.timestamp, f.event_id)):
                if item.identity != run.identity or not run.before(item):
                    continue
                if (shell and item.kind is Kind.NETWORK_CONNECTION
                        and (item.outbound or self.config.include_loopback_as_external)):
                    yield "SEN-105", (run, item), Confidence.OBSERVED
                if (item.kind is Kind.PRIVILEGE_CHANGE and item.from_uid not in (None, 0) and item.to_uid == 0
                        and run.actor and run.actor not in self.classifier.expected_priv):
                    yield "SEN-107", (run, item), Confidence.OBSERVED
                if item.kind in FILE_WRITES and self.classifier.is_sensitive(item.target):
                    writes.setdefault(item.target, item)
            if len(writes) >= 2:
                yield "SEN-104", (run, *list(writes.values())[:2]), Confidence.OBSERVED
        if writable and run.file_id and run.exe:
            for item in self.history.related(("file", run.file_id)):
                if item.kind is Kind.FILE_CREATED and item.target == run.exe and item.before(run):
                    yield "SEN-106", (item, run), Confidence.INFERRED
        if run.device_id and run.exe and any(
                run.exe.startswith(p.rstrip("/") + "/") for p in self.classifier.removable if p):
            devices = self.history.related(("device", run.device_id))
            latest = max((d for d in devices if d.kind in (Kind.USB_CONNECTED, Kind.USB_DISCONNECTED) and d.before(run)),
                         key=lambda d: (d.timestamp, d.event_id), default=None)
            if latest and latest.kind is Kind.USB_CONNECTED:
                yield "SEN-101", (latest, run), Confidence.INFERRED

    def _detection(self, rule_id: str, run: Fact, chain: tuple[Fact, ...], confidence: Confidence) -> Detection | None:
        rule = self.enabled.get(rule_id)
        end = chain[-1].timestamp
        if rule is None or end - chain[0].timestamp > self.history.window or not self.history.valid_at(run, end):
            return None
        key = (rule_id, run.generation, run.identity)
        previous = self.recent_alerts.get(key)
        if previous is not None and end - previous <= self.history.window:
            self.suppressed += 1
            return None
        if previous is None and len(self.recent_alerts) >= self.config.behaviour.max_facts:
            floor = self.history.latest - self.history.window
            obsolete = [k for k, t in self.recent_alerts.items() if t < floor or k[1] != run.generation]
            for stale in obsolete:
                del self.recent_alerts[stale]
            if len(self.recent_alerts) >= self.config.behaviour.max_facts:
                self.suppressed += 1
                return None
        self.recent_alerts[key] = end
        pid, start = run.identity
        ids = [f.event_id for f in chain]
        # Score each indicator using a single corroborating event within this detection.
        indicators = {indicator: [f.event_id] for indicator, f in zip(rule.indicators, chain, strict=True)}
        context = {"identity": f"process:{pid}:{start}", "continuity_generation": run.generation,
                   "window_seconds": self.config.behaviour.window_seconds,
                   "evidence_quality": confidence.value, "time_basis": "observation receipt time",
                   "stages": [{"event_id": f.event_id, "kind": f.kind.value, "observed_at": f.timestamp.isoformat()}
                              for f in chain],
                   "limitations": [rule.limitation, "Receipt ordering does not establish causation."]}
        return Detection(rule_id=rule_id, title=rule.title, severity=rule.severity, timestamp=end,
                         explanation=rule.basis, event_ids=ids, indicators=indicators,
                         anchor_pid=pid, pids=[pid], uid=run.uid, process_name=run.actor,
                         dedup_key=f"{pid}:{start}:{run.generation}", links=[EvidenceLink(rule.basis, confidence)],
                         behavioural_context=context)

    def snapshot(self) -> dict:
        h = self.history
        return {"facts": len(h.facts), "capacity": h.capacity, "index_keys": len(h.index),
                "alert_keys": len(self.recent_alerts), "evicted": h.evictions,
                "unqualified": h.unqualified, "duplicates": h.duplicates}
