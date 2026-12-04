"""Incident Engine.

Turns correlated detections into trackable security cases
(Events -> Correlation -> Threat Score -> Incident).

Correlation of a new detection into an existing open incident requires
evidence, never time alone:
  1. shared process  - the detection involves a PID already in the incident;
  2. process lineage - the detection's anchor process is an observed ancestor or
                       descendant of the incident's anchor (Context Graph);
  3. same unattributed subject - for detections without a process (e.g. inotify
                       mass modification), the same rule and dedup subject.
The reason for every merge is written to the incident timeline.

Lifecycle: OBSERVED -> SUSPICIOUS -> CONFIRMED -> CONTAINED -> RESOLVED.
The engine itself only ever moves OBSERVED -> SUSPICIOUS (score threshold).
CONFIRMED is an analyst decision and is never set automatically. CONTAINED is
set only by an analyst or after an *executed* containment action.
"""
from __future__ import annotations

import logging
import threading
import uuid
from contextlib import contextmanager
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import Enum
from typing import Any

from .config import IncidentConfig
from .context import ContextEngine
from .detection import Detection
from .scoring import Band, IndicatorEvidence, ThreatScore, ThreatScorer
from .schema import utcnow

log = logging.getLogger("sentinel.incidents")


class IncidentStatus(str, Enum):
    OBSERVED = "observed"
    SUSPICIOUS = "suspicious"
    CONFIRMED = "confirmed"
    CONTAINED = "contained"
    RESOLVED = "resolved"


ALLOWED_TRANSITIONS: dict[IncidentStatus, set[IncidentStatus]] = {
    IncidentStatus.OBSERVED: {IncidentStatus.SUSPICIOUS, IncidentStatus.RESOLVED},
    IncidentStatus.SUSPICIOUS: {IncidentStatus.CONFIRMED, IncidentStatus.CONTAINED, IncidentStatus.RESOLVED},
    IncidentStatus.CONFIRMED: {IncidentStatus.CONTAINED, IncidentStatus.RESOLVED},
    IncidentStatus.CONTAINED: {IncidentStatus.RESOLVED},
    IncidentStatus.RESOLVED: set(),
}


class TransitionError(ValueError):
    pass


@dataclass
class Incident:
    incident_id: str
    title: str
    created_at: datetime
    start_time: datetime
    end_time: datetime
    status: IncidentStatus = IncidentStatus.OBSERVED
    anchor_pid: int | None = None
    anchor_key: str | None = None
    subject_key: str | None = None
    process_name: str | None = None
    uid: int | None = None
    pids: set[int] = field(default_factory=set)
    process_keys: set[str] = field(default_factory=set)
    event_ids: list[str] = field(default_factory=list)
    detections: list[dict[str, Any]] = field(default_factory=list)
    evidence: list[IndicatorEvidence] = field(default_factory=list)
    score: ThreatScore | None = None
    history: list[dict[str, Any]] = field(default_factory=list)
    timeline: list[dict[str, Any]] = field(default_factory=list)
    updated_at: datetime = field(default_factory=utcnow)

    @property
    def band(self) -> Band:
        return self.score.band if self.score else Band.NORMAL

    @property
    def rule_ids(self) -> list[str]:
        return sorted({d["rule_id"] for d in self.detections})

    @property
    def confidence(self) -> float:
        return round(max((d["confidence"] for d in self.detections), default=0.0), 3)

    @property
    def is_open(self) -> bool:
        return self.status is not IncidentStatus.RESOLVED

    def to_dict(self) -> dict[str, Any]:
        return {
            "incident_id": self.incident_id, "title": self.title, "status": self.status.value,
            "created_at": self.created_at.isoformat(), "updated_at": self.updated_at.isoformat(),
            "start_time": self.start_time.isoformat(), "end_time": self.end_time.isoformat(),
            "anchor_pid": self.anchor_pid, "anchor_key": self.anchor_key, "subject_key": self.subject_key,
            "process_name": self.process_name, "uid": self.uid,
            "pids": sorted(self.pids), "process_keys": sorted(self.process_keys), "event_ids": self.event_ids, "rule_ids": self.rule_ids,
            "detections": self.detections, "score": self.score.to_dict() if self.score else None,
            "severity": self.band.value, "confidence": self.confidence,
            "history": self.history, "timeline": sorted(self.timeline, key=lambda t: t["timestamp"]),
        }


def incident_from_dict(d: dict[str, Any], scorer: ThreatScorer) -> Incident:
    """Rebuild an Incident from its stored form (restart recovery). Evidence is re-derived from detections."""
    ts = datetime.fromisoformat
    inc = Incident(
        incident_id=d["incident_id"], title=d["title"], created_at=ts(d["created_at"]), start_time=ts(d["start_time"]),
        end_time=ts(d["end_time"]), status=IncidentStatus(d["status"]), anchor_pid=d.get("anchor_pid"),
        anchor_key=d.get("anchor_key"), subject_key=d.get("subject_key"), process_name=d.get("process_name"),
        uid=d.get("uid"), pids=set(d.get("pids", [])), process_keys=set(d.get("process_keys", [])),
        event_ids=list(d.get("event_ids", [])), detections=list(d.get("detections", [])),
        history=list(d.get("history", [])), timeline=list(d.get("timeline", [])), updated_at=ts(d["updated_at"]))
    for det in inc.detections:
        for ind, ids in det.get("indicators", {}).items():
            inc.evidence.append(IndicatorEvidence(ind, frozenset(i for i in ids if i), det["detection_id"],
                                                  det.get("confidence", 1.0), ts(det["timestamp"])))
    inc.score = scorer.score(inc.evidence, now=inc.end_time)
    return inc


Listener = Callable[[Incident, str], None]


class IncidentEngine:
    def __init__(self, cfg: IncidentConfig, scorer: ThreatScorer, ctx: ContextEngine) -> None:
        self.cfg = cfg
        self.scorer = scorer
        self.ctx = ctx
        self.incidents: dict[str, Incident] = {}
        self._restored_contextual: set[str] = set()
        self.listeners: list[Listener] = []
        self._lock = threading.RLock()
        self.listener_errors = 0

    def add_listener(self, fn: Listener) -> None:
        self.listeners.append(fn)

    def separate_behaviour_episodes(self) -> None:
        with self._lock:
            self._restored_contextual.update(i.incident_id for i in self.incidents.values()
                                             if i.detections and "behavioural_context" in i.detections[0])

    def _notify(self, inc: Incident, change: str) -> None:
        for fn in self.listeners:
            try:
                fn(inc, change)
            except Exception:
                self.listener_errors += 1
                log.exception("incident listener failed")

    # ------------------------------------------------------------ correlation
    def _match(self, d: Detection) -> tuple[Incident | None, str]:
        if d.behavioural_context is not None:
            return self._match_behaviour(d)
        idle = timedelta(seconds=self.cfg.inactivity_close_seconds)
        candidates = [i for i in self.incidents.values() if i.is_open and d.timestamp - i.end_time <= idle
                      and not any("behavioural_context" in det for det in i.detections)]
        keys = self._identities(d)
        anchor_key = self._anchor_key(d)
        for inc in sorted(candidates, key=lambda i: i.end_time, reverse=True):
            shared = keys & inc.process_keys  # audit I1: identity (pid, starttime), not a bare - reusable - pid
            if shared:
                return inc, f"shares process(es) {sorted(shared)}"
            anchor_alive = inc.anchor_key is not None and self.ctx.process_key(inc.anchor_pid) == inc.anchor_key
            if (d.anchor_pid is not None and inc.anchor_pid is not None and anchor_alive and anchor_key is not None
                    and self.ctx.process_key(d.anchor_pid) == anchor_key):
                corr = self.ctx.correlate_processes(inc.anchor_pid, d.anchor_pid)
                if corr.related:
                    return inc, f"process lineage: {corr.basis} ({corr.confidence.value})"
            if d.anchor_pid is None and not d.pids and inc.subject_key == f"{d.rule_id}:{d.dedup_key}":
                return inc, f"same unattributed subject {d.dedup_key}"
        return None, ""

    def _match_behaviour(self, d: Detection) -> tuple[Incident | None, str]:
        context = d.behavioural_context
        window = timedelta(seconds=context["window_seconds"])
        start = datetime.fromisoformat(context["stages"][0]["observed_at"])
        for inc in reversed(self.incidents.values()):
            if (not inc.is_open or inc.anchor_key != context["identity"]
                    or inc.incident_id in self._restored_contextual or not inc.detections):
                continue
            existing = inc.detections[0].get("behavioural_context")
            if (existing is not None and existing["continuity_generation"] == context["continuity_generation"]
                    and d.rule_id not in inc.rule_ids and
                    max(d.timestamp, inc.end_time) - min(inc.start_time, start) <= window):
                return inc, "same exact process and continuity episode"
        return None, ""

    def _identity_for_detection(self, d: Detection, pid: int) -> str | None:
        evidence = [e for eid in d.event_ids if (e := self.ctx.get_event(eid)) is not None]
        subjects = [e for e in evidence if e.pid == pid]
        if subjects:
            keys = {self.ctx.process_key_for_event(e) for e in subjects}
            return next(iter(keys)) if len(keys) == 1 else None
        # Resolve ancestors of the actual evidence node, even after its PID was reused.
        ancestors = {n.key for e in evidence if e.pid is not None
                     if (key := self.ctx.process_key_for_event(e)) is not None
                     for n in self.ctx.ancestry(e.pid, key=key)[1:] if n.attrs.get("pid") == pid}
        return next(iter(ancestors)) if len(ancestors) == 1 else None

    def _anchor_key(self, d: Detection) -> str | None:
        if d.behavioural_context is not None:
            return d.behavioural_context["identity"]
        return self._identity_for_detection(d, d.anchor_pid) if d.anchor_pid is not None else None

    def _identities(self, d: Detection) -> set[str]:
        if d.behavioural_context is not None:
            return {d.behavioural_context["identity"]}
        return {k for p in d.pids if p is not None and (k := self._identity_for_detection(d, p))}

    def _summary(self, event_id: str) -> dict[str, Any]:
        e = self.ctx.get_event(event_id)
        if e is None:
            return {"event_id": event_id, "timestamp": None, "event_type": None, "summary": "(event no longer in context window)"}
        who = f"{e.process_name or '?'}({e.pid})" if e.pid is not None else "unattributed"
        return {"event_id": e.event_id, "timestamp": e.timestamp.isoformat(), "event_type": e.event_type.value,
                "summary": f"{e.event_type.value}: {who}" + (f" -> {e.target}" if e.target else "")}

    # ------------------------------------------------------------ ingest
    def on_detection(self, d: Detection) -> Incident:
        with self._lock:
            inc, reason = self._match(d)
            change = "updated"
            if inc is None:
                change = "created"
                inc = Incident(incident_id=uuid.uuid4().hex[:16], title=d.title, created_at=utcnow(),
                               start_time=d.timestamp, end_time=d.timestamp, anchor_pid=d.anchor_pid,
                               anchor_key=self._anchor_key(d),
                               subject_key=f"{d.rule_id}:{d.dedup_key}" if d.anchor_pid is None and not d.pids else None,
                               process_name=d.process_name, uid=d.uid)
                inc.history.append({"from": None, "to": IncidentStatus.OBSERVED.value, "at": utcnow().isoformat(),
                                    "actor": "system", "reason": f"created from {d.rule_id}"})
                self.incidents[inc.incident_id] = inc
                reason = "new incident"
            self._add(inc, d, reason)
            self._auto_promote(inc)
            self._notify(inc, change)
            return inc

    def _add(self, inc: Incident, d: Detection, reason: str) -> None:
        inc.detections.append({**d.to_dict(), "correlation": reason})
        inc.pids |= {p for p in d.pids if p is not None}
        inc.process_keys |= self._identities(d)
        if inc.anchor_pid is None and d.anchor_pid is not None:
            inc.anchor_pid, inc.process_name, inc.uid = d.anchor_pid, d.process_name, d.uid
            inc.anchor_key = self._anchor_key(d)
        order = ["low", "medium", "high", "critical"]
        if all(order.index(d.severity.value) > order.index(x["severity"]) for x in inc.detections[:-1]):
            inc.title = d.title  # title follows the most severe detection
        known = set(inc.event_ids)
        times = [d.timestamp]
        stage_times = {stage["event_id"]: stage["observed_at"]
                       for stage in (d.behavioural_context or {}).get("stages", ())}
        for eid in d.event_ids:
            if eid and eid not in known:
                inc.event_ids.append(eid)
                known.add(eid)
                s = self._summary(eid)
                stamp = s["timestamp"] or stage_times.get(eid)
                inc.timeline.append({**s, "timestamp": stamp or d.timestamp.isoformat(),
                                     "detection_id": d.detection_id, "kind": "event"})
                if stamp:
                    times.append(datetime.fromisoformat(stamp))
        inc.timeline.append({"timestamp": d.timestamp.isoformat(), "kind": "detection", "detection_id": d.detection_id,
                             "event_id": None, "event_type": None,
                             "summary": f"[{d.rule_id}] {d.title} - {d.explanation} (correlation: {reason})"})
        for ind, ids in d.indicators.items():
            inc.evidence.append(IndicatorEvidence(ind, frozenset(i for i in ids if i), d.detection_id, d.confidence, d.timestamp))
        inc.start_time = min([inc.start_time, *times])
        inc.end_time = max([inc.end_time, *times])
        inc.score = self.scorer.score(inc.evidence, now=inc.end_time)
        inc.updated_at = utcnow()

    def _auto_promote(self, inc: Incident) -> None:
        if inc.status is IncidentStatus.OBSERVED and inc.band.rank >= Band.SUSPICIOUS.rank:
            self._set(inc, IncidentStatus.SUSPICIOUS, "system",
                      f"threat score {inc.score.total:.1f} reached band {inc.band.value}")

    # ------------------------------------------------------------ lifecycle
    def _set(self, inc: Incident, to: IncidentStatus, actor: str, reason: str) -> None:
        inc.history.append({"from": inc.status.value, "to": to.value, "at": utcnow().isoformat(), "actor": actor,
                            "reason": reason})
        inc.timeline.append({"timestamp": utcnow().isoformat(), "kind": "status", "event_id": None, "event_type": None,
                             "detection_id": None, "summary": f"status {inc.status.value} -> {to.value} by {actor}: {reason}"})
        inc.status = to
        inc.updated_at = utcnow()

    def transition(self, incident_id: str, to: IncidentStatus | str, actor: str, reason: str) -> Incident:
        with self._lock:
            inc = self.incidents.get(incident_id)
            if inc is None:
                raise KeyError(incident_id)
            to = IncidentStatus(to)
            if not actor or actor == "system":
                raise TransitionError("manual transitions require a named actor")
            if not reason or not reason.strip():
                raise TransitionError("a reason is required for every manual transition")
            if to not in ALLOWED_TRANSITIONS[inc.status]:
                raise TransitionError(f"cannot move {inc.status.value} -> {to.value}")
            self._set(inc, to, actor, reason.strip())
            self._notify(inc, "status")
            return inc

    def mark_contained(self, incident_id: str, reason: str) -> Incident | None:
        """Called by the response layer only after a containment action actually executed."""
        with self._lock:
            inc = self.incidents.get(incident_id)
            if inc is None or IncidentStatus.CONTAINED not in ALLOWED_TRANSITIONS[inc.status]:
                return inc
            self._set(inc, IncidentStatus.CONTAINED, "response", reason)
            self._notify(inc, "status")
            return inc

    def restore(self, rows: list[dict[str, Any]]) -> int:
        """Load open incidents persisted by a previous run so lifecycle and correlation continue.

        Note: the in-memory Context Graph is *not* persisted, so lineage-based merging into a restored
        incident only works for processes observed again after restart; identity-key merging still works.
        """
        n = 0
        with self._lock:
            for r in rows:
                if r.get("status") == IncidentStatus.RESOLVED.value or r["incident_id"] in self.incidents:
                    continue
                try:
                    self.incidents[r["incident_id"]] = incident_from_dict(r, self.scorer)
                    if any("behavioural_context" in d for d in r.get("detections", [])):
                        self._restored_contextual.add(r["incident_id"])
                    n += 1
                except (KeyError, ValueError, TypeError):
                    log.exception("could not restore incident %s", r.get("incident_id"))
        return n

    def get(self, incident_id: str) -> Incident | None:
        return self.incidents.get(incident_id)

    @contextmanager
    def locked_incident(self, incident_id: str):
        with self._lock:
            yield self.incidents.get(incident_id)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            by_status: dict[str, int] = {}
            for i in self.incidents.values():
                by_status[i.status.value] = by_status.get(i.status.value, 0) + 1
            return {"total": len(self.incidents), "by_status": by_status}
