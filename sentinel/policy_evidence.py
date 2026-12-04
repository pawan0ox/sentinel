"""Evaluate opt-in policy against the retained, attributed incident evidence."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Callable

from .config import EvidencePolicyConfig
from .context.behaviour import continuity_uncertain, exact_identity
from .incidents import Incident
from .schema import EventType, SecurityEvent

MAX_DETECTIONS = 24
MAX_STAGES = 8


@dataclass(frozen=True)
class EvidenceView:
    event: Callable[[str], SecurityEvent | None]
    healthy_sources: frozenset[str]
    generation: int | None
    session: str


def anchor_identity(inc: Incident) -> tuple[int, int] | None:
    if type(inc.anchor_pid) is not int or not 1 < inc.anchor_pid <= 2**31 - 1:
        return None
    values = (inc.anchor_key or "").split(":")
    if len(values) != 3 or values[:2] != ["process", str(inc.anchor_pid)]:
        return None
    start = values[2]
    if not (len(start) <= 20 and start.isascii() and start.isdecimal()):
        return None
    return inc.anchor_pid, int(start)


def assess_evidence(inc: Incident, cfg: EvidencePolicyConfig, view: EvidenceView, now: datetime) -> dict:
    """Return a recommendation and its scoped proof. Never call a responder."""
    score = inc.score.total if inc.score else 0.0
    reasons = set()
    identity = anchor_identity(inc)
    if score < cfg.simulation_score:
        reasons.add("below_simulation_score")
    if identity is None:
        reasons.add("target_identity_unverified")
    if view.generation is None:
        reasons.add("continuity_unavailable")
    if "process_events" not in view.healthy_sources:
        reasons.add("process_collector_unhealthy")
    old = now - timedelta(seconds=cfg.evidence_max_age_seconds)
    supporting_rules: set[str] = set()
    related: dict[str, SecurityEvent] = {}

    # Phase 4 already bounds contextual episodes. Reject an unexpectedly large
    # incident instead of selecting a favorable subset of contradictory facts.
    if len(inc.detections) > MAX_DETECTIONS or len(inc.event_ids) > MAX_DETECTIONS * MAX_STAGES:
        reasons.add("evidence_limit")
    elif identity is not None and view.generation is not None:
        for det in inc.detections:
            context = det.get("behavioural_context") or {}
            if context.get("identity") != inc.anchor_key:
                reasons.add("unverified_contextual_relationship")
                continue
            if context.get("continuity_generation") != view.generation:
                reasons.add("continuity_changed")
                continue
            if context.get("evidence_quality") != "observed" or det.get("confidence", 0) < cfg.minimum_confidence:
                reasons.add("insufficient_evidence_quality")
                continue
            ids = det.get("event_ids", [])
            stages = context.get("stages", [])
            if (not 2 <= len(ids) <= MAX_STAGES or len(ids) != len(set(ids))
                    or len(stages) != len(ids) or [stage.get("event_id") for stage in stages] != ids
                    or not set(ids).issubset(inc.event_ids)):
                reasons.add("incomplete_evidence")
                continue
            events = [view.event(eid) for eid in ids]
            if any(e is None for e in events):
                reasons.add("incomplete_evidence")
                continue
            if [e.timestamp for e in events] != sorted(e.timestamp for e in events):
                reasons.add("contradictory_event_order")
                continue
            if any(not old <= e.timestamp <= now for e in events):
                reasons.add("evidence_expired_or_future")
                continue
            if any(e.source not in view.healthy_sources for e in events):
                reasons.add("supporting_collector_unhealthy")
                continue
            if any(continuity_uncertain(e) or e.metadata.get("continuity_generation") != view.generation for e in events):
                reasons.add("continuity_changed")
                continue
            anchors = [e for e in events if exact_identity(e) == identity]
            if not anchors or any(
                exact_identity(e) != identity and (
                    exact_identity(e) is None or e.event_type not in (EventType.PROCESS_CREATED, EventType.PROCESS_OBSERVED)
                    or not any(child.event_type == EventType.PROCESS_CREATED and child.ppid == e.pid and
                    child.metadata.get("parent_starttime") == exact_identity(e)[1]
                    and e.timestamp < child.timestamp for child in anchors)
                ) for e in events
            ):
                reasons.add("contradictory_or_unverified_identity")
                continue
            if any(e.timestamp.isoformat() != stage.get("observed_at") or e.event_type.value != stage.get("kind")
                   for e, stage in zip(events, stages, strict=True)):
                reasons.add("stage_provenance_mismatch")
                continue
            related.update((e.event_id, e) for e in events)
            supporting_rules.add(det["rule_id"])

    distinct = {(e.event_type, e.timestamp, e.pid, e.target) for e in related.values()}
    if len(supporting_rules) < 2 or len(distinct) < 3:
        reasons.add("independent_corroboration_required")
    recommendation = "simulate_containment" if not reasons else "review" if score >= cfg.review_score else "observe"
    return {
        "recommendation": recommendation, "restrictions": sorted(reasons),
        "evidence_ids": sorted(related), "supporting_rules": sorted(supporting_rules),
        "target_key": inc.anchor_key if identity else None, "continuity_generation": view.generation,
        "session": view.session, "requirements": ["confirmed incident", "separate approval", "current exact target"],
        "thresholds": {"review_score": cfg.review_score, "simulation_score": cfg.simulation_score,
                       "minimum_confidence": cfg.minimum_confidence, "max_evidence_age_s": cfg.evidence_max_age_seconds,
                       "approval_seconds": cfg.approval_seconds},
    }
