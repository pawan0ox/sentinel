"""Threat Scoring Engine.

Converts accumulated, evidence-backed indicators into a bounded risk value.
Weights and bands are experimental configuration, not probabilities.

For each indicator present in an incident:

    points = weight
             * (1 + repeat_increment * min(distinct_events - 1, max_repeats))   # duplicates don't stack linearly
             * (floor + (1 - floor) * best_confidence)                          # optional confidence weighting
             * 0.5 ** (age_of_latest_evidence / half_life)                      # optional decay

    total = min(cap, sum(points))

Each indicator is counted once however many detections report it; the same
supporting event is never counted twice.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from .config import ScoringConfig


class Band(str, Enum):
    NORMAL = "normal"
    SUSPICIOUS = "suspicious"
    HIGH_RISK = "high_risk"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return ["normal", "suspicious", "high_risk", "critical"].index(self.value)


@dataclass(frozen=True)
class IndicatorEvidence:
    indicator: str
    event_ids: frozenset[str]
    detection_id: str
    confidence: float
    timestamp: datetime


@dataclass
class Contribution:
    indicator: str
    weight: float
    distinct_events: int
    confidence: float
    confidence_factor: float
    repeat_factor: float
    decay_factor: float
    points: float
    event_ids: list[str]
    detection_ids: list[str]
    last_seen: datetime

    def to_dict(self) -> dict[str, Any]:
        return {"indicator": self.indicator, "weight": self.weight, "distinct_events": self.distinct_events,
                "confidence": self.confidence, "confidence_factor": round(self.confidence_factor, 3),
                "repeat_factor": round(self.repeat_factor, 3), "decay_factor": round(self.decay_factor, 3),
                "points": round(self.points, 2), "event_ids": self.event_ids, "detection_ids": self.detection_ids,
                "last_seen": self.last_seen.isoformat()}


@dataclass
class ThreatScore:
    total: float
    band: Band
    capped: bool
    contributions: list[Contribution] = field(default_factory=list)
    unknown_indicators: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {"total": round(self.total, 2), "band": self.band.value, "capped": self.capped,
                "contributions": [c.to_dict() for c in self.contributions], "unknown_indicators": self.unknown_indicators}


class ThreatScorer:
    def __init__(self, cfg: ScoringConfig) -> None:
        self.cfg = cfg

    def band_for(self, score: float) -> Band:
        b = Band.NORMAL
        for band in Band:
            if score >= self.cfg.bands[band.value]:
                b = band
        return b

    def score(self, evidence: list[IndicatorEvidence], now: datetime | None = None) -> ThreatScore:
        grouped: dict[str, list[IndicatorEvidence]] = {}
        for ev in evidence:
            grouped.setdefault(ev.indicator, []).append(ev)
        contributions: list[Contribution] = []
        unknown: list[str] = []
        for ind, evs in sorted(grouped.items()):
            weight = self.cfg.weights.get(ind)
            if weight is None:
                unknown.append(ind)
                continue
            ids = sorted(set().union(*(e.event_ids for e in evs)))
            distinct = max(1, len(ids))
            repeat = 1 + self.cfg.repeat_increment * min(distinct - 1, self.cfg.max_repeats)
            conf = max(e.confidence for e in evs)
            cf = (self.cfg.confidence_floor + (1 - self.cfg.confidence_floor) * conf) if self.cfg.confidence_weighted else 1.0
            last = max(e.timestamp for e in evs)
            decay = 1.0
            if self.cfg.decay_half_life_seconds and now is not None:
                age = max(0.0, (now - last).total_seconds())
                decay = 0.5 ** (age / self.cfg.decay_half_life_seconds)
            contributions.append(Contribution(ind, weight, distinct, conf, cf, repeat, decay, weight * repeat * cf * decay,
                                              ids, sorted({e.detection_id for e in evs}), last))
        raw = sum(c.points for c in contributions)
        total = min(self.cfg.cap, raw)
        return ThreatScore(total, self.band_for(total), raw > self.cfg.cap, contributions, unknown)
