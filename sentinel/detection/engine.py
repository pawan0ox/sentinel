"""Detection Engine: runs rules against each event using shared context.

Subscribes at STAGE_DETECTION (after the Context Engine has ingested the event).
Duplicate handling: a detection with the same (rule, dedup_key) inside the
cooldown is suppressed unless it brings *new* evidence events, in which case it
is forwarded as an update so incidents gain evidence without double counting.
"""
from __future__ import annotations

import logging
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime

from ..config import DetectionConfig
from ..context import ContextEngine
from ..schema import SecurityEvent
from .base import Classifier, Detection, Rule
from .behaviour import BehaviourDetector
from .rules import BUILTIN_RULES

log = logging.getLogger("sentinel.detection")

Listener = Callable[[Detection], None]


@dataclass
class _Seen:
    last: datetime
    event_ids: set[str] = field(default_factory=set)


class DetectionEngine:
    def __init__(self, cfg: DetectionConfig, ctx: ContextEngine, rules: list[Rule] | None = None) -> None:
        self.cfg = cfg
        self.ctx = ctx
        self.classifier = Classifier(cfg)
        self.behaviour = BehaviourDetector(cfg, self.classifier) if cfg.behaviour.enabled and rules is None else None
        if rules is None:
            rules = [] if self.behaviour else [r(cfg, self.classifier) for r in BUILTIN_RULES]
        self.rules = [r for r in rules if r.rule_id not in set(cfg.disabled_rules)]
        self.listeners: list[Listener] = []
        self._seen: dict[tuple[str, str], _Seen] = {}
        self.emitted = 0
        self.suppressed = 0
        self.rule_errors: dict[str, int] = {}
        self.listener_errors = 0

    def add_listener(self, fn: Listener) -> None:
        self.listeners.append(fn)

    def reset_behaviour(self) -> None:
        if self.behaviour is not None:
            self.behaviour = BehaviourDetector(self.cfg, self.classifier)

    def handle(self, event: SecurityEvent) -> list[Detection]:
        out: list[Detection] = []
        if self.behaviour is not None:
            try:
                out = self.behaviour.handle(event)
                self.emitted += len(out)
            except Exception:
                self.rule_errors["contextual"] = self.rule_errors.get("contextual", 0) + 1
                log.exception("contextual detection failed")
        for rule in self.rules:
            if event.event_type not in rule.triggers:
                continue
            try:
                dets = rule.evaluate(event, self.ctx)
            except Exception:
                self.rule_errors[rule.rule_id] = self.rule_errors.get(rule.rule_id, 0) + 1
                log.exception("rule %s failed", rule.rule_id)
                continue
            for d in dets:
                if self._admit(d):
                    out.append(d)
        for d in out:
            for fn in self.listeners:
                try:
                    fn(d)
                except Exception:
                    self.listener_errors += 1
                    log.exception("detection listener failed")
        return out

    def _admit(self, d: Detection) -> bool:
        key = (d.rule_id, d.dedup_key)
        seen = self._seen.get(key)
        ids = {i for i in d.event_ids if i}
        if seen and (d.timestamp - seen.last).total_seconds() < self.cfg.dedup_cooldown_seconds:
            if ids <= seen.event_ids:
                self.suppressed += 1
                return False
            seen.event_ids |= ids
            seen.last = d.timestamp
            self.emitted += 1
            return True
        self._seen[key] = _Seen(d.timestamp, ids)
        self.emitted += 1
        if len(self._seen) > 10_000:
            for k in sorted(self._seen, key=lambda k: self._seen[k].last)[:5_000]:
                del self._seen[k]
        return True

    def snapshot(self) -> dict:
        b = self.behaviour
        return {"rules": b.describe() if b else [r.describe() for r in self.rules], "emitted": self.emitted,
                "suppressed": b.suppressed if b else self.suppressed,
                **({"behaviour": b.snapshot()} if b else {}),
                "rule_errors": dict(self.rule_errors), "listener_errors": self.listener_errors}
