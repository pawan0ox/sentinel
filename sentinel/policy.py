"""Policy Engine: decide ALLOW / LOG / ALERT / BLOCK for incidents.

Rules are evaluated in order; the first match wins, otherwise the default
action applies. A rule matches when every condition it sets holds (minimum
severity band, rule ids present in the incident, anchor process name).

Every decision is recorded (auditable), including ALLOW. A new decision is
made only when the selected action for an incident changes, so repeated
evidence does not produce a stream of duplicate decisions.
"""
from __future__ import annotations

import logging
import uuid
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .config import PolicyConfig, PolicyRule
from .incidents import Incident, IncidentEngine
from .response import Responder
from .scoring import Band
from .schema import utcnow

log = logging.getLogger("sentinel.policy")

def anchor_starttime(key: str | None) -> int | None:
    """'process:<pid>:<starttime>' -> starttime; None for placeholders/unknown identity."""
    if not key:
        return None
    parts = key.split(":")
    return int(parts[2]) if len(parts) == 3 and parts[2].isdigit() else None


ACTION_RANK = {"ALLOW": 0, "LOG": 1, "ALERT": 2, "BLOCK": 3}


@dataclass
class PolicyDecision:
    incident_id: str
    action: str
    rule_name: str
    reason: str
    band: str
    score: float
    target_pid: int | None
    mode: str
    executed: bool = False
    outcome: str = ""
    timestamp: datetime = field(default_factory=utcnow)
    decision_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    evidence_review: dict | None = None
    provenance: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"decision_id": self.decision_id, "timestamp": self.timestamp.isoformat(), "incident_id": self.incident_id,
                "action": self.action, "rule_name": self.rule_name, "reason": self.reason, "band": self.band,
                "score": round(self.score, 2), "target_pid": self.target_pid, "mode": self.mode,
                "executed": self.executed, "outcome": self.outcome,
                **({"evidence_review": self.evidence_review} if self.evidence_review is not None else {}),
                **({"provenance": self.provenance} if self.provenance is not None else {})}


class PolicyEngine:
    def __init__(self, cfg: PolicyConfig, responder: Responder, incidents: IncidentEngine | None = None) -> None:
        self.cfg = cfg
        self.responder = responder
        self.incidents = incidents
        self.decisions: list[PolicyDecision] = []
        self._last_action: dict[str, str] = {}
        self.listeners: list[Callable[[PolicyDecision], None]] = []
        self.listener_errors = 0
        self.evidence_review: Callable[[Incident, datetime], dict] | None = None
        self._review_keys: OrderedDict[str, tuple] = OrderedDict()

    def add_listener(self, fn: Callable[[PolicyDecision], None]) -> None:
        self.listeners.append(fn)

    def restore(self, stored_decisions: list[dict[str, Any]]) -> None:
        """Seed last action per incident from persisted decisions (newest first) after a restart."""
        for d in reversed(stored_decisions):
            self._last_action[d["incident_id"]] = d["action"]

    @staticmethod
    def _matches(rule: PolicyRule, inc: Incident) -> bool:
        if rule.min_band is not None and inc.band.rank < Band(rule.min_band).rank:
            return False
        if rule.rule_ids is not None and not set(rule.rule_ids) & set(inc.rule_ids):
            return False
        if rule.process_names is not None and inc.process_name not in rule.process_names:
            return False
        return True

    def select(self, inc: Incident) -> tuple[str, str, str]:
        for rule in self.cfg.rules:
            if self._matches(rule, inc):
                conds = [f"band>={rule.min_band}" if rule.min_band else None,
                         f"rules in {rule.rule_ids}" if rule.rule_ids else None,
                         f"process in {rule.process_names}" if rule.process_names else None]
                return rule.action, rule.name, "matched " + (", ".join(c for c in conds if c) or "unconditional rule")
        return self.cfg.default_action, "default", "no policy rule matched"

    def _synthetic_provenance(self, inc: Incident) -> dict[str, Any] | None:
        """Summarize synthetic source runs represented in this incident's evidence."""
        if self.incidents is None:
            return None
        runs: dict[str, dict[str, Any]] = {}
        for event_id in inc.event_ids[-500:]:
            event = self.incidents.ctx.get_event(event_id)
            if event is None or not event.metadata.get("synthetic"):
                continue
            source = event.metadata.get("synthetic_provenance") or {}
            run_id = source.get("run_id")
            if not isinstance(run_id, str) or not run_id:
                continue
            run = runs.setdefault(run_id, {
                "run_id": run_id, "profile": source.get("profile"),
                "risk_category": source.get("risk_category"), "scenario_ids": [],
            })
            scenario_id = source.get("scenario_id")
            if isinstance(scenario_id, str) and scenario_id not in run["scenario_ids"]:
                run["scenario_ids"].append(scenario_id)
        if not runs:
            return None
        return {"kind": "synthetic_integration", "runs": list(runs.values())}

    def evaluate(self, inc: Incident) -> PolicyDecision | None:
        if not inc.is_open:
            return None
        if self.cfg.evidence.enabled:
            return self._evaluate_contextual(inc)
        provenance = self._synthetic_provenance(inc)
        action, rule_name, reason = self.select(inc)
        if self._last_action.get(inc.incident_id) == action:
            return None
        self._last_action[inc.incident_id] = action
        effective_mode = "audit" if provenance is not None else self.cfg.enforcement.mode
        d = PolicyDecision(inc.incident_id, action, rule_name, reason, inc.band.value,
                           inc.score.total if inc.score else 0.0, inc.anchor_pid, effective_mode,
                           provenance=provenance)
        if action == "BLOCK" and provenance is not None:
            d.executed, d.outcome = False, "synthetic evidence: audit-only; response suppressed"
        elif action == "BLOCK":
            out = self.responder.block(inc.anchor_pid, inc.process_name, anchor_starttime(inc.anchor_key))
            d.executed, d.outcome = out.executed, out.detail
            if out.executed and self.incidents is not None:
                self.incidents.mark_contained(inc.incident_id, f"policy {rule_name}: {out.detail}")
        elif action == "ALERT":
            d.executed, d.outcome = True, "alert raised"
            log.warning("ALERT incident %s [%s %.1f] %s", inc.incident_id, inc.band.value, d.score, inc.title)
        elif action == "LOG":
            d.executed, d.outcome = True, "logged"
            log.info("LOG incident %s [%s %.1f] %s", inc.incident_id, inc.band.value, d.score, inc.title)
        else:
            d.executed, d.outcome = True, "allowed"
        return self._publish(d)

    def _evaluate_contextual(self, inc: Incident) -> PolicyDecision | None:
        now = utcnow()
        review = self.evidence_review(inc, now) if self.evidence_review else {
            "recommendation": "observe", "restrictions": ["evidence_unavailable"], "evidence_ids": [],
            "supporting_rules": [], "requirements": ["current evidence context"],
        }
        recommendation = review["recommendation"]
        messages = {"observe": ("LOG", "Continue observation"),
                    "review": ("ALERT", "Analyst review required"),
                    "simulate_containment": ("ALERT", "Simulation recommendation pending separate approval")}
        action, reason = messages[recommendation]
        key = (recommendation, tuple(review["restrictions"]), tuple(review["evidence_ids"]),
               review.get("continuity_generation"), review.get("session"))
        if self._review_keys.get(inc.incident_id) == key:
            return None
        self._review_keys[inc.incident_id] = key
        self._review_keys.move_to_end(inc.incident_id)
        if len(self._review_keys) > self.cfg.evidence.max_workflows:
            self._review_keys.popitem(last=False)
        d = PolicyDecision(inc.incident_id, action, "evidence-policy", reason, inc.band.value,
                           inc.score.total if inc.score else 0.0, inc.anchor_pid, "audit", True,
                           "logged" if action == "LOG" else "alert recorded", timestamp=now,
                           evidence_review=review, provenance=self._synthetic_provenance(inc))
        return self._publish(d)

    def _publish(self, d: PolicyDecision) -> PolicyDecision:
        self.decisions.append(d)
        if len(self.decisions) > 10_000:
            del self.decisions[:5_000]
        for fn in self.listeners:
            try:
                fn(d)
            except Exception:
                self.listener_errors += 1
                log.exception("policy listener failed")
        return d

    def on_incident(self, inc: Incident, change: str) -> None:
        if change in ("created", "updated"):
            self.evaluate(inc)
