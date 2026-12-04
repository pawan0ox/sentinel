"""Simulated response lifecycle. This module has no OS action executor."""
from __future__ import annotations

from collections.abc import Callable
from datetime import datetime, timedelta
import logging
import os
import sqlite3
import uuid

from .collectors.process import ProcessCollector
from .config import PolicyConfig
from .incidents import Incident, IncidentStatus
from .policy_evidence import anchor_identity
from .response import Responder
from .schema import utcnow
from .storage import Storage

log = logging.getLogger("sentinel.response.workflow")


def confirm_target(inc: Incident, cfg: PolicyConfig) -> str | None:
    """Read the current identity for simulation eligibility only."""
    key = anchor_identity(inc)
    if key is None:
        return "target_identity_unverified"
    pid, _ = key
    if pid in cfg.enforcement.protected_pids or pid in Responder(cfg.enforcement)._self_lineage():
        return "protected_target"
    proc = ProcessCollector().read_proc(pid)
    if proc is None or proc.state in ("Z", "X", "x"):
        return "process_gone_or_uninspectable"
    if proc.key != key or inc.uid is None or proc.ruid != inc.uid or (
            inc.process_name is None or proc.name != inc.process_name[:15]):
        return "target_identity_changed"
    if proc.ruid == 0 or proc.euid == 0 or proc.ruid != os.getuid() or proc.euid != os.geteuid():
        return "protected_or_other_user"
    if cfg.enforcement.allowed_process_names and proc.name not in cfg.enforcement.allowed_process_names:
        return "process_name_outside_allowlist"
    return None


def simulate_only(_: str) -> bool:
    """A successful simulated outcome has no operating-system effect."""
    return True


class ResponseWorkflow:
    def __init__(self, cfg: PolicyConfig, storage: Storage, review: Callable,
                 *, clock: Callable[[], datetime] = utcnow, simulator: Callable[[str], bool] = simulate_only,
                 verify_target: Callable[[Incident, PolicyConfig], str | None] = confirm_target):
        self.cfg = cfg
        self.storage = storage
        self.review = review
        self.clock = clock
        self.simulator = simulator
        self.verify_target = verify_target

    def _restriction(self, inc: Incident, decision_id: str, now: datetime) -> str | None:
        if self.cfg.enforcement.mode != "audit" or not self.cfg.evidence.enabled:
            return "audit_profile_required"
        if self.storage.path == ":memory:":
            return "durable_storage_required"
        if inc.status is not IncidentStatus.CONFIRMED:
            return "incident_requires_confirmation"
        saved = self.storage.incident(inc.incident_id)
        if (not saved or saved["status"] != inc.status.value or saved.get("anchor_key") != inc.anchor_key
                or saved["event_ids"] != inc.event_ids or saved["detections"] != inc.detections
                or saved["score"] != (inc.score.to_dict() if inc.score else None)):
            return "current_incident_not_persisted"
        decisions = self.storage.decisions(inc.incident_id, limit=1)
        if not decisions or decisions[0]["decision_id"] != decision_id:
            return "recommendation_missing_or_superseded"
        decision = decisions[0]
        offered = decision.get("evidence_review") or {}
        if offered.get("recommendation") != "simulate_containment" or decision["mode"] != "audit":
            return "no_simulation_recommendation"
        age = (now - datetime.fromisoformat(decision["timestamp"])).total_seconds()
        if not 0 <= age < self.cfg.evidence.approval_seconds:
            return "authorization_expired"
        current = self.review(inc, now)
        if current.get("session") != offered.get("session"):
            return "runtime_session_changed"
        if current != offered:
            return "current_evidence_changed"
        evidence_ids = set(offered["evidence_ids"])
        if {event["event_id"] for event in self.storage.events_by_ids(list(evidence_ids))} != evidence_ids:
            return "supporting_events_not_persisted"
        return self.verify_target(inc, self.cfg)

    def _record(self, row: dict, now: datetime) -> str:
        return self.storage.save_response_request(row, capacity=self.cfg.evidence.max_workflows,
                                                  max_attempts=self.cfg.evidence.attempts_per_minute,
                                                  rate_since=(now - timedelta(minutes=1)).isoformat())

    def request(self, inc: Incident, decision_id: str, *, operators: tuple[str, str] | None = None) -> dict:
        """Called under runtime and incident locks after the API checks both credentials."""
        now = self.clock()
        row = {
            "incident_id": inc.incident_id, "decision_id": decision_id, "target_key": inc.anchor_key,
            "authorization_role": "simulation_operator", "mode": "simulation", "state": "denied",
            "updated_at": now.isoformat(), "attempt_id": None, "attempted_at": None,
            "simulator_invoked": False, "containment_executed": False, "containment_confirmed": False,
        }
        if operators is not None:
            row.update(reviewed_by=operators[0], approved_by=operators[1])
        try:
            existing = self.storage.response_workflow(inc.incident_id)
            if existing and existing["attempt_id"]:
                return {**existing, "request_status": "already_processed"}
            reason = self._restriction(inc, decision_id, now)
            if reason:
                row.update(state="expired" if reason == "authorization_expired" else "denied", outcome=reason)
            else:
                row.update(state="attempting", authorization="authorized", outcome="reservation_committed",
                           attempt_id=uuid.uuid4().hex, attempted_at=now.isoformat(), simulator_invoked=None)
            saved = self._record(row, now)
        except (sqlite3.Error, OSError, ValueError, TypeError):
            log.exception("response authorization failed before simulation")
            row.pop("authorization", None)
            return {**row, "state": "denied", "attempt_id": None, "attempted_at": None,
                    "simulator_invoked": False, "outcome": "authorization_unavailable"}
        if saved != "recorded":
            row.pop("authorization", None)
            return {**row, "state": "denied", "attempt_id": None, "attempted_at": None,
                    "simulator_invoked": False, "outcome": saved}
        if reason:
            return row

        # Recheck after the durable, single-use reservation. Losing a commit or
        # process acknowledgement never grants a retry of the simulator.
        try:
            reason = self._restriction(inc, decision_id, self.clock())
        except (sqlite3.Error, OSError, ValueError, TypeError):
            log.exception("response revalidation failed after reservation")
            reason = "revalidation_unavailable"
        if reason:
            row.update(state="expired" if reason == "authorization_expired" else "denied",
                       outcome=reason, simulator_invoked=False)
        else:
            row["simulator_invoked"] = True
            try:
                success = self.simulator(row["attempt_id"]) is True
            except Exception:
                log.exception("response simulation failed")
                success = False
            row.update(state="simulated" if success else "failed",
                       outcome="simulation_completed" if success else "simulation_failed")
        row["updated_at"] = self.clock().isoformat()
        try:
            if self.storage.finish_response_attempt(row):
                return row
        except sqlite3.Error:
            log.exception("response outcome persistence failed")
        return {**row, "state": "unconfirmed", "outcome": "outcome_not_persisted"}
