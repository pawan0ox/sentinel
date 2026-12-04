"""Feed modelled observations through the accepted detector and simulated-response workflow."""
from datetime import datetime, timedelta

from scripts.phase5.fixtures import NOW, dataset
from sentinel.policy_evidence import EvidenceView
from sentinel.schema import SecurityEvent, utcnow


def seed(runtime):
    now = utcnow()
    rows = [row for row in dataset("development")["rows"] if row["expected"] == "simulate_containment"][:2]
    runtime._evidence_view = lambda: EvidenceView(runtime.context.get_event,
                                                  frozenset(("process_events", "file", "network")), 0, "synthetic")
    runtime.responses.verify_target = lambda *_: None
    runtime.ingest([
        SecurityEvent(event_type="process.observed", source="process", pid=600, ppid=1, uid=1000, process_name="editor",
                      timestamp=now - timedelta(seconds=25), metadata={"starttime": 610, "synthetic": True,
                                                                      "continuity_generation": 0}),
    ])
    for row in rows:
        receipts = []
        for raw in row["events"]:
            item = dict(raw)
            item["timestamp"] = now + (datetime.fromisoformat(item["timestamp"]) - NOW)
            meta = {**item["metadata"], "synthetic": True, "continuity_generation": 0}
            if item["event_type"] == "process.created":
                meta["exe"] = item["target"]
            if item["event_type"] == "network.connection":
                meta.update(direction="outbound", remote_scope="public", baseline=False)
            item["metadata"] = meta
            receipts.append(SecurityEvent.model_validate(item))
        runtime.ingest(receipts)
    ledgers = [d for d in runtime.storage.decisions() if d.get("evidence_review", {}).get("recommendation") == "simulate_containment"]
    if len(ledgers) != 2:
        raise ValueError("synthetic demonstration did not generate its two expected recommendations")
    first, second = ledgers
    denied = runtime.request_response_simulation(first["incident_id"], first["decision_id"])
    runtime.incidents.transition(second["incident_id"], "confirmed", "operator:fixture-analyst", "Synthetic reviewed case")
    simulated = runtime.request_response_simulation(second["incident_id"], second["decision_id"],
                                                   approval=("operator:fixture-approver", frozenset({"operator:fixture-analyst"})))
    if denied["state"] != "denied" or simulated["state"] != "simulated":
        raise ValueError("synthetic response states did not match the fixture")
    runtime.storage.flush()
    status = runtime.status()
    status["collectors"] = [{"name": name, "status": "unavailable", "observations": None, "polls": None, "errors": None}
                            for name in ("process_events", "process", "file", "network", "usb")]
    runtime.storage.set_state("status", status)
