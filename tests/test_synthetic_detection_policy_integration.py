"""End-to-end synthetic USEF -> ContextGraph -> detection -> incident -> policy test."""
from __future__ import annotations

import os
import time

from sentinel.runtime import SentinelRuntime
from sentinel.config import SentinelConfig
from sentinel.tpad.dataset.benign_activity import BenignActivityGenerator


def _proc_starttime(pid: int) -> int:
    raw = open(f"/proc/{pid}/stat", encoding="utf-8").read()
    return int(raw[raw.rfind(")") + 2:].split()[19])


def test_synthetic_file_activity_builds_graph_and_audit_only_policy_decision(tmp_path):
    socket_path = tmp_path / "sentinel.sock"
    cfg = SentinelConfig.model_validate({
        "synthetic_ingress": {"enabled": True, "socket_path": str(socket_path)},
        "detection": {
            # Isolated test threshold: the built-in SEN-004 rule remains unchanged.
            "mass_modification_threshold": 4,
            "mass_modification_window_seconds": 10,
        },
        "policy": {
            "enforcement": {"mode": "audit"},
            "rules": [{
                "name": "synthetic-SEN-004-audit-test",
                "action": "BLOCK",
                "rule_ids": ["SEN-004"],
            }],
        },
        "storage": {"path": str(tmp_path / "sentinel.db")},
    })
    runtime = SentinelRuntime(cfg, collectors=[])
    generator = BenignActivityGenerator(
        workspace=tmp_path / "workspace",
        log_dir=tmp_path / "generator-logs",
        profile="low_suspicion",
        seed=20261206,
        synthetic_socket=socket_path,
    )
    generator._current_scenario = "low.unusual_file_churn"

    runtime.start()
    try:
        # Four distinct, harmless files cross the isolated SEN-004 threshold.
        for _ in range(4):
            generator._file_create(content="Synthetic integration-test file; no secrets.\n")

        deadline = time.monotonic() + 5.0
        while not runtime.policy.decisions and time.monotonic() < deadline:
            time.sleep(0.01)

        process_key = runtime.context.process_key(os.getpid())
        assert process_key == f"process:{os.getpid()}:{_proc_starttime(os.getpid())}"
        created_edges = runtime.context.graph.out_edges(process_key, "created")
        assert len(created_edges) == 4
        assert all(edge.dst.startswith(f"file:{generator.workspace}/") for edge in created_edges)
        assert all(edge.confidence.value == "observed" for edge in created_edges)

        assert len(runtime.detection.rules) > 0
        assert any(rule.rule_id == "SEN-004" for rule in runtime.detection.rules)
        incidents = [
            incident for incident in runtime.incidents.incidents.values()
            if "SEN-004" in incident.rule_ids
        ]
        assert len(incidents) == 1
        incident = incidents[0]
        assert len(incident.event_ids) >= 4

        synthetic_evidence = [
            runtime.context.get_event(event_id)
            for event_id in incident.event_ids
        ]
        synthetic_evidence = [
            event for event in synthetic_evidence
            if event is not None and event.metadata.get("synthetic") is True
        ]
        assert len(synthetic_evidence) >= 4
        provenance = {
            event.metadata["synthetic_provenance"]["run_id"]
            for event in synthetic_evidence
        }
        assert provenance == {generator.run_id}
        assert {
            event.metadata["synthetic_provenance"]["scenario_id"]
            for event in synthetic_evidence
        } == {"low.unusual_file_churn"}

        decision = next(
            decision for decision in runtime.policy.decisions
            if decision.incident_id == incident.incident_id
        )
        assert decision.action == "BLOCK"
        assert decision.mode == "audit"
        assert decision.executed is False
        assert "synthetic evidence" in decision.outcome
        assert decision.provenance is not None
        assert decision.provenance["kind"] == "synthetic_integration"
        assert decision.provenance["runs"][0]["run_id"] == generator.run_id
        assert runtime.synthetic_ingress.diagnostics()["accepted"] == 5
    finally:
        assert runtime.stop(timeout=5.0)
