from datetime import timedelta
from pathlib import Path
import random
import sys

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from sentinel.api.app import create_app
from sentinel.config import DetectionConfig, SentinelConfig
from sentinel.context import ContextEngine
from sentinel.detection.engine import DetectionEngine
from sentinel.runtime import SentinelRuntime
from sentinel.schema import EventType, SecurityEvent
from sentinel.storage import Storage

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts" / "phase4"))
from fixtures import FAMILIES, scenario


def sample(family, template="linked_compact", label="suspicious"):
    return [SecurityEvent.model_validate(record) for record in scenario(family, template, label, random.Random(70), 0)["events"]]


def phase4(**options):
    return DetectionConfig(behaviour={"enabled": True, **options})


def run(events, **options):
    ctx = ContextEngine(max_graph_nodes=100)
    detector = DetectionEngine(phase4(**options), ctx)
    out = []
    for event in events:
        ctx.handle(event)
        out.extend(detector.handle(event))
    assert not detector.rule_errors
    return out, detector, ctx


RULE_FOR = dict(zip(FAMILIES, ("SEN-101", "SEN-103", "SEN-104", "SEN-105", "SEN-106", "SEN-107"), strict=True))


@pytest.mark.parametrize("family", FAMILIES)
def test_all_families_require_relationship_and_explain_support(family):
    batch = sample(family)
    expected = RULE_FOR[family]
    normal, _, _ = run(batch)
    late, _, _ = run(batch[-1:] + batch[:-1])
    wanted = [d for d in normal if d.rule_id == expected]
    assert len(wanted) == 1
    assert any(d.rule_id == expected and d.event_ids == wanted[0].event_ids for d in late)
    context = wanted[0].behavioural_context
    assert wanted[0].event_ids == [e["event_id"] for e in context["stages"]]
    assert all(eid in {e.event_id for e in batch} for eid in wanted[0].event_ids)
    assert context["identity"].startswith("process:")
    assert context["limitations"]
    ordinary, _, _ = run(sample(family, "ordinary", "benign"))
    ambiguous, _, _ = run(sample(family, "ambiguous_pid", "ambiguous"))
    assert not ordinary and not ambiguous


@pytest.mark.parametrize("fault", ["no-attribution", "pid-reuse", "boundary", "degraded", "reversed-clock", "late", "exit",
                                   "image-changed", "window-expired", "missing-exec", "after-current-epoch",
                                   "unknown-exit", "historically-uncertain-exit", "missing-generation",
                                   "network-baseline"])
def test_missing_or_contradictory_context_does_not_promote(fault):
    execution, socket = sample("network")
    stamp = execution.timestamp
    inserted = []
    changes = {
        "no-attribution": {"attribution": "fd_inode"},
        "pid-reuse": {"starttime": execution.metadata["starttime"] + 1},
        "boundary": {"continuity_generation": execution.metadata["continuity_generation"] + 1},
        "degraded": {"collector_degraded": True},
        "missing-generation": {"continuity_generation": None},
        "network-baseline": {"baseline": True},
    }
    if fault in changes:
        socket = socket.model_copy(update={"metadata": socket.metadata | changes[fault]})
    if fault == "reversed-clock":
        execution = execution.model_copy(update={"source": "process_events", "metadata": execution.metadata | {"kernel_timestamp_ns": 15}})
        socket = socket.model_copy(update={"source": "process_events", "metadata": socket.metadata | {"kernel_timestamp_ns": 12}})
    if fault in ("exit", "image-changed", "unknown-exit", "historically-uncertain-exit"):
        override = {"unknown-exit": {"identity": "pid_only"},
                    "historically-uncertain-exit": {"transport_gap_during_lifetime": True}}.get(
                        fault, {"exe": "/usr/bin/other"})
        inserted = [execution.model_copy(update={
            "event_id": "interrupt", "timestamp": stamp + timedelta(milliseconds=20),
            "event_type": execution.event_type if fault == "image-changed" else EventType.PROCESS_EXITED,
            "metadata": execution.metadata | override,
        })]
    if fault in ("late", "window-expired"):
        socket = socket.model_copy(update={"timestamp": stamp + timedelta(seconds=-1 if fault == "late" else 61)})
    if fault == "after-current-epoch":
        inserted = [execution.model_copy(update={"event_id": "epoch", "pid": 7,
                                                  "metadata": execution.metadata | {"continuity_generation": 99}})]
    events = [execution, *inserted, socket] if fault != "missing-exec" else [socket]
    alerts, _, _ = run(events)
    if fault == "unknown-exit":
        # A PID-only exit alone must not terminate the exact identity. The known boundary marker is separate.
        assert [d.rule_id for d in alerts] == ["SEN-105"]
    else:
        assert not alerts


def test_duplicate_receipts_and_repeated_single_path_have_no_score_effect():
    first, write1, write2 = sample("file_writes")
    repeated = write1.model_copy(update={"event_id": "same-action-new-id", "timestamp": write2.timestamp})
    alerts, _, _ = run([first, write1, repeated])
    assert alerts == []
    copy = write2.model_copy(update={"event_id": "copy"})
    alerts, detector, _ = run([first, write1, write1, write2, copy, repeated])
    assert len(alerts) == 1 and alerts[0].rule_id == "SEN-104"
    assert detector.behaviour.snapshot()["duplicates"] == 2
    assert all(len(ids) == 1 for ids in alerts[0].indicators.values())


def test_degradation_requires_a_fresh_generation():
    first, socket = sample("network")
    marker = first.model_copy(update={"event_id": "degraded", "pid": first.pid + 90,
                                      "metadata": first.metadata | {"collector_degraded": True}})
    restart = [e.model_copy(update={"event_id": f"new-{e.event_id}", "timestamp": e.timestamp + timedelta(seconds=2),
                                  "metadata": e.metadata | {"continuity_generation":
                                                               e.metadata["continuity_generation"] + 1}})
               for e in (first, socket)]
    assert not run([first, marker, socket])[0]
    alerts, _, _ = run([first, marker, socket, *restart])
    assert len(alerts) == 1 and alerts[0].event_ids == [e.event_id for e in restart]


def test_late_usb_join_respects_recorded_detach():
    attached, execution, *_ = sample("usb")
    detach = attached.model_copy(update={"event_id": "detach", "event_type": EventType.USB_DISCONNECTED,
                                         "timestamp": execution.timestamp - timedelta(milliseconds=10)})
    assert not run([detach, execution, attached])[0]


def test_bounded_history_graph_and_indexes_abstain_after_eviction():
    first, socket = sample("network")
    stamp = first.timestamp + timedelta(milliseconds=2)
    burst = [first.model_copy(update={"event_id": f"b-{i}", "pid": first.pid + i + 1,
                                     "timestamp": stamp, "target": f"/tmp/exe-{i}"}) for i in range(130)]
    alerts, detector, ctx = run([first, *burst, socket], max_facts=16)
    stats = detector.behaviour.snapshot()
    assert not alerts and stats["facts"] <= 16 and stats["index_keys"] <= 64 and stats["evicted"] > 0
    assert len(ctx.graph.nodes) <= 100
    assert set(ctx.graph._out) <= ctx.graph.nodes.keys()
    assert set(ctx.graph._in) <= ctx.graph.nodes.keys()


def test_exact_identity_gates_network_graph_edges():
    first, socket = sample("network")
    partial = socket.model_copy(update={"event_id": "partial", "metadata": socket.metadata | {"attribution": "fd_inode"}})
    _, _, ctx = run([first, partial])
    key = ctx.process_key_for_event(first)
    assert key and not ctx.graph.out_edges(key, "connected_to")
    _, _, ctx = run([first, socket])
    assert ctx.graph.out_edges(ctx.process_key_for_event(first), "connected_to")[0].event_id == socket.event_id


def test_runtime_sqlite_api_score_and_restart_scope(tmp_path):
    path = tmp_path / "phase4.db"
    cfg = SentinelConfig.model_validate({"detection": {"behaviour": {"enabled": True}},
                                          "storage": {"path": str(path), "store_baseline_events": True}})
    runtime = SentinelRuntime(cfg, collectors=[])
    execution, socket = sample("network")
    _, f1, f2 = sample("file_writes")
    events = [execution, socket, *[f.model_copy(update={"pid": execution.pid,
              "metadata": f.metadata | {"starttime": execution.metadata["starttime"],
                                         "continuity_generation": execution.metadata["continuity_generation"]}})
                                            for f in (f1, f2)]]
    runtime.ingest(events + [socket])
    ids = list(runtime.incidents.incidents)
    assert len(ids) == 1
    with TestClient(create_app(runtime.storage, runtime=runtime)) as c:
        response = c.get(f"/api/incidents/{ids[0]}")
        assert response.status_code == 200
        data = response.json()
        assert set(data["rule_ids"]) == {"SEN-104", "SEN-105"}
        assert data["score"]["total"] == 55
        assert data["detections"][0]["behavioural_context"]["identity"] == data["anchor_key"]
        assert set(data["detections"][0]["event_ids"]) <= {e["event_id"] for e in data["events"]}
        assert c.post(f"/api/incidents/{ids[0]}/transition", json={}).status_code in (401, 403)
    runtime.storage.close()
    other = SentinelRuntime(cfg, collectors=[], storage=Storage(path))
    assert other.recover() == 1
    other.ingest([socket])
    assert len(other.incidents.incidents) == 1
    other.ingest([execution, socket])
    assert len(other.incidents.incidents) == 2
    other.storage.close()


def test_reused_pid_starts_different_incident_and_policy_stays_audit(tmp_path):
    cfg = SentinelConfig.model_validate({"detection": {"behaviour": {"enabled": True}},
                                        "storage": {"path": str(tmp_path / "reuse.db")}})
    runtime = SentinelRuntime(cfg, collectors=[])
    first = sample("network")
    second = [e.model_copy(update={"event_id": e.event_id + "-new", "timestamp": e.timestamp + timedelta(seconds=3),
                                   "metadata": e.metadata | {"starttime": e.metadata["starttime"] + 1}}) for e in first]
    runtime.ingest(first)
    runtime.ingest(second)
    assert len({i.anchor_key for i in runtime.incidents.incidents.values()}) == 2
    runtime.storage.close()
    with pytest.raises(ValidationError, match="requires audit policy"):
        SentinelConfig.model_validate({"detection": {"behaviour": {"enabled": True}},
                                      "policy": {"enforcement": {"mode": "enforce"}}})


def test_restarting_a_runtime_clears_contextual_receipts(tmp_path):
    cfg = SentinelConfig.model_validate({"detection": {"behaviour": {"enabled": True}},
                                        "storage": {"path": str(tmp_path / "restart.db")}})
    runtime = SentinelRuntime(cfg, collectors=[])
    execution, socket = sample("network")
    runtime.start_collectors()
    runtime.ingest([execution])
    runtime.start_collectors()
    runtime.ingest([socket])
    assert runtime.storage.incidents() == []
    runtime.storage.close()
