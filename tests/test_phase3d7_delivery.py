import sqlite3
import threading

import pytest

from sentinel.collectors.base import Collector, RawObservation
from sentinel.collectors.process_identity import ProcessIdentityRegistry
from sentinel.config import SentinelConfig
from sentinel.normalize import Normalizer
from sentinel.runtime import SentinelRuntime
from sentinel.schema import EventType
from sentinel.storage import Storage

from .conftest import ev, proc


class Source(Collector):
    def __init__(self, name, registry, observations):
        self.name = name
        super().__init__()
        self.registry = registry
        self.observations = iter(observations)

    def availability(self):
        return True, "test fixture"

    def _poll(self):
        observation = next(self.observations, None)
        if observation and self.registry.claim(
                "create", observation.data.get("pid", 72), observation.data.get("starttime", 744),
                source=self.name, observation=observation):
            return [observation]
        return []


@pytest.mark.parametrize("names", [("process_events", "process"), ("process", "process_events")])
def test_second_source_can_deliver_after_first_translation_failure(names):
    registry = ProcessIdentityRegistry()
    a = Source(names[0], registry, [RawObservation("proc.exec", {"pid": 72, "starttime": 744, "ruid": "bad"})])
    b = Source(names[1], registry, [RawObservation("proc.exec", {"pid": 72, "starttime": 744, "name": "ok"})])
    runtime = SentinelRuntime(collectors=[a, b], storage=Storage(":memory:"))
    runtime.start_collectors()
    assert runtime.run_once() == 1
    assert runtime.delivery["translation_failed"] == 1
    assert registry.snapshot()["delivery_released"] == 1
    key = runtime.context.process_key(72)
    assert key == "process:72:744"
    assert [row["source"] for row in runtime.storage.events(pid=72)] == [names[1]]
    assert runtime.stop()


def test_registry_old_receipt_cannot_remove_replacement_after_expiry_and_boundary():
    now = 0
    registry = ProcessIdentityRegistry(ttl_s=1, clock=lambda: now)
    original = RawObservation("proc.exec", {})
    assert registry.claim("create", 11, 21, observation=original)
    now = 2
    generation = registry.continuity_boundary("restart")
    assert registry.claim("create", 11, 21, continuity_generation=generation)
    assert registry.claim("create", 11, 22, continuity_generation=generation)
    original.abandon_claim()
    assert not registry.claim("create", 11, 21)
    assert not registry.claim("create", 11, 22)


def test_only_one_concurrent_claim_and_repeated_abandon_are_safe():
    registry = ProcessIdentityRegistry(max_entries=2)
    start = threading.Barrier(3)
    results = []
    observations = [RawObservation("proc.exec", {}) for _ in range(2)]

    def claim(observation):
        start.wait(2)
        results.append(registry.claim("create", 11, 21, observation=observation))

    threads = [threading.Thread(target=claim, args=(observation,)) for observation in observations]
    for thread in threads:
        thread.start()
    start.wait(2)
    for thread in threads:
        thread.join(2)
    assert sorted(results) == [False, True]
    release = next(o.abandon_claim for o in observations if o.abandon_claim)
    release()
    assert registry.claim("create", 11, 21)
    release()
    assert not registry.claim("create", 11, 21)
    assert registry.snapshot()["entries"] <= 2


def test_eviction_releases_unstarted_delivery_but_partial_fanout_does_not():
    registry = ProcessIdentityRegistry()
    cfg = SentinelConfig.model_validate({"fabric": {"max_buffer": 1}})
    observations = [
        RawObservation("proc.baseline", {"pid": 72, "starttime": 744, "name": "first"}),
        RawObservation("proc.exec", {"pid": 73, "starttime": 745, "name": "second"}),
    ]
    runtime = SentinelRuntime(cfg, collectors=[], storage=Storage(":memory:"))
    for observation in observations:
        assert registry.claim("create", observation.data["pid"], observation.data["starttime"], observation=observation)
    assert runtime._publish_observations(observations) == 2
    assert runtime.delivery["fabric_dropped_before_fanout"] == 1
    assert registry.claim("create", 72, 744)
    runtime.fabric.subscribe("failing", lambda _: (_ for _ in ()).throw(RuntimeError("injected")))
    assert runtime.fabric.dispatch() == 1
    runtime.storage.flush()
    assert runtime.fabric.snapshot()["fanout"]["partial"] == 1
    assert not registry.claim("create", 73, 745)
    assert len(runtime.storage.events(pid=73)) == 1


def test_failed_context_blocks_dependent_detection_with_independent_storage(monkeypatch):
    from sentinel.context import ContextEngine
    monkeypatch.setattr(ContextEngine, "handle", lambda *_: (_ for _ in ()).throw(RuntimeError("context")))
    runtime = SentinelRuntime(collectors=[], storage=Storage(":memory:"))
    seen = []
    runtime.fabric.subscribe("independent", seen.append)
    event = proc(42, 1, "sh")
    assert runtime.ingest([event]) == 1
    assert seen == [event]
    assert runtime.storage.events_by_ids([event.event_id])[0]["pid"] == 42
    fabric = runtime.fabric.snapshot()
    assert fabric["fanout"]["partial"] == 1
    assert next(s for s in fabric["subscribers"] if s["name"] == "detection-engine")["dependency_skips"] == 1


def test_normalization_keeps_uncertain_provenance_after_serialization():
    keys = {"identity": "pid_only", "identity_attribution": "pid_only_ambiguous_after_gap",
            "continuity_generation": 4, "kernel_timestamp_ns": 99, "transport_gap_during_lifetime": True,
            "fork_observed": False, "metadata_availability": "unavailable", "historical_metadata": True}
    normal = Normalizer().translate(RawObservation("proc.exit", {"pid": 42, **keys}, collector="process_events"))
    from sentinel.schema import SecurityEvent
    restored = SecurityEvent.model_validate_json(normal.model_dump_json())
    assert restored.metadata == keys
    assert restored.source == "process_events"
    assert restored.process_name is None


def test_ambiguous_and_delayed_lifecycle_cannot_overwrite_current_holder():
    runtime = SentinelRuntime(collectors=[], storage=Storage(":memory:"))
    old = proc(42, 1, "old", starttime=100)
    new = proc(42, 1, "new", t=2, starttime=200)
    ambiguous = ev(EventType.PROCESS_EXITED, 3, pid=42, metadata={"identity": "pid_only"})
    old_exit = ev(EventType.PROCESS_EXITED, 4, pid=42, metadata={"starttime": 100})
    late_old = proc(42, 1, "old exec", t=5, starttime=100)
    runtime.ingest([old, new, ambiguous, old_exit, old_exit, late_old])
    old_node, new_node = runtime.context.graph.nodes["process:42:100"], runtime.context.process_node(42)
    assert old_node.attrs["exit_event"] == old_exit.event_id
    assert old_node.attrs["identity_invalidated_at"]
    assert new_node.label == "new" and "exited_at" not in new_node.attrs
    assert runtime.context.uncertain_lifecycles == 1
    assert runtime.storage.events_by_ids([ambiguous.event_id])[0]["metadata"] == {"identity": "pid_only"}
    assert len(runtime.storage.events_by_ids([old_exit.event_id])) == 1


def test_parent_reuse_cannot_change_historical_sen003_child_attribution(tmp_path):
    path = tmp_path / "sentinel.db"
    runtime = SentinelRuntime(collectors=[], storage=Storage(path))
    parent = proc(50, 1, "nginx", starttime=100)
    child = proc(51, 50, "sh", t=2, starttime=110)
    child = child.model_copy(update={"metadata": {**child.metadata, "parent_starttime": 100}})
    replaced_parent = proc(50, 1, "cron", t=3, starttime=120)
    runtime.ingest([parent, child, replaced_parent])
    with sqlite3.connect(path) as reader:
        detections = reader.execute("SELECT incident_id,rule_id FROM detections WHERE rule_id='SEN-003'").fetchall()
        assert len(detections) == 1
        ident, _ = detections[0]
        assert reader.execute("SELECT event_id FROM incident_events WHERE incident_id=?", (ident,)).fetchall() == [
            (child.event_id,)]
    inc = runtime.storage.incident(ident)
    assert inc["anchor_key"] == "process:51:110"
    assert inc["score"]["total"] == 20
    assert runtime.context.ancestry(51)[1].key == "process:50:100"


def test_sqlite_event_failure_rolls_back_and_retries_same_ids(tmp_path):
    storage = Storage(tmp_path / "sentinel.db", max_pending=2)
    a = proc(56, 1, "x")
    b = proc(57, 1, "y")
    storage._conn().execute("CREATE TRIGGER reject BEFORE INSERT ON events WHEN NEW.pid = 57 "
                            "BEGIN SELECT RAISE(ABORT, 'injected'); END")
    storage.store_event(a)
    storage.store_event(b)
    with pytest.raises(sqlite3.IntegrityError):
        storage.flush()
    assert storage.counts()["events"] == 0
    assert storage.delivery_status()["pending"] == 2
    with pytest.raises(BufferError):
        storage.store_event(a)
    storage._conn().execute("DROP TRIGGER reject")
    assert storage.flush() == 2
    storage.store_event(a)
    storage.flush()
    assert storage.counts()["events"] == storage.written == 2


def test_stop_deadline_preserves_active_worker_and_rejects_replay():
    entered, release = threading.Event(), threading.Event()

    class Blocking(Source):
        def _poll(self):
            entered.set()
            assert release.wait(3)
            return []

    runtime = SentinelRuntime(collectors=[Blocking("fault", None, [])], storage=Storage(":memory:"))
    runtime.start()
    assert entered.wait(2)
    try:
        thread = runtime._thread
        assert not runtime.stop(0)
        assert runtime.shutdown_status["state"] == "timed_out"
        runtime.start()
        assert thread is runtime._thread
        with pytest.raises(RuntimeError, match="stopping"):
            runtime.ingest([])
    finally:
        release.set()
    assert runtime.stop(3)
    assert runtime.shutdown_status["state"] == "complete"


def test_incident_transaction_failure_and_safe_persistence_retry(tmp_path):
    storage = Storage(tmp_path / "sentinel.db")
    runtime = SentinelRuntime(collectors=[], storage=storage)
    storage._conn().execute("CREATE TRIGGER reject_det BEFORE INSERT ON detections "
                            "BEGIN SELECT RAISE(ABORT, 'injected'); END")
    parent = proc(50, 1, "nginx", starttime=100)
    child = proc(51, 50, "sh", t=2, starttime=110)
    runtime.ingest([parent, child])
    assert storage.counts()["incidents"] == storage.counts()["detections"] == 0
    assert len(storage.events_by_ids([child.event_id])) == 1
    assert storage.delivery_status()["incident_write_errors"] == 2
    assert runtime.incidents.listener_errors == runtime.policy.listener_errors == 1
    incident, = runtime.incidents.incidents.values()
    storage._conn().execute("DROP TRIGGER reject_det")
    storage.save_incident(incident.to_dict())
    storage.save_incident(incident.to_dict())
    assert storage.counts()["incidents"] == storage.counts()["detections"] == 1
    assert storage.incident(incident.incident_id)["event_ids"] == [child.event_id]


def test_out_of_order_exact_exit_never_revives_process():
    from sentinel.context import ContextEngine
    ctx = ContextEngine()
    exit_event = ev(EventType.PROCESS_EXITED, 2, pid=42, metadata={"starttime": 100})
    ctx.handle(exit_event)
    ctx.handle(proc(42, 1, "first image", t=1, starttime=100))
    assert ctx.process_node(42) is None
    assert ctx.graph.nodes["process:42:100"].attrs["exit_event"] == exit_event.event_id
    ctx.handle(proc(42, 1, "replacement", t=5, starttime=200))
    assert ctx.process_node(42).key == "process:42:200"


def test_graph_rejects_newer_parent_holder_when_only_numeric_ppid_available():
    from sentinel.context import ContextEngine
    ctx = ContextEngine()
    ctx.handle(proc(50, 1, "replacement", starttime=200))
    ctx.handle(proc(51, 50, "delayed child", t=2, starttime=110))
    assert ctx.graph.in_edges("process:51:110", "spawned") == []


def test_connector_retains_enqueued_work_when_reconciliation_raises(monkeypatch):
    from sentinel.collectors import CollectorStatus, ProcessEventCollector
    collector = ProcessEventCollector(instrument=False)
    collector.health.status = CollectorStatus.RUNNING
    collector._queue(("create", 42, 43), "proc.exec", {"pid": 42, "starttime": 43})

    def fail():
        raise RuntimeError("fault before dequeue")

    with monkeypatch.context() as faults:
        faults.setattr(collector, "_reconcile_pass", fail)
        assert collector.poll() == []
        assert collector.health.errors == 1
        assert collector.diagnostics()["queue"]["depth"] == 1
    assert collector.poll()[0].data["pid"] == 42


def test_failed_claim_accounts_for_dequeued_item_and_continues(monkeypatch):
    from sentinel.collectors import CollectorStatus, ProcessEventCollector
    registry = ProcessIdentityRegistry()
    collector = ProcessEventCollector(instrument=False, registry=registry)
    collector.health.status = CollectorStatus.RUNNING
    for pid in (42, 43):
        collector._queue(("create", pid, pid), "proc.exec", {"pid": pid, "starttime": pid})
    claim = registry.claim

    def fail_once(kind, pid, *a, **kw):
        if pid == 42:
            raise RuntimeError("fault after dequeue")
        return claim(kind, pid, *a, **kw)

    monkeypatch.setattr(registry, "claim", fail_once)
    assert [observation.data["pid"] for observation in collector.poll()] == [43]
    queue = collector.diagnostics()["queue"]
    assert queue["after_drain"]["claim_failed"] == 1
    assert queue["after_drain"]["in_delivery_or_failed"] == 0


def test_reused_parent_does_not_merge_with_child_of_old_parent(tmp_path):
    runtime = SentinelRuntime(collectors=[], storage=Storage(tmp_path / "sentinel.db"))
    old_parent = proc(50, 1, "nginx", starttime=100)
    child = proc(51, 50, "sh", t=2, starttime=110)
    child = child.model_copy(update={"metadata": {**child.metadata, "parent_starttime": 100}})
    new_parent = proc(50, 1, "replacement", t=3, starttime=120, exe="/tmp/replacement")
    runtime.ingest([old_parent, new_parent, child])
    ids = {i["anchor_key"]: i["rule_ids"] for i in runtime.storage.incidents()}
    assert ids == {"process:50:120": ["SEN-006"], "process:51:110": ["SEN-003"]}
    assert not runtime.context.correlate_processes(50, 51).related
