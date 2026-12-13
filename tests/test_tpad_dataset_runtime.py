"""Runtime integration tests for opt-in TPAD dataset collection."""
import json
from datetime import datetime, timezone

import pytest

from sentinel.collectors import ProcessCollector, ProcessEventCollector, ProcessIdentityRegistry
from sentinel.config import SentinelConfig
from sentinel.runtime import SentinelRuntime
from sentinel.schema import EventType, SecurityEvent
from sentinel.storage import Storage
from sentinel.tpad.dataset import TpadDatasetRecorder


def make_runtime(tmp_path, *, enabled=False):
    cfg = SentinelConfig.model_validate({
        "tpad_dataset": {
            "enabled": enabled,
            "directory": str(tmp_path / "datasets"),
        }
    })
    storage = Storage(":memory:")
    return SentinelRuntime(cfg, collectors=[], storage=storage)


def make_event():
    return SecurityEvent(
        event_type=EventType.PROCESS_OBSERVED,
        source="runtime-dataset-test",
        pid=123,
        timestamp=datetime.now(timezone.utc),
        metadata={"starttime": 42},
    )


def test_dataset_recording_is_disabled_by_default():
    cfg = SentinelConfig()
    assert cfg.tpad_dataset.enabled is False


def test_collector_session_records_events_and_drains_on_shutdown(tmp_path):
    runtime = make_runtime(tmp_path, enabled=True)
    runtime.start_collectors()

    recorder = runtime.tpad_dataset_recorder
    assert recorder is not None
    session_dir = recorder.directory
    assert session_dir.parent == tmp_path / "datasets"
    assert recorder.path.exists()

    event = make_event()
    runtime.fabric.publish(event)
    runtime.fabric.dispatch()

    assert runtime.stop()
    records = [
        json.loads(line)
        for line in (session_dir / "events.jsonl").read_text().splitlines()
    ]
    assert [row["event_id"] for row in records] == [event.event_id]
    manifest = json.loads((session_dir / "manifest.json").read_text())
    assert manifest["stats"]["written"] == 1
    assert manifest["quality"] == "complete"
    assert manifest["process_telemetry"]["start"] == {
        "process_events": None, "procfs": None, "registry": None
    }
    assert manifest["process_telemetry"]["end"] == {
        "process_events": None, "procfs": None, "registry": None
    }


def test_process_collector_diagnostics_expose_shared_registry(tmp_path):
    registry = ProcessIdentityRegistry()
    process_events = ProcessEventCollector(proc_root=tmp_path, registry=registry)
    procfs = ProcessCollector(proc_root=tmp_path, registry=registry)
    runtime = SentinelRuntime(SentinelConfig(), collectors=[process_events, procfs],
                              storage=Storage(":memory:"))
    registry.claim("create", 321, 654, source="test")

    diagnostics = runtime._process_collector_diagnostics()
    assert diagnostics["process_events"]["duplicates_suppressed"] == 0
    assert diagnostics["procfs"]["dedup_suppressed"] == 0
    assert diagnostics["registry"]["claimed"] == 1
    assert diagnostics["registry"]["entries"] == 1


def test_replay_ingest_is_not_recorded_without_collector_session(tmp_path):
    runtime = make_runtime(tmp_path, enabled=True)
    assert runtime.ingest([make_event()]) == 1
    assert runtime.tpad_dataset_recorder is None
    assert not (tmp_path / "datasets").exists()


def test_recorder_start_failure_does_not_stop_sentinel(tmp_path, monkeypatch):
    def fail_start(self, fabric):
        raise OSError("simulated recorder startup failure")

    monkeypatch.setattr(TpadDatasetRecorder, "start", fail_start)
    runtime = make_runtime(tmp_path, enabled=True)

    runtime.start_collectors()
    assert runtime.tpad.diagnostics()["worker_running"] == 1
    assert runtime.tpad_dataset_recorder is None
    assert runtime.stop()


@pytest.mark.parametrize(
    "override",
    [
        {"queue_capacity": 0},
        {"startup_timeout_seconds": 0},
        {"shutdown_timeout_seconds": 0},
    ],
)
def test_invalid_dataset_configuration_is_rejected(override):
    with pytest.raises(ValueError):
        SentinelConfig.model_validate({"tpad_dataset": override})
