"""Stage 4.4.1 recorder tests: portable and independent of Linux collectors."""
import json
from datetime import datetime, timezone

import pytest

from sentinel.fabric import EventFabric, STAGE_DETECTION
from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset import TpadDatasetRecorder


def event(kind=EventType.PROCESS_OBSERVED):
    return SecurityEvent(
        event_type=kind, source="test", pid=123,
        timestamp=datetime.now(timezone.utc), metadata={"starttime": 42},
    )


def test_records_baselines_and_normal_events(tmp_path):
    fabric = EventFabric()
    recorder = TpadDatasetRecorder(tmp_path / "capture")
    recorder.start(fabric)
    downstream = []
    fabric.subscribe("detector", lambda item: downstream.append(item.event_id),
                     stage=STAGE_DETECTION, causal=True)
    items = [event(), event(EventType.FILE_MODIFIED)]
    fabric.publish_many(items)
    fabric.dispatch()
    assert recorder.stop()
    records = [json.loads(line) for line in
               (tmp_path / "capture" / "events.jsonl").read_text().splitlines()]
    assert [row["event_id"] for row in records] == [item.event_id for item in items]
    assert downstream == [item.event_id for item in items]
    manifest = json.loads((tmp_path / "capture" / "manifest.json").read_text())
    assert manifest["quality"] == "complete"
    assert manifest["review_status"] == "unreviewed"
    assert manifest["stats"]["written"] == 2
    assert manifest["collection"] is None


def test_rejects_existing_capture_directory(tmp_path):
    directory = tmp_path / "existing"
    directory.mkdir()
    with pytest.raises(FileExistsError):
        TpadDatasetRecorder(directory).start(EventFabric())


def test_invalid_queue_capacity(tmp_path):
    with pytest.raises(ValueError):
        TpadDatasetRecorder(tmp_path / "capture", queue_capacity=0)


def test_stop_rejects_future_events(tmp_path):
    recorder = TpadDatasetRecorder(tmp_path / "capture")
    recorder.start(EventFabric())
    assert recorder.stop()
    assert not recorder.submit(event())


def test_manifest_includes_process_telemetry_snapshots(tmp_path):
    recorder = TpadDatasetRecorder(tmp_path / "capture")
    recorder.start(EventFabric())
    start = {"process_events": {"events_received": 10}, "procfs": {"dedup_suppressed": 2},
             "registry": {"claimed": 8, "suppressed": 2}}
    end = {"process_events": {"events_received": 20}, "procfs": {"dedup_suppressed": 4},
           "registry": {"claimed": 16, "suppressed": 4}}
    recorder.set_process_diagnostics(phase="start", snapshot=start)
    recorder.set_process_diagnostics(phase="end", snapshot=end)
    assert recorder.stop()
    manifest = json.loads((tmp_path / "capture" / "manifest.json").read_text())
    assert manifest["process_telemetry"] == {"start": start, "end": end}


def test_process_telemetry_rejects_invalid_phase(tmp_path):
    recorder = TpadDatasetRecorder(tmp_path / "capture")
    with pytest.raises(ValueError, match="phase"):
        recorder.set_process_diagnostics(phase="middle", snapshot={})


def test_manifest_imports_generator_collection_label(tmp_path):
    capture = tmp_path / "capture"
    recorder = TpadDatasetRecorder(capture)
    recorder.start(EventFabric())
    label = {
        "schema_version": 1, "run_id": "unit-test", "risk_category": "high_suspicion",
        "training_partition": "evaluation_only", "scenario_ids": ["high.process_fanout"],
        "started_at": "start", "planned_ended_at": "end", "training_eligible": False,
    }
    (capture / "collection-label.json").write_text(json.dumps(label), encoding="utf-8")
    assert recorder.stop()
    manifest = json.loads((capture / "manifest.json").read_text())
    assert manifest["collection"] == label
    assert manifest["review_status"] == "unreviewed"


def test_invalid_collection_label_is_not_trusted(tmp_path):
    capture = tmp_path / "capture"
    recorder = TpadDatasetRecorder(capture)
    recorder.start(EventFabric())
    (capture / "collection-label.json").write_text('{"risk_category":"high_suspicion"}', encoding="utf-8")
    assert recorder.stop()
    manifest = json.loads((capture / "manifest.json").read_text())
    assert manifest["collection"]["label_status"] == "invalid"
