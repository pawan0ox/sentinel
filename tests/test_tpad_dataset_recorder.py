"""Stage 4.4.1: persistent TPAD event recorder contract tests."""
import json
from datetime import datetime, timezone

import pytest

from sentinel.fabric import EventFabric, STAGE_DETECTION
from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset.recorder import TpadDatasetRecorder


def event(pid=100, kind=EventType.PROCESS_OBSERVED):
    return SecurityEvent(
        event_type=kind, pid=pid, source="test-collector",
        timestamp=datetime.now(timezone.utc),
        metadata={"starttime": 42, "identity": "exact"},
    )


def test_records_all_event_types_in_causal_order_and_writes_manifest(tmp_path):
    fabric = EventFabric()
    recorder = TpadDatasetRecorder(tmp_path / "raw" / "session.jsonl")
    downstream = []
    recorder.start(fabric)
    fabric.subscribe("detection", lambda e: downstream.append(e.pid), stage=STAGE_DETECTION)
    events = [event(1), event(2, EventType.FILE_MODIFIED), event(3)]
    fabric.publish_many(events)
    fabric.dispatch()
    assert recorder.stop()
    records = [json.loads(line) for line in recorder.path.read_text().splitlines()]
    assert [r["event"]["pid"] for r in records] == [1, 2, 3]
    assert all(r["schema_version"] == 1 for r in records)
    assert [r["event"]["event_type"] for r in records] == [
        "process.observed", "file.modified", "process.observed",
    ]
    assert downstream == [1, 2, 3]
    manifest = json.loads(recorder.manifest_path.read_text())
    assert manifest["counts"]["written"] == 3
    assert manifest["complete"] is True
    assert recorder.submit(event(4)) is False


def test_opt_in_only_and_no_overwrite(tmp_path):
    path = tmp_path / "session.jsonl"
    path.write_text("existing")
    with pytest.raises(FileExistsError):
        TpadDatasetRecorder(path).start(EventFabric())
    assert path.read_text() == "existing"
    recorder = TpadDatasetRecorder(tmp_path / "new.jsonl")
    assert not recorder.path.exists()
    recorder.start(EventFabric())
    assert recorder.stop()
    with pytest.raises(RuntimeError):
        recorder.start(EventFabric())


def test_invalid_input_and_capacity(tmp_path):
    with pytest.raises(ValueError):
        TpadDatasetRecorder(tmp_path / "x", queue_capacity=0)
    recorder = TpadDatasetRecorder(tmp_path / "x")
    with pytest.raises(TypeError):
        recorder.submit("not a security event")
    assert recorder.submit(event()) is False


def test_no_drain_records_explicit_loss(tmp_path):
    recorder = TpadDatasetRecorder(tmp_path / "x.jsonl")
    recorder.start(EventFabric())
    for i in range(100):
        recorder.submit(event(i))
    assert recorder.stop(drain=False)
    manifest = json.loads(recorder.manifest_path.read_text())
    assert manifest["counts"]["written"] + manifest["counts"]["shutdown_discarded"] == 100
    assert manifest["complete"] is (manifest["counts"]["shutdown_discarded"] == 0)
