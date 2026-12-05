"""Stage 4.4.1 recorder tests: portable and independent of Linux collectors."""
import json
from datetime import datetime, timezone

import pytest

from sentinel.fabric import EventFabric, STAGE_DETECTION
from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset import TpadDatasetRecorder


def event(kind=EventType.PROCESS_OBSERVED):
    return SecurityEvent(
        event_type=kind,
        source="test",
        pid=123,
        timestamp=datetime.now(timezone.utc),
        metadata={"starttime": 42},
    )


def test_records_baselines_and_normal_events(tmp_path):
    fabric = EventFabric()
    recorder = TpadDatasetRecorder(tmp_path / "capture")
    recorder.start(fabric)
    downstream = []
    fabric.subscribe(
        "detector",
        lambda item: downstream.append(item.event_id),
        stage=STAGE_DETECTION,
        causal=True,
    )
    items = [event(), event(EventType.FILE_MODIFIED)]
    fabric.publish_many(items)
    fabric.dispatch()

    assert recorder.stop()
    records = [
        json.loads(line)
        for line in (tmp_path / "capture" / "events.jsonl").read_text().splitlines()
    ]
    assert [row["event_id"] for row in records] == [item.event_id for item in items]
    assert downstream == [item.event_id for item in items]

    manifest = json.loads((tmp_path / "capture" / "manifest.json").read_text())
    assert manifest["quality"] == "complete"
    assert manifest["review_status"] == "unreviewed"
    assert manifest["stats"]["written"] == 2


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
