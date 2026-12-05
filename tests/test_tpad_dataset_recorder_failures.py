"""Failure-path tests for the TPAD dataset recorder."""
import json
import threading
from pathlib import Path

import pytest

from sentinel.fabric import EventFabric
from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.dataset import TpadDatasetRecorder


def make_event(pid=123):
    from datetime import datetime, timezone
    return SecurityEvent(
        event_type=EventType.PROCESS_OBSERVED,
        source="recorder-failure-test",
        pid=pid,
        timestamp=datetime.now(timezone.utc),
        metadata={"starttime": 42},
    )


def test_writer_open_failure_fails_start_and_marks_manifest_degraded(tmp_path, monkeypatch):
    original_open = Path.open

    def failing_open(path, *args, **kwargs):
        if path.name == "events.jsonl":
            raise OSError("simulated dataset disk error")
        return original_open(path, *args, **kwargs)

    monkeypatch.setattr(Path, "open", failing_open)
    recorder = TpadDatasetRecorder(tmp_path / "capture")

    with pytest.raises(RuntimeError, match="failed to start"):
        recorder.start(EventFabric())

    manifest = json.loads(recorder.manifest_path.read_text(encoding="utf-8"))
    assert manifest["quality"] == "degraded"
    assert manifest["stats"]["write_errors"] >= 1
    assert manifest["stats"]["writer_failed"] is True


def test_queue_overflow_is_counted_and_session_degraded(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    original_dump = SecurityEvent.model_dump

    def blocked_dump(self, *args, **kwargs):
        entered.set()
        assert release.wait(3), "test did not release blocked writer"
        return original_dump(self, *args, **kwargs)

    monkeypatch.setattr(SecurityEvent, "model_dump", blocked_dump)
    recorder = TpadDatasetRecorder(tmp_path / "capture", queue_capacity=1)
    recorder.start(EventFabric())
    assert recorder.submit(make_event(1))
    assert entered.wait(2)
    assert recorder.submit(make_event(2))
    assert recorder.submit(make_event(3)) is False

    release.set()
    assert recorder.stop(timeout=3)
    manifest = json.loads(recorder.manifest_path.read_text(encoding="utf-8"))
    assert manifest["stats"]["queue_dropped"] == 1
    assert manifest["quality"] == "degraded"


def test_stop_timeout_can_be_retried_and_then_writes_manifest(tmp_path, monkeypatch):
    entered = threading.Event()
    release = threading.Event()
    original_dump = SecurityEvent.model_dump

    def blocked_dump(self, *args, **kwargs):
        entered.set()
        assert release.wait(3), "test did not release blocked writer"
        return original_dump(self, *args, **kwargs)

    monkeypatch.setattr(SecurityEvent, "model_dump", blocked_dump)
    recorder = TpadDatasetRecorder(tmp_path / "capture")
    recorder.start(EventFabric())
    assert recorder.submit(make_event())
    assert entered.wait(2)

    assert recorder.stop(timeout=0.01) is False
    assert not recorder.manifest_path.exists()

    release.set()
    assert recorder.stop(timeout=3) is True
    manifest = json.loads(recorder.manifest_path.read_text(encoding="utf-8"))
    assert manifest["quality"] == "complete"
    assert manifest["stats"]["written"] == 1
