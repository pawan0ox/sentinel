from datetime import datetime

import pytest
from pydantic import ValidationError

from sentinel.schema import EventCategory, EventType, Priority, SecurityEvent


def test_defaults_and_category():
    e = SecurityEvent(event_type=EventType.PROCESS_CREATED, source="process", pid=10, ppid=1, uid=1000, process_name="bash")
    assert len(e.event_id) == 32
    assert e.timestamp.tzinfo is not None
    assert e.category is EventCategory.PROCESS
    assert e.priority is Priority.NORMAL


def test_priority_defaults_per_type():
    assert SecurityEvent(event_type=EventType.PRIVILEGE_CHANGE, source="x").priority is Priority.HIGH
    assert SecurityEvent(event_type=EventType.PROCESS_OBSERVED, source="x").priority is Priority.LOW
    assert SecurityEvent(event_type=EventType.PROCESS_OBSERVED, source="x", priority=Priority.CRITICAL).priority is Priority.CRITICAL


def test_rejects_naive_timestamp():
    with pytest.raises(ValidationError):
        SecurityEvent(event_type=EventType.FILE_MODIFIED, source="file", timestamp=datetime(2026, 1, 1))


@pytest.mark.parametrize("field,value", [("pid", -1), ("uid", -5), ("source", ""), ("event_type", "bogus.type")])
def test_rejects_invalid_fields(field, value):
    kw = {"event_type": EventType.FILE_MODIFIED, "source": "file", field: value}
    with pytest.raises(ValidationError):
        SecurityEvent(**kw)


def test_rejects_unknown_fields_and_is_immutable():
    with pytest.raises(ValidationError):
        SecurityEvent(event_type=EventType.FILE_MODIFIED, source="file", colour="red")
    e = SecurityEvent(event_type=EventType.FILE_MODIFIED, source="file")
    with pytest.raises(ValidationError):
        e.pid = 5


def test_record_roundtrip():
    e = SecurityEvent(event_type=EventType.NETWORK_CONNECTION, source="network", pid=3, target="1.2.3.4:80",
                      metadata={"remote_scope": "public"})
    r = e.to_record()
    assert r["category"] == "network" and r["event_type"] == "network.connection"
    r.pop("category")
    assert SecurityEvent.model_validate(r) == e
