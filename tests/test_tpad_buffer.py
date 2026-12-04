from datetime import datetime, timedelta, timezone

from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad import TemporalEventBuffer


BASE = datetime(2026, 12, 4, 12, 0, tzinfo=timezone.utc)


def event(kind=EventType.FILE_ACCESSED, *, ts=BASE, pid=100, ppid=None,
          target="/etc/hosts", starttime=1234, metadata=None):
    details = {"starttime": starttime}
    if metadata:
        details.update(metadata)
    return SecurityEvent(
        timestamp=ts,
        event_type=kind,
        pid=pid,
        ppid=ppid,
        uid=1000,
        process_name="demo",
        source="test",
        target=target,
        metadata=details,
    )


def test_repeated_file_accesses_coalesce_with_temporal_markers():
    buffer = TemporalEventBuffer(max_records=10, stride_seconds=10)
    for seq in range(1, 6):
        assert buffer.add(event(ts=BASE + timedelta(milliseconds=seq)), seq)

    records = buffer.snapshot()
    assert len(records) == 1
    record = records[0]
    assert record.count == 5
    assert record.first_seq == 1
    assert record.last_seq == 5
    assert record.first_ts == BASE + timedelta(milliseconds=1)
    assert record.last_ts == BASE + timedelta(milliseconds=5)
    assert record.delta_t_ema is not None
    assert abs(record.delta_t_ema - 0.001) < 1e-9
    assert buffer.diagnostics()["events_coalesced"] == 4


def test_spawn_is_a_causal_barrier_between_access_groups():
    buffer = TemporalEventBuffer(max_records=10, stride_seconds=10)
    for seq in range(1, 4):
        buffer.add(event(ts=BASE + timedelta(milliseconds=seq)), seq)

    buffer.add(event(EventType.PROCESS_CREATED, ts=BASE + timedelta(seconds=1),
                     pid=200, ppid=100, target=None), 4)

    for seq in range(5, 8):
        buffer.add(event(ts=BASE + timedelta(seconds=1, milliseconds=seq)), seq)

    records = buffer.snapshot()
    assert [record.event.event_type for record in records] == [
        EventType.FILE_ACCESSED, EventType.PROCESS_CREATED, EventType.FILE_ACCESSED
    ]
    assert [record.count for record in records] == [3, 1, 3]
    assert records[0].last_seq == 3
    assert records[1].first_seq == 4
    assert records[2].first_seq == 5


def test_coalescing_does_not_cross_stride_bucket():
    buffer = TemporalEventBuffer(max_records=10, stride_seconds=10)
    buffer.add(event(ts=BASE + timedelta(seconds=9.9)), 1)
    buffer.add(event(ts=BASE + timedelta(seconds=10.1)), 2)
    assert len(buffer) == 2
    assert [record.count for record in buffer.snapshot()] == [1, 1]


def test_pid_reuse_does_not_coalesce_different_starttimes():
    buffer = TemporalEventBuffer(max_records=10)
    buffer.add(event(starttime=100), 1)
    buffer.add(event(starttime=200, ts=BASE + timedelta(milliseconds=1)), 2)
    assert len(buffer) == 2


def test_low_signal_shedding_is_explicit_and_preserves_sensitive_access():
    buffer = TemporalEventBuffer(max_records=2)
    buffer.add(event(EventType.FILE_ATTRIB, target="/tmp/noise",
                     metadata={"tpad_low_signal": True}), 1)
    buffer.add(event(target="/etc/shadow", pid=101, starttime=5678,
                     metadata={"tpad_low_signal": False}), 2)
    accepted = buffer.add(event(EventType.PRIVILEGE_CHANGE, pid=300, target=None), 3)
    assert accepted
    assert len(buffer) == 2
    assert buffer.diagnostics()["events_shed"] == 1
    assert any(record.event.target == "/etc/shadow" for record in buffer.snapshot())


def test_capacity_does_not_shed_unclassified_events():
    buffer = TemporalEventBuffer(max_records=1)
    buffer.add(event(EventType.PROCESS_CREATED, pid=200, ppid=100, target=None), 1)
    accepted = buffer.add(event(EventType.PRIVILEGE_CHANGE, pid=100, target=None), 2)
    assert not accepted
    stats = buffer.diagnostics()
    assert stats["capacity_dropped"] == 1
    assert stats["events_shed"] == 0


def test_retention_is_bounded_by_arrival_age():
    buffer = TemporalEventBuffer(max_records=10, retention_seconds=1)
    buffer.add(event(), 1)
    record = buffer.snapshot()[0]
    removed = buffer.prune(record._created_monotonic + 1.1)
    assert removed == 1
    assert len(buffer) == 0
    assert buffer.diagnostics()["expired_records"] == 1


def test_sequence_numbers_must_be_strictly_increasing():
    buffer = TemporalEventBuffer(max_records=10)
    buffer.add(event(), 10)
    try:
        buffer.add(event(ts=BASE + timedelta(milliseconds=1)), 10)
    except ValueError as exc:
        assert "increase strictly" in str(exc)
    else:
        raise AssertionError("duplicate sequence number was accepted")
