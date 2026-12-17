from sentinel.context import ContextEngine
from sentinel.schema import EventType
from sentinel.tpad import TemporalEventBuffer, TemporalGraphBuilder

from .conftest import at, ev, proc


def test_builder_creates_whole_system_and_process_centred_views():
    context = ContextEngine()
    context.handle(proc(100, 1, "worker", starttime=1000))
    context.handle(ev(EventType.FILE_MODIFIED, 2, pid=100, target="/tmp/report",
                      metadata={"attribution": "fanotify"}))
    snapshot = context.graph_snapshot()

    buffer = TemporalEventBuffer()
    access = ev(EventType.FILE_ACCESSED, 5, pid=100, target="/etc/shadow",
                metadata={"starttime": 1000})
    network = ev(EventType.NETWORK_CONNECTION, 8, pid=100, target="203.0.113.5:443",
                 metadata={"starttime": 1000})
    buffer.add(access, 1)
    buffer.add(network, 2)

    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(), snapshot, start=at(0), end=at(60)
    )

    key = "process:100:1000"
    assert [item.event.event_type for item in window.events] == [
        EventType.FILE_ACCESSED, EventType.NETWORK_CONNECTION
    ]
    assert {item.process_key for item in window.events} == {key}
    assert key in window.process_subgraphs
    assert window.process_subgraphs[key].events == window.events
    assert any(node.key == key for node in window.nodes)
    assert all(edge.confidence.value == "observed" for edge in window.edges)


def test_scheduler_emits_only_complete_overlapping_windows_once():
    buffer = TemporalEventBuffer()
    for seq, second in enumerate(range(0, 71, 10), start=1):
        buffer.add(ev(EventType.FILE_ACCESSED, second, pid=100, target=f"/tmp/{second}",
                      metadata={"starttime": 1000}), seq)
    context = ContextEngine()
    context.handle(proc(100, 1, "worker", starttime=1000))
    builder = TemporalGraphBuilder()

    first = builder.build_ready_windows(buffer.snapshot(), context.graph_snapshot())
    assert [window.end for window in first] == [at(60), at(70)]
    assert first[0].start == at(0)
    assert first[1].start == at(10)
    assert first[0].events[-1].event.timestamp == at(50)
    assert first[1].events[-1].event.timestamp == at(60)

    # The next window is not complete until the watermark reaches 80 seconds.
    assert builder.build_ready_windows(buffer.snapshot(), context.graph_snapshot()) == []
    buffer.add(ev(EventType.FILE_ACCESSED, 80, pid=100, target="/tmp/80",
                  metadata={"starttime": 1000}), 9)
    next_windows = builder.build_ready_windows(buffer.snapshot(), context.graph_snapshot())
    assert [window.end for window in next_windows] == [at(80)]
    assert next_windows[0].start == at(20)
    assert next_windows[0].events[-1].event.timestamp == at(70)


def test_pid_only_event_is_not_linked_when_snapshot_identity_is_ambiguous():
    context = ContextEngine()
    context.handle(proc(100, 1, "old-worker", t=0, starttime=1000))
    context.handle(proc(100, 1, "new-worker", t=5, starttime=2000))
    event = ev(EventType.FILE_ACCESSED, 6, pid=100, target="/tmp/x",
               metadata={"identity": "pid_only"})
    buffer = TemporalEventBuffer()
    buffer.add(event, 1)

    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(), context.graph_snapshot(), start=at(0), end=at(60)
    )
    assert window.events[0].process_key is None
    assert window.process_subgraphs == {}


def test_windows_retain_only_events_inside_half_open_interval():
    buffer = TemporalEventBuffer()
    buffer.add(ev(EventType.FILE_ACCESSED, 0, pid=100, target="/tmp/a",
                  metadata={"starttime": 1000}), 1)
    buffer.add(ev(EventType.FILE_ACCESSED, 60, pid=100, target="/tmp/b",
                  metadata={"starttime": 1000}), 2)
    context = ContextEngine()
    context.handle(proc(100, 1, "worker", starttime=1000))

    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(), context.graph_snapshot(), start=at(0), end=at(60)
    )
    assert len(window.events) == 1
    assert window.events[0].event.target == "/tmp/a"


def test_builder_rejects_invalid_window_configuration():
    import pytest

    with pytest.raises(ValueError):
        TemporalGraphBuilder(window_seconds=55, stride_seconds=10)
def test_historical_window_excludes_future_context_nodes_and_edges():
    context = ContextEngine()
    context.handle(proc(100, 1, "worker", t=0, starttime=1000))
    context.handle(ev(EventType.FILE_MODIFIED, 2, pid=100, target="/tmp/shared"))
    context.handle(ev(EventType.FILE_ACCESSED, 70, pid=100, target="/tmp/shared"))
    context.handle(ev(EventType.FILE_MODIFIED, 70, pid=100, target="/tmp/future-only"))

    buffer = TemporalEventBuffer()
    buffer.add(ev(EventType.FILE_ACCESSED, 5, pid=100, target="/tmp/in-window",
                  metadata={"starttime": 1000}), 1)
    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(), context.graph_snapshot(), start=at(0), end=at(60)
    )

    keys = {node.key for node in window.nodes}
    assert "file:/tmp/future-only" not in keys
    assert not any(edge.relation == "accessed" and edge.dst == "file:/tmp/shared"
                   and edge.timestamp >= at(60) for edge in window.edges)
    assert all(node.first_seen < window.end for node in window.nodes)
    assert all(edge.timestamp < window.end for edge in window.edges)


def test_system_window_retains_context_graph_without_attributed_approved_events():
    context = ContextEngine(max_process_nodes=1000)
    context.handle(proc(100, 1, "worker", t=1, starttime=1000))
    context.handle(proc(101, 100, "child", t=2, starttime=2000))
    snapshot = context.graph_snapshot()

    # An approved file event with no PID is a valid system-level target,
    # but it must not be assigned to either process.
    buffer = TemporalEventBuffer()
    buffer.add(ev(EventType.FILE_MODIFIED, 5, target="/tmp/report"), 1)
    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(), snapshot, start=at(0), end=at(60)
    )

    keys = {node.key for node in window.nodes}
    assert "process:100:1000" in keys
    assert "process:101:2000" in keys
    assert window.process_subgraphs == {}
    assert window.events[0].process_key is None
    assert any(edge.relation == "spawned" for edge in window.edges)
