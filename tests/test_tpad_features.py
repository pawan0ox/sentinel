from math import isfinite

from sentinel.context import ContextEngine
from sentinel.schema import EventType
from sentinel.tpad import TemporalEventBuffer, TemporalFeatureExtractor, TemporalGraphBuilder

from .conftest import at, ev, proc


def make_window():
    context = ContextEngine()
    context.handle(proc(100, 1, "worker", starttime=1000))
    buffer = TemporalEventBuffer()
    for seq, second in enumerate((1, 2, 3), start=1):
        buffer.add(ev(EventType.FILE_ACCESSED, second, pid=100, target="/etc/shadow",
                      metadata={"starttime": 1000}), seq)
    buffer.add(ev(EventType.NETWORK_CONNECTION, 4, pid=100, target="203.0.113.5:443",
                  metadata={"starttime": 1000}), 4)
    return TemporalGraphBuilder().build_window(
        buffer.snapshot(), context.graph_snapshot(), start=at(0), end=at(60)
    )


def test_extractor_counts_events_and_coalesced_activity():
    features = TemporalFeatureExtractor().extract(make_window())
    values = features.system.as_dict()

    assert values["event_count"] == 4
    assert values["aggregate_count"] == 2
    assert values["coalesced_event_count"] == 2
    assert values["coalesced_ratio"] == 0.5
    assert values["event_type_count__file_accessed"] == 3
    assert values["event_type_count__network_connection"] == 1
    assert values["category_count__file"] == 3
    assert values["category_count__network"] == 1
    assert values["unique_file_target_count"] == 1
    assert values["unique_network_target_count"] == 1
    assert values["event_rate_per_second"] == 4 / 60


def test_extractor_builds_process_level_features():
    features = TemporalFeatureExtractor().extract(make_window())
    process_key = "process:100:1000"

    assert set(features.processes) == {process_key}
    process_values = features.processes[process_key].as_dict()
    assert process_values["event_count"] == 4
    assert process_values["process_count"] == 1
    # The process-centred subgraph includes the worker and its parent context node.\n    assert process_values["node_kind_count__process"] == 2
    assert process_values["unattributed_event_count"] == 0


def test_feature_schema_is_stable_and_values_are_finite():
    extractor = TemporalFeatureExtractor()
    first = extractor.extract(make_window()).system
    second = extractor.extract(make_window()).system

    assert first.names == second.names
    assert first.as_tuple() == second.as_tuple()
    assert all(isfinite(value) for value in first.values)
    assert len(first.names) == len(first.values)


def test_unattributed_events_are_counted_without_process_assignment():
    context = ContextEngine()
    buffer = TemporalEventBuffer()
    buffer.add(ev(EventType.FILE_MODIFIED, 2, target="/tmp/unattributed"), 1)
    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(), context.graph_snapshot(), start=at(0), end=at(60)
    )

    features = TemporalFeatureExtractor().extract(window)
    values = features.system.as_dict()
    assert values["event_count"] == 1
    assert values["unattributed_event_count"] == 1
    assert features.processes == {}


def test_feature_extractor_rejects_event_outside_window():
    import pytest

    window = make_window()
    bad_record = window.events[0].__class__(
        event=window.events[0].event,
        first_ts=at(-1),
        last_ts=window.events[0].last_ts,
        first_seq=window.events[0].first_seq,
        last_seq=window.events[0].last_seq,
        count=window.events[0].count,
        delta_t_ema=window.events[0].delta_t_ema,
        process_key=window.events[0].process_key,
    )
    bad_window = window.__class__(
        start=window.start,
        end=window.end,
        nodes=window.nodes,
        edges=window.edges,
        events=(bad_record, *window.events[1:]),
        process_subgraphs=window.process_subgraphs,
    )
    with pytest.raises(ValueError, match="outside"):
        TemporalFeatureExtractor().extract(bad_window)
