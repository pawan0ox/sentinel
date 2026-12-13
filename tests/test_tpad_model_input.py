from dataclasses import replace

import pytest

from sentinel.context import ContextEngine
from sentinel.schema import EventType
from sentinel.tpad import GraphInputBuilder, TemporalEventBuffer, TemporalGraphBuilder
from .conftest import at, ev, proc


def make_window():
    context = ContextEngine()
    context.handle(proc(100, 1, "worker", starttime=1000))
    context.handle(ev(EventType.FILE_MODIFIED, 2, pid=100, target="/tmp/report",
                      metadata={"attribution": "fanotify"}))
    buffer = TemporalEventBuffer()
    buffer.add(ev(EventType.FILE_ACCESSED, 5, pid=100, target="/etc/shadow",
                  metadata={"starttime": 1000}), 1)
    buffer.add(ev(EventType.NETWORK_CONNECTION, 8, pid=100, target="203.0.113.5:443",
                  metadata={"starttime": 1000}), 2)
    return TemporalGraphBuilder().build_window(
        buffer.snapshot(), context.graph_snapshot(), start=at(0), end=at(60)
    )


def test_graph_input_has_aligned_node_and_edge_matrices():
    graph = GraphInputBuilder().build(make_window())
    assert len(graph.node_keys) == len(graph.node_features)
    assert len(graph.edge_index) == len(graph.edge_features)
    assert all(len(row) == len(graph.node_feature_names) for row in graph.node_features)
    assert all(len(row) == len(graph.edge_feature_names) for row in graph.edge_features)


def test_graph_input_preserves_direction_and_process_evidence_mapping():
    graph = GraphInputBuilder().build(make_window())
    key = "process:100:1000"
    process_index = graph.process_node_indices[key]
    assert graph.node_keys[process_index] == key
    column = graph.node_feature_names.index("event_type_count__file_accessed")
    assert graph.node_features[process_index][column] == 1
    assert any(source == process_index for source, _ in graph.edge_index)


def test_graph_input_schema_is_deterministic_and_identifiers_are_not_features():
    builder = GraphInputBuilder()
    first, second = builder.build(make_window()), builder.build(make_window())
    assert first.node_feature_names == second.node_feature_names
    assert first.edge_feature_names == second.edge_feature_names
    assert first.node_features == second.node_features
    assert first.edge_features == second.edge_features
    assert "/etc/shadow" not in first.node_feature_names
    assert "203.0.113.5:443" not in first.node_feature_names


def test_graph_input_supports_empty_window():
    context = ContextEngine()
    window = TemporalGraphBuilder().build_window(
        (), context.graph_snapshot(), start=at(0), end=at(60)
    )
    graph = GraphInputBuilder().build(window)
    assert graph.node_keys == graph.node_features == graph.edge_index == graph.edge_features == ()


def test_graph_input_rejects_unknown_edge_relations():
    window = make_window()
    bad_edge = replace(window.edges[0], relation="unregistered_relation")
    with pytest.raises(ValueError, match="unknown graph edge relation"):
        GraphInputBuilder().build(replace(window, edges=(bad_edge, *window.edges[1:])))
def test_node_features_ignore_mutable_context_attributes_from_the_future():
    context = ContextEngine()
    context.handle(proc(100, 1, "worker", t=0, starttime=1000))
    context.handle(ev(EventType.FILE_MODIFIED, 2, pid=100, target="/tmp/report"))
    context.handle(ev(EventType.FILE_MODIFIED, 70, pid=100, target="/tmp/report"))
    context.handle(ev(EventType.PRIVILEGE_CHANGE, 70, pid=100,
                      metadata={"from_uid": 1000, "to_uid": 0}))

    buffer = TemporalEventBuffer()
    buffer.add(ev(EventType.FILE_MODIFIED, 2, pid=100, target="/tmp/report",
                  metadata={"starttime": 1000}), 1)
    buffer.add(ev(EventType.FILE_MODIFIED, 70, pid=100, target="/tmp/report",
                  metadata={"starttime": 1000}), 2)
    buffer.add(ev(EventType.PRIVILEGE_CHANGE, 70, pid=100,
                  metadata={"starttime": 1000, "from_uid": 1000, "to_uid": 0}), 3)

    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(), context.graph_snapshot(), start=at(0), end=at(60)
    )
    graph = GraphInputBuilder().build(window)
    process_index = graph.process_node_indices["process:100:1000"]
    names = graph.node_feature_names
    row = graph.node_features[process_index]

    assert row[names.index("window_file_operation_count")] == 1
    assert row[names.index("window_privilege_change_count")] == 0
    # The live ContextGraph node was last updated at t=70, but the latest
    # evidence available to this [0, 60) window is at t=2.
    assert row[names.index("last_seen_age_seconds")] == 58.0
    assert "is_placeholder" not in names
    assert "privilege_changes" not in names
    assert "file_operations" not in names



def test_node_binary_feature_mask_only_marks_node_kind_indicators():
    from sentinel.tpad.model_input import node_binary_feature_mask

    names = (
        "node_kind__process",
        "node_kind__file",
        "in_edge_confidence__observed",
        "out_edge_confidence__inferred",
        "in_degree",
        "event_type_count__file_modified",
    )

    assert node_binary_feature_mask(names) == (
        True, True, False, False, False, False,
    )


def test_node_binary_feature_mask_rejects_duplicate_or_invalid_names():
    from sentinel.tpad.model_input import node_binary_feature_mask

    with pytest.raises(ValueError, match="unique"):
        node_binary_feature_mask(("node_kind__process", "node_kind__process"))
    with pytest.raises(ValueError, match="non-empty"):
        node_binary_feature_mask(("node_kind__process", ""))


def test_context_edges_are_encoder_inputs_but_not_approved_targets():
    graph = GraphInputBuilder().build(make_window())
    assert len(graph.edge_target_mask) == len(graph.edge_features)
    # make_window's ContextGraph edges come from process/file context events;
    # its buffered events are not represented by those edge event IDs.
    assert graph.edge_target_mask
    assert not any(graph.edge_target_mask)
