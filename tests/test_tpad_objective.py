from dataclasses import replace
from datetime import datetime, timedelta, timezone
from types import MappingProxyType

import pytest
import torch

from sentinel.tpad.decoder import (
    EdgeAttributeDecoder,
    EdgeRelationDecoder,
    NodeFeatureDecoder,
)
from sentinel.tpad.encoder import EdgeAwareGraphSAGEEncoder
from sentinel.tpad.features import FeatureVector
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS, GraphModelInput
from sentinel.tpad.objective import CombinedTPADObjective
from sentinel.tpad.temporal import TemporalFeaturePredictor
from sentinel.tpad.dataset.normalization import (
    NormalizedSequenceSample,
    NormalizedWindowFeatures,
)


SYSTEM_NAMES = ("event_rate", "process_count")
PROCESS_NAMES = ("event_count", "network_count")
EDGE_NAMES = (
    *(f"relation__{name}" for name in EDGE_RELATIONS),
    *(f"confidence__{name}" for name in CONFIDENCES),
    "edge_time_offset_seconds",
)


def _graph(with_edge=True):
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    edges = ((0, 1),) if with_edge else ()
    edge_row = (
        tuple(float(name == "created") for name in EDGE_RELATIONS)
        + tuple(float(name == "observed") for name in CONFIDENCES)
        + (12.0,)
    )
    return GraphModelInput(
        start=start,
        end=start + timedelta(seconds=60),
        node_keys=("process:10:100", "file:/tmp/a"),
        node_feature_names=("kind_process", "kind_file"),
        node_features=((1.0, 0.0), (0.0, 1.0)),
        edge_index=edges,
        edge_feature_names=EDGE_NAMES,
        edge_features=(edge_row,) if with_edge else (),
        process_node_indices=MappingProxyType({"process:10:100": 0}),
        edge_target_mask=(True,) if with_edge else (),
        node_target_mask=((True, True), (True, True)),
    )


def _window_features(system, process):
    return NormalizedWindowFeatures(
        start=datetime(2026, 12, 1, tzinfo=timezone.utc),
        end=datetime(2026, 12, 1, tzinfo=timezone.utc) + timedelta(seconds=60),
        system=FeatureVector(SYSTEM_NAMES, tuple(system), (True, True)),
        processes=MappingProxyType({
            "process:10:100": FeatureVector(PROCESS_NAMES, tuple(process), (True, True))
        }),
    )


def _sample(*, with_edge=True, target_has_process=True):
    current = _window_features((0.2, 0.3), (0.1, 0.4))
    target = _window_features((0.4, 0.5), (0.3, 0.6))
    if not target_has_process:
        target = NormalizedWindowFeatures(
            start=target.start,
            end=target.end,
            system=target.system,
            processes=MappingProxyType({}),
        )
    graph = _graph(with_edge=with_edge)
    return NormalizedSequenceSample(
        session_name="session-a",
        split="train",
        current_features=current,
        target_features=target,
        current_input=graph,
        target_input=graph,
        current_start=graph.start,
        current_end=graph.end,
        target_start=graph.start + timedelta(seconds=10),
        target_end=graph.end + timedelta(seconds=10),
    )


@pytest.fixture
def objective():
    encoder = EdgeAwareGraphSAGEEncoder(
        node_input_dim=2, edge_input_dim=len(EDGE_NAMES),
        hidden_dim=8, output_dim=4, dropout=0.0,
    )
    return CombinedTPADObjective(
        encoder,
        NodeFeatureDecoder(latent_dim=4, node_feature_dim=2, hidden_dim=8, dropout=0.0),
        EdgeRelationDecoder(latent_dim=4, num_relations=len(EDGE_RELATIONS), hidden_dim=8, dropout=0.0),
        EdgeAttributeDecoder(latent_dim=4, num_confidences=len(CONFIDENCES), hidden_dim=8, dropout=0.0),
        TemporalFeaturePredictor(
            latent_dim=4, system_feature_dim=2, process_feature_dim=2,
            hidden_dim=8, dropout=0.0,
        ),
        node_binary_mask=torch.tensor([True, True]),
        node_numeric_scale=torch.ones(2),
    )


def test_combined_objective_returns_graph_and_temporal_components(objective):
    result = objective(_sample())

    assert {
        "total", "graph_reconstruction", "temporal_prediction",
        "temporal_system", "temporal_process", "graph_node",
        "graph_edge_relation", "graph_edge_confidence", "graph_edge_time",
        "matched_process_count", "node_target_count", "edge_target_count",
        "system_target_count", "process_target_count", "supervision_target_count",
    } == set(result)
    assert all(torch.isfinite(value).all() for value in result.values())
    assert result["matched_process_count"].item() == 1
    expected = result["graph_reconstruction"] + result["temporal_prediction"]
    assert torch.allclose(result["total"], expected)


def test_missing_review_masks_disable_graph_reconstruction_targets(objective):
    sample = _sample()
    unreviewed_graph = replace(sample.current_input, node_target_mask=None, edge_target_mask=None)
    unreviewed_sample = NormalizedSequenceSample(
        session_name=sample.session_name,
        split=sample.split,
        current_features=sample.current_features,
        target_features=sample.target_features,
        current_input=unreviewed_graph,
        target_input=unreviewed_graph,
        current_start=sample.current_start,
        current_end=sample.current_end,
        target_start=sample.target_start,
        target_end=sample.target_end,
    )

    result = objective(unreviewed_sample)

    assert result["node_target_count"].item() == 0
    assert result["edge_target_count"].item() == 0
    assert result["graph_node"].item() == 0.0
    assert result["graph_edge_relation"].item() == 0.0
    assert result["graph_edge_confidence"].item() == 0.0
    assert result["graph_edge_time"].item() == 0.0
    # Independently reviewed next-window temporal targets remain usable.
    assert result["system_target_count"].item() == 2
    assert result["process_target_count"].item() == 2
    assert result["supervision_target_count"].item() == 4


def test_missing_temporal_review_masks_disable_temporal_supervision(objective):
    sample = _sample()
    unreviewed_graph = replace(sample.current_input, node_target_mask=None, edge_target_mask=None)
    unreviewed_system = replace(sample.target_features.system, target_mask=None)
    unreviewed_process = replace(sample.target_features.processes["process:10:100"], target_mask=None)
    unreviewed_target = replace(sample.target_features, system=unreviewed_system, processes=MappingProxyType({"process:10:100": unreviewed_process}))
    unreviewed_sample = replace(sample, current_input=unreviewed_graph, target_input=unreviewed_graph, target_features=unreviewed_target)
    result = objective(unreviewed_sample)
    assert result["node_target_count"].item() == 0
    assert result["edge_target_count"].item() == 0
    assert result["system_target_count"].item() == 0
    assert result["process_target_count"].item() == 0
    assert result["supervision_target_count"].item() == 0
    assert result["temporal_system"].item() == 0.0
    assert result["temporal_process"].item() == 0.0


def test_partial_temporal_review_mask_supervises_only_approved_features(objective):
    sample = _sample()
    system = replace(sample.target_features.system, target_mask=(True, False))
    process = replace(sample.target_features.processes["process:10:100"], target_mask=(False, True))
    target = replace(sample.target_features, system=system, processes=MappingProxyType({"process:10:100": process}))
    result = objective(replace(sample, target_features=target))
    assert result["system_target_count"].item() == 1
    assert result["process_target_count"].item() == 1
    assert result["supervision_target_count"].item() == 6


def test_encoder_receives_scaled_numeric_nodes_and_edge_time(objective):
    objective.node_binary_mask = torch.tensor([True, False])
    objective.node_numeric_scale = torch.tensor([1.0, 10.0])
    captured = {}

    def capture_inputs(module, args):
        captured["nodes"] = args[0].detach().clone()
        captured["edges"] = args[2].detach().clone()

    handle = objective.encoder.register_forward_pre_hook(capture_inputs)
    try:
        result = objective(_sample())
    finally:
        handle.remove()

    assert torch.allclose(captured["nodes"], torch.tensor([[1.0, 0.0], [0.0, 0.1]]))
    assert captured["edges"][0, -1].item() == pytest.approx(12.0 / 60.0)
    # Reconstruction still uses the original seconds-based edge target.
    assert result["graph_edge_time"].item() >= 0.0


def test_edge_time_predictions_are_bounded_to_window(objective):
    captured = {}

    def capture_loss_inputs(module, args, kwargs):
        captured["time_predictions"] = kwargs["time_predictions"].detach().clone()
        captured["time_targets"] = kwargs["time_targets"].detach().clone()

    handle = objective.graph_loss.register_forward_pre_hook(
        capture_loss_inputs, with_kwargs=True
    )
    try:
        objective(_sample())
    finally:
        handle.remove()

    predictions = captured["time_predictions"]
    assert torch.all(predictions >= 0.0)
    assert torch.all(predictions <= objective.edge_time_scale_seconds)
    assert torch.all(captured["time_targets"] >= 0.0)
    assert torch.all(captured["time_targets"] <= objective.edge_time_scale_seconds)


def test_historical_context_edges_are_not_reconstruction_targets(objective):
    sample = _sample()
    graph = sample.current_input
    historical_row = (
        tuple(float(name == "spawned") for name in EDGE_RELATIONS)
        + tuple(float(name == "observed") for name in CONFIDENCES)
        + (-15.0,)
    )
    current_row = graph.edge_features[0]
    mixed_graph = GraphModelInput(
        start=graph.start,
        end=graph.end,
        node_keys=graph.node_keys,
        node_feature_names=graph.node_feature_names,
        node_features=graph.node_features,
        edge_index=((0, 1), (1, 0)),
        edge_feature_names=graph.edge_feature_names,
        edge_features=(historical_row, current_row),
        process_node_indices=graph.process_node_indices,
        edge_target_mask=(False, True),
        node_target_mask=graph.node_target_mask,
    )
    mixed_sample = NormalizedSequenceSample(
        session_name=sample.session_name,
        split=sample.split,
        current_features=sample.current_features,
        target_features=sample.target_features,
        current_input=mixed_graph,
        target_input=mixed_graph,
        current_start=sample.current_start,
        current_end=sample.current_end,
        target_start=sample.target_start,
        target_end=sample.target_end,
    )
    captured = {}

    def capture_encoder_inputs(module, args):
        captured["context_edge_count"] = args[1].size(1)

    def capture_loss_inputs(module, args, kwargs):
        captured["target_count"] = kwargs["time_targets"].numel()
        captured["time_targets"] = kwargs["time_targets"].detach().clone()

    encoder_handle = objective.encoder.register_forward_pre_hook(capture_encoder_inputs)
    loss_handle = objective.graph_loss.register_forward_pre_hook(
        capture_loss_inputs, with_kwargs=True
    )
    try:
        result = objective(mixed_sample)
    finally:
        encoder_handle.remove()
        loss_handle.remove()

    # Historical edges remain in the graph encoder's context.
    assert captured["context_edge_count"] == 2
    # Only the current-window edge is a reconstruction target.
    assert captured["target_count"] == 1
    assert captured["time_targets"].tolist() == pytest.approx([12.0])
    assert torch.isfinite(result["total"])


def test_combined_objective_backpropagates_through_all_model_components(objective):
    result = objective(_sample())
    result["total"].backward()

    for module in (
        objective.encoder, objective.node_decoder, objective.relation_decoder,
        objective.edge_attribute_decoder, objective.temporal_predictor,
    ):
        gradients = [p.grad for p in module.parameters() if p.requires_grad]
        assert gradients
        assert all(gradient is not None for gradient in gradients)
        assert all(torch.isfinite(gradient).all() for gradient in gradients)


def test_combined_objective_handles_graphs_without_edges(objective):
    result = objective(_sample(with_edge=False))

    assert result["graph_edge_relation"].item() == 0.0
    assert result["graph_edge_confidence"].item() == 0.0
    assert result["graph_edge_time"].item() == 0.0
    assert torch.isfinite(result["total"])


def test_process_forecast_is_not_scored_when_process_is_absent_from_target(objective):
    result = objective(_sample(target_has_process=False))

    assert result["matched_process_count"].item() == 0
    assert result["temporal_process"].item() == 0.0
    assert torch.isfinite(result["temporal_prediction"])


def test_objective_rejects_incompatible_temporal_feature_schema(objective):
    sample = _sample()
    bad_target = NormalizedWindowFeatures(
        start=sample.target_features.start,
        end=sample.target_features.end,
        system=FeatureVector(("different", "schema"), (0.4, 0.5)),
        processes=sample.target_features.processes,
    )
    bad_sample = NormalizedSequenceSample(
        session_name=sample.session_name,
        split=sample.split,
        current_features=sample.current_features,
        target_features=bad_target,
        current_input=sample.current_input,
        target_input=sample.target_input,
        current_start=sample.current_start,
        current_end=sample.current_end,
        target_start=sample.target_start,
        target_end=sample.target_end,
    )
    with pytest.raises(ValueError, match="feature schemas must match"):
        objective(bad_sample)


def test_objective_rejects_invalid_top_level_weights():
    with pytest.raises(ValueError, match="at least one"):
        CombinedTPADObjective(
            EdgeAwareGraphSAGEEncoder(2, len(EDGE_NAMES), hidden_dim=8, output_dim=4),
            NodeFeatureDecoder(4, 2),
            EdgeRelationDecoder(4, len(EDGE_RELATIONS)),
            EdgeAttributeDecoder(4, len(CONFIDENCES)),
            TemporalFeaturePredictor(4, 2, 2),
            node_binary_mask=torch.tensor([True, True]),
            node_numeric_scale=torch.ones(2),
            graph_weight=0.0,
            temporal_weight=0.0,
        )


def test_current_window_context_edge_is_not_a_reconstruction_target(objective):
    sample = _sample()
    graph = sample.current_input
    row = graph.edge_features[0]
    context_graph = GraphModelInput(
        start=graph.start,
        end=graph.end,
        node_keys=graph.node_keys,
        node_feature_names=graph.node_feature_names,
        node_features=graph.node_features,
        edge_index=graph.edge_index,
        edge_feature_names=graph.edge_feature_names,
        edge_features=(row,),
        process_node_indices=graph.process_node_indices,
        edge_target_mask=(False,),
    )
    context_sample = NormalizedSequenceSample(
        session_name=sample.session_name,
        split=sample.split,
        current_features=sample.current_features,
        target_features=sample.target_features,
        current_input=context_graph,
        target_input=context_graph,
        current_start=sample.current_start,
        current_end=sample.current_end,
        target_start=sample.target_start,
        target_end=sample.target_end,
    )
    captured = {}
    handle = objective.graph_loss.register_forward_pre_hook(
        lambda module, args, kwargs: captured.update(
            target_count=kwargs["time_targets"].numel()
        ), with_kwargs=True,
    )
    try:
        objective(context_sample)
    finally:
        handle.remove()
    assert captured["target_count"] == 0
