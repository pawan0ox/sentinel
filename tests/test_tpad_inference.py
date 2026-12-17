from dataclasses import replace

import pytest
import torch

from sentinel.tpad.inference import TPADInferenceOutput, infer_window
from sentinel.tpad.checkpoint import load_checkpoint
from sentinel.tpad.training import TrainingConfig, train_tpad
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS, GraphModelInput
from sentinel.tpad.normalization import FeatureNormalizer
from tests.test_tpad_training import _dataset, _objective, _sample


def test_inference_reconstructs_graph_and_predicts_next_window_without_targets():
    objective = _objective()
    sample = _sample("test")
    result = infer_window(objective, sample.current_input)

    assert isinstance(result, TPADInferenceOutput)
    assert result.window_start == sample.current_start
    assert result.window_end == sample.current_end
    assert result.node_keys == sample.current_input.node_keys
    assert result.edge_index == sample.current_input.edge_index
    assert result.node_reconstruction.shape == (2, 2)
    assert result.edge_relation_logits.shape == (1, len(EDGE_RELATIONS))
    assert result.edge_confidence_logits.shape == (1, len(CONFIDENCES))
    assert result.edge_time_offsets.shape == (1, 1)
    assert result.node_target_mask.shape == (2, 2)
    assert result.edge_target_mask.shape == (1,)
    expected_node_mask = (
        torch.tensor(sample.current_input.node_target_mask, dtype=torch.bool)
        if sample.current_input.node_target_mask is not None
        else torch.zeros_like(result.node_target_mask)
    )
    expected_edge_mask = (
        torch.tensor(sample.current_input.edge_target_mask, dtype=torch.bool)
        if sample.current_input.edge_target_mask is not None
        else torch.zeros_like(result.edge_target_mask)
    )
    assert torch.equal(result.node_target_mask, expected_node_mask)
    assert torch.equal(result.edge_target_mask, expected_edge_mask)
    assert result.temporal_prediction.system_features.shape == (2,)
    assert set(result.temporal_prediction.process_features) == {"process:10:100"}
    assert result.temporal_prediction.process_features["process:10:100"].shape == (2,)
    tensors = (
        result.node_reconstruction,
        result.edge_relation_logits,
        result.edge_confidence_logits,
        result.edge_time_offsets,
        result.temporal_prediction.system_features,
        *result.temporal_prediction.process_features.values(),
    )
    assert all(torch.isfinite(value).all() for value in tensors)
    assert all(not value.requires_grad for value in tensors)
    assert objective.training is False


def test_missing_review_masks_match_training_fail_closed_behavior():
    objective = _objective()
    sample = _sample("test")
    unreviewed_graph = replace(
        sample.current_input, node_target_mask=None, edge_target_mask=None
    )
    unreviewed_sample = replace(
        sample,
        current_input=unreviewed_graph,
        target_input=unreviewed_graph,
    )

    training_result = objective(unreviewed_sample)
    inference_result = infer_window(objective, unreviewed_graph)

    assert training_result["node_target_count"].item() == 0
    assert training_result["edge_target_count"].item() == 0
    assert not inference_result.node_target_mask.any()
    assert not inference_result.edge_target_mask.any()
    assert inference_result.node_target_mask.shape == inference_result.node_reconstruction.shape
    assert inference_result.edge_target_mask.shape == (len(inference_result.edge_index),)
    # Both paths preserve temporal forecasting; only graph reconstruction is gated.
    assert training_result["system_target_count"].item() > 0
    assert torch.isfinite(inference_result.temporal_prediction.system_features).all()


def test_inference_uses_exact_training_encoder_preprocessing():
    objective = _objective()
    objective.node_binary_mask = torch.tensor([True, False])
    objective.node_numeric_scale = torch.tensor([1.0, 10.0])
    objective.edge_time_scale_seconds = 30.0
    sample = _sample("test")
    captured = []

    handle = objective.encoder.register_forward_pre_hook(
        lambda module, args: captured.append(
            (args[0].detach().clone(), args[2].detach().clone())
        )
    )
    try:
        objective(sample)
        training_nodes, training_edges = captured[-1]
        infer_window(objective, sample.current_input)
        inference_nodes, inference_edges = captured[-1]
    finally:
        handle.remove()

    assert torch.equal(inference_nodes, training_nodes)
    assert torch.equal(inference_edges, training_edges)
    raw_nodes = torch.tensor(sample.current_input.node_features, dtype=torch.float32)
    assert torch.equal(training_nodes[:, 0], raw_nodes[:, 0])
    assert torch.allclose(training_nodes[:, 1], raw_nodes[:, 1] / 10.0)
    raw_edge_time = torch.tensor(
        [row[-1] for row in sample.current_input.edge_features],
        dtype=torch.float32,
    )
    assert torch.allclose(training_edges[:, -1], raw_edge_time / 30.0)


def test_inference_edge_time_offsets_are_bounded_to_configured_window():
    objective = _objective()
    objective.edge_time_scale_seconds = 30.0
    result = infer_window(objective, _sample("test").current_input)

    assert torch.all(result.edge_time_offsets >= 0.0)
    assert torch.all(result.edge_time_offsets <= 30.0)


def test_inference_handles_empty_edge_graph():
    objective = _objective()
    graph = _sample("test").current_input
    empty_graph = GraphModelInput(
        start=graph.start,
        end=graph.end,
        node_keys=graph.node_keys,
        node_feature_names=graph.node_feature_names,
        node_features=graph.node_features,
        edge_index=(),
        edge_feature_names=graph.edge_feature_names,
        edge_features=(),
        process_node_indices=graph.process_node_indices,
    )

    result = infer_window(objective, empty_graph)

    assert result.edge_relation_logits.shape == (0, len(EDGE_RELATIONS))
    assert result.edge_confidence_logits.shape == (0, len(CONFIDENCES))
    assert result.edge_time_offsets.shape == (0, 1)
    assert result.node_reconstruction.shape == (2, 2)
    assert result.node_target_mask.shape == (2, 2)
    assert result.edge_target_mask.shape == (0,)


def test_inference_rejects_checkpoint_feature_order_mismatch():
    objective = _objective()
    graph = _sample("test").current_input
    objective.expected_feature_schema = {
        "node": tuple(graph.node_feature_names),
        "edge": tuple(graph.edge_feature_names),
        "system": ("feature_a", "feature_b"),
        "process": ("process_a", "process_b"),
    }
    reordered = replace(
        graph,
        node_feature_names=tuple(reversed(graph.node_feature_names)),
    )
    with pytest.raises(ValueError, match="node feature schema does not match the loaded checkpoint"):
        infer_window(objective, reordered)


def test_inference_rejects_wrong_model_and_graph_types():
    with pytest.raises(TypeError, match="objective"):
        infer_window(object(), _sample("test").current_input)
    with pytest.raises(TypeError, match="graph"):
        infer_window(_objective(), object())



def test_saved_checkpoint_runs_end_to_end_inference(tmp_path):
    checkpoint = tmp_path / "stage4.pt"
    dataset = _dataset()
    # Checkpoint loading deliberately requires fitted preprocessing state.
    # Fit these fixture normalizers from training samples only, as production does.
    system_vectors = tuple(
        vector
        for sample in dataset.train.samples
        for vector in (sample.current_features.system, sample.target_features.system)
    )
    process_vectors = tuple(
        vector
        for sample in dataset.train.samples
        for window in (sample.current_features, sample.target_features)
        for vector in window.processes.values()
    )
    dataset = replace(
        dataset,
        system_normalizer=FeatureNormalizer().fit(system_vectors),
        process_normalizer=FeatureNormalizer().fit(process_vectors),
    )
    trained = _objective()
    train_tpad(
        trained,
        dataset,
        TrainingConfig(device="cpu", epochs=1, checkpoint_path=checkpoint),
    )

    restored = _objective()
    loaded = load_checkpoint(checkpoint, restored)
    result = infer_window(restored, _sample("test").current_input)

    assert loaded.epoch == 1
    assert restored.expected_feature_schema == loaded.feature_schema
    assert result.node_reconstruction.shape == (2, 2)
    assert result.temporal_prediction.system_features.shape == (2,)
