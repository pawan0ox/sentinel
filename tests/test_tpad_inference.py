import pytest
import torch

from sentinel.tpad.inference import TPADInferenceOutput, infer_window
from sentinel.tpad.checkpoint import load_checkpoint
from sentinel.tpad.training import TrainingConfig, train_tpad
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS, GraphModelInput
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


def test_inference_rejects_wrong_model_and_graph_types():
    with pytest.raises(TypeError, match="objective"):
        infer_window(object(), _sample("test").current_input)
    with pytest.raises(TypeError, match="graph"):
        infer_window(_objective(), object())



def test_saved_checkpoint_runs_end_to_end_inference(tmp_path):
    checkpoint = tmp_path / "stage4.pt"
    trained = _objective()
    train_tpad(
        trained,
        _dataset(),
        TrainingConfig(device="cpu", epochs=1, checkpoint_path=checkpoint),
    )

    restored = _objective()
    loaded = load_checkpoint(checkpoint, restored)
    result = infer_window(restored, _sample("test").current_input)

    assert loaded.epoch == 1
    assert result.node_reconstruction.shape == (2, 2)
    assert result.temporal_prediction.system_features.shape == (2,)
