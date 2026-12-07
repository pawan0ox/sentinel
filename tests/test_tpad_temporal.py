from datetime import datetime, timezone
from types import MappingProxyType

import pytest
import torch

from sentinel.tpad.encoder import EdgeAwareGraphSAGEEncoder
from sentinel.tpad.model_input import GraphModelInput

from sentinel.tpad.temporal import TemporalFeaturePredictor


@pytest.fixture
def predictor():
    return TemporalFeaturePredictor(
        latent_dim=8, system_feature_dim=5, process_feature_dim=4,
        hidden_dim=16, dropout=0.0,
    )


def test_temporal_predictor_emits_system_and_per_process_forecasts(predictor):
    embeddings = torch.randn(4, 8)
    result = predictor(embeddings, {"process:10:100": 1, "process:20:200": 3})

    assert result.system_features.shape == (5,)
    assert set(result.process_features) == {"process:10:100", "process:20:200"}
    assert all(value.shape == (4,) for value in result.process_features.values())
    assert torch.isfinite(result.system_features).all()


def test_temporal_predictor_supports_empty_graph(predictor):
    embeddings = torch.empty((0, 8))
    result = predictor(embeddings, {})

    assert result.system_features.shape == (5,)
    assert result.process_features == {}
    assert torch.isfinite(result.system_features).all()


def test_temporal_predictor_backpropagates_through_system_and_process_heads(predictor):
    embeddings = torch.randn(3, 8, requires_grad=True)
    result = predictor(embeddings, {"process:10:100": 1})
    loss = result.system_features.square().mean()
    loss = loss + result.process_features["process:10:100"].square().mean()
    loss.backward()

    assert embeddings.grad is not None
    assert torch.isfinite(embeddings.grad).all()
    assert all(parameter.grad is not None for parameter in predictor.parameters())


def test_temporal_predictor_rejects_invalid_process_indices(predictor):
    with pytest.raises(ValueError, match="unknown node"):
        predictor(torch.randn(2, 8), {"process:10:100": 2})


def test_temporal_predictor_rejects_wrong_embedding_width(predictor):
    with pytest.raises(ValueError, match="latent feature dimension"):
        predictor(torch.randn(2, 7), {})


def test_temporal_predictor_rejects_nonfinite_embeddings(predictor):
    embeddings = torch.randn(2, 8)
    embeddings[0, 0] = float("nan")
    with pytest.raises(ValueError, match="finite"):
        predictor(embeddings, {})


def test_current_graph_flows_through_encoder_into_next_window_predictor():
    start = datetime(2026, 12, 1, tzinfo=timezone.utc)
    graph = GraphModelInput(
        start=start,
        end=start.replace(second=0) if False else start.replace(minute=1),
        node_keys=("process:10:100", "file:/tmp/a"),
        node_feature_names=("kind_process", "kind_file"),
        node_features=((1.0, 0.0), (0.0, 1.0)),
        edge_index=((0, 1),),
        edge_feature_names=("relation", "confidence"),
        edge_features=((1.0, 1.0),),
        process_node_indices=MappingProxyType({"process:10:100": 0}),
    )
    encoder = EdgeAwareGraphSAGEEncoder(
        node_input_dim=2, edge_input_dim=2, hidden_dim=8, output_dim=6, dropout=0.0
    )
    temporal = TemporalFeaturePredictor(
        latent_dim=6, system_feature_dim=3, process_feature_dim=2,
        hidden_dim=8, dropout=0.0,
    )

    from sentinel.tpad.temporal import encode_and_predict_next
    prediction = encode_and_predict_next(encoder, temporal, graph)

    assert prediction.system_features.shape == (3,)
    assert prediction.process_features["process:10:100"].shape == (2,)
