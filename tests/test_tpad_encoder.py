from datetime import datetime, timezone

import pytest
import torch

from sentinel.context import ContextEngine
from sentinel.tpad import GraphInputBuilder, TemporalGraphBuilder
from sentinel.tpad.encoder import (
    EdgeAwareGraphSAGEEncoder,
    graph_input_to_tensors,
)


@pytest.fixture
def encoder():
    return EdgeAwareGraphSAGEEncoder(
        node_input_dim=4,
        edge_input_dim=3,
        hidden_dim=8,
        output_dim=5,
        dropout=0.0,
    )


def sample_graph():
    nodes = torch.tensor([
        [1.0, 0.0, 0.0, 0.0],
        [0.0, 1.0, 0.0, 0.0],
        [0.0, 0.0, 1.0, 0.0],
    ])
    edges = torch.tensor([[0, 1], [1, 2]], dtype=torch.long)
    edge_features = torch.tensor([
        [1.0, 0.0, 0.0],
        [0.0, 1.0, 0.0],
    ])
    return nodes, edges, edge_features


def test_encoder_output_shape(encoder):
    nodes, edges, edge_features = sample_graph()
    output = encoder(nodes, edges, edge_features)
    assert output.shape == (3, 5)
    assert torch.isfinite(output).all()


def test_encoder_supports_isolated_nodes(encoder):
    nodes = torch.randn(3, 4)
    edges = torch.empty((2, 0), dtype=torch.long)
    edge_features = torch.empty((0, 3))
    output = encoder(nodes, edges, edge_features)
    assert output.shape == (3, 5)
    assert torch.isfinite(output).all()


def test_encoder_supports_empty_graph(encoder):
    nodes = torch.empty((0, 4))
    edges = torch.empty((2, 0), dtype=torch.long)
    edge_features = torch.empty((0, 3))
    output = encoder(nodes, edges, edge_features)
    assert output.shape == (0, 5)


def test_edge_features_affect_embeddings(encoder):
    encoder.eval()
    nodes, edges, edge_features = sample_graph()
    original = encoder(nodes, edges, edge_features)
    changed = encoder(nodes, edges, torch.zeros_like(edge_features))
    assert not torch.allclose(original, changed)


def test_edge_direction_affects_embeddings(encoder):
    encoder.eval()
    nodes, edges, edge_features = sample_graph()
    forward = encoder(nodes, edges, edge_features)
    reverse = encoder(nodes, edges.flip(0), edge_features)
    assert not torch.allclose(forward, reverse)


def test_encoder_supports_backpropagation(encoder):
    nodes, edges, edge_features = sample_graph()
    nodes.requires_grad_()
    edge_features.requires_grad_()
    output = encoder(nodes, edges, edge_features)
    output.square().mean().backward()
    assert nodes.grad is not None
    assert edge_features.grad is not None
    assert torch.isfinite(nodes.grad).all()
    assert torch.isfinite(edge_features.grad).all()
    assert all(parameter.grad is not None for parameter in encoder.parameters())


def test_encoder_rejects_invalid_edge_index(encoder):
    nodes = torch.randn(3, 4)
    edges = torch.tensor([[0], [3]], dtype=torch.long)
    edge_features = torch.randn(1, 3)
    with pytest.raises(ValueError, match="unknown node"):
        encoder(nodes, edges, edge_features)


def test_encoder_rejects_mismatched_edge_features(encoder):
    nodes = torch.randn(3, 4)
    edges = torch.tensor([[0, 1], [1, 2]], dtype=torch.long)
    edge_features = torch.randn(1, 3)
    with pytest.raises(ValueError, match="must align"):
        encoder(nodes, edges, edge_features)


def test_encoder_rejects_nonfinite_features(encoder):
    nodes, edges, edge_features = sample_graph()
    nodes[0, 0] = float("nan")
    with pytest.raises(ValueError, match="must be finite"):
        encoder(nodes, edges, edge_features)


def test_encoder_rejects_wrong_node_dimension(encoder):
    nodes = torch.randn(3, 6)
    edges = torch.empty((2, 0), dtype=torch.long)
    edge_features = torch.empty((0, 3))
    with pytest.raises(ValueError, match="node feature dimension"):
        encoder(nodes, edges, edge_features)


def test_graph_input_converts_to_pytorch_tensors():
    context = ContextEngine()
    start = datetime.fromtimestamp(0, tz=timezone.utc)
    end = datetime.fromtimestamp(60, tz=timezone.utc)
    window = TemporalGraphBuilder().build_window(
        (), context.graph_snapshot(), start=start, end=end
    )
    graph = GraphInputBuilder().build(window)

    nodes, edges, edge_features = graph_input_to_tensors(graph)

    assert nodes.shape == (0, len(graph.node_feature_names))
    assert edges.shape == (2, 0)
    assert edge_features.shape == (0, len(graph.edge_feature_names))
    assert nodes.dtype == torch.float32
    assert edges.dtype == torch.long


def test_graph_input_tensor_conversion_rejects_wrong_type():
    with pytest.raises(TypeError, match="GraphModelInput"):
        graph_input_to_tensors("not a graph")

def test_nonempty_graph_input_flows_through_encoder():
    from sentinel.schema import EventType
    from sentinel.tpad import TemporalEventBuffer
    from .conftest import at, ev, proc

    context = ContextEngine()
    context.handle(proc(100, 1, "worker", starttime=1000))
    context.handle(ev(EventType.FILE_MODIFIED, 2, pid=100, target="/tmp/report",
                      metadata={"attribution": "fanotify"}))

    buffer = TemporalEventBuffer()
    buffer.add(ev(EventType.FILE_ACCESSED, 5, pid=100, target="/etc/shadow",
                  metadata={"starttime": 1000}), 1)
    buffer.add(ev(EventType.NETWORK_CONNECTION, 8, pid=100, target="203.0.113.5:443",
                  metadata={"starttime": 1000}), 2)

    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(), context.graph_snapshot(), start=at(0), end=at(60)
    )
    graph = GraphInputBuilder().build(window)
    nodes, edges, edge_features = graph_input_to_tensors(graph)

    encoder = EdgeAwareGraphSAGEEncoder(
        node_input_dim=nodes.size(1),
        edge_input_dim=edge_features.size(1),
        hidden_dim=16,
        output_dim=8,
        dropout=0.0,
    )
    embeddings = encoder(nodes, edges, edge_features)

    assert nodes.size(0) > 0
    assert edges.size(1) > 0
    assert embeddings.shape == (nodes.size(0), 8)
    assert torch.isfinite(embeddings).all()
