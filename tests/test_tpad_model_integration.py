from datetime import datetime, timezone

import torch

from sentinel.context import ContextEngine
from sentinel.schema import EventType
from sentinel.tpad import (
    GraphInputBuilder,
    TemporalEventBuffer,
    TemporalGraphBuilder,
)
from sentinel.tpad.decoder import (
    EdgeAttributeDecoder,
    EdgeRelationDecoder,
    NodeFeatureDecoder,
)
from sentinel.tpad.encoder import EdgeAwareGraphSAGEEncoder, graph_input_to_tensors
from sentinel.tpad.losses import GraphReconstructionLoss
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS
from .conftest import at, ev, proc


def build_nonempty_model_input():
    context = ContextEngine()
    context.handle(proc(100, 1, "worker", starttime=1000))
    context.handle(ev(
        EventType.FILE_MODIFIED,
        2,
        pid=100,
        target="/tmp/report",
        metadata={"attribution": "fanotify"},
    ))

    buffer = TemporalEventBuffer()
    buffer.add(ev(
        EventType.FILE_ACCESSED,
        5,
        pid=100,
        target="/etc/shadow",
        metadata={"starttime": 1000},
    ), 1)
    buffer.add(ev(
        EventType.NETWORK_CONNECTION,
        8,
        pid=100,
        target="203.0.113.5:443",
        metadata={"starttime": 1000},
    ), 2)

    window = TemporalGraphBuilder().build_window(
        buffer.snapshot(),
        context.graph_snapshot(),
        start=at(0),
        end=at(60),
    )
    return GraphInputBuilder().build(window)


def run_model_and_loss(graph):
    nodes, edge_index, edge_features = graph_input_to_tensors(graph)
    latent_dim = 8

    encoder = EdgeAwareGraphSAGEEncoder(
        node_input_dim=nodes.size(1),
        edge_input_dim=edge_features.size(1),
        hidden_dim=16,
        output_dim=latent_dim,
        dropout=0.0,
    )
    node_decoder = NodeFeatureDecoder(
        latent_dim=latent_dim,
        node_feature_dim=nodes.size(1),
        hidden_dim=16,
        dropout=0.0,
    )
    relation_decoder = EdgeRelationDecoder(
        latent_dim=latent_dim,
        num_relations=len(EDGE_RELATIONS),
        hidden_dim=16,
        dropout=0.0,
    )
    attribute_decoder = EdgeAttributeDecoder(
        latent_dim=latent_dim,
        num_confidences=len(CONFIDENCES),
        hidden_dim=16,
        dropout=0.0,
    )

    embeddings = encoder(nodes, edge_index, edge_features)
    node_predictions = node_decoder(embeddings)
    relation_logits = relation_decoder(embeddings, edge_index)
    confidence_logits, time_predictions = attribute_decoder(embeddings, edge_index)

    relation_width = len(EDGE_RELATIONS)
    confidence_start = relation_width
    confidence_end = confidence_start + len(CONFIDENCES)
    time_column = confidence_end

    relation_targets = edge_features[:, :relation_width].argmax(dim=1)
    confidence_targets = edge_features[:, confidence_start:confidence_end].argmax(dim=1)
    time_targets = edge_features[:, time_column]

    node_binary_mask = torch.tensor(
        [name.startswith("node_kind__") for name in graph.node_feature_names],
        dtype=torch.bool,
    )
    # Unit scale is a deterministic integration-test fixture. Production
    # training must pass scales fitted on reviewed-benign training data.
    node_numeric_scale = torch.ones(nodes.size(1), dtype=nodes.dtype)

    objective = GraphReconstructionLoss(edge_time_scale_seconds=60.0)
    losses = objective(
        node_predictions=node_predictions,
        node_targets=nodes,
        node_binary_mask=node_binary_mask,
        node_numeric_scale=node_numeric_scale,
        relation_logits=relation_logits,
        relation_targets=relation_targets,
        confidence_logits=confidence_logits,
        confidence_targets=confidence_targets,
        time_predictions=time_predictions,
        time_targets=time_targets,
    )
    return (
        encoder,
        node_decoder,
        relation_decoder,
        attribute_decoder,
        embeddings,
        losses,
    )


def test_real_temporal_graph_flows_through_encoder_decoders_and_loss():
    graph = build_nonempty_model_input()
    assert graph.node_keys
    assert graph.edge_index

    (
        encoder,
        node_decoder,
        relation_decoder,
        attribute_decoder,
        embeddings,
        losses,
    ) = run_model_and_loss(graph)

    assert embeddings.shape == (len(graph.node_keys), 8)
    assert torch.isfinite(embeddings).all()
    assert torch.isfinite(losses["total"])
    assert losses["total"].item() >= 0.0

    losses["total"].backward()
    for model in (encoder, node_decoder, relation_decoder, attribute_decoder):
        assert all(parameter.grad is not None for parameter in model.parameters())
        assert all(torch.isfinite(parameter.grad).all() for parameter in model.parameters())


def test_empty_temporal_graph_flows_through_all_model_components():
    context = ContextEngine()
    start = datetime.fromtimestamp(0, tz=timezone.utc)
    end = datetime.fromtimestamp(60, tz=timezone.utc)
    window = TemporalGraphBuilder().build_window(
        (),
        context.graph_snapshot(),
        start=start,
        end=end,
    )
    graph = GraphInputBuilder().build(window)

    (
        _encoder,
        _node_decoder,
        _relation_decoder,
        _attribute_decoder,
        embeddings,
        losses,
    ) = run_model_and_loss(graph)

    assert embeddings.shape == (0, 8)
    assert all(torch.isfinite(value) for value in losses.values())
    assert losses["total"].item() == 0.0
