from types import MappingProxyType

import torch

from sentinel.context import ContextEngine
from sentinel.schema import EventType
from sentinel.tpad import TemporalEventBuffer, TemporalFeatureExtractor, TemporalGraphBuilder
from sentinel.tpad.losses import GraphReconstructionLoss
from sentinel.tpad.model_input import GraphInputBuilder
from sentinel.tpad.features import FeatureVector
from sentinel.tpad.normalization import FeatureNormalizer, TemporalFeatureTransformer

from .conftest import at, ev, proc


def _reviewed_file_window():
    context = ContextEngine()
    # This process is permitted graph context, but is not approved training evidence.
    context.handle(proc(100, 1, "context-worker", starttime=1000))

    approved_file_event = ev(
        EventType.FILE_MODIFIED, 5, target="/tmp/reviewed-file"
    )
    context.handle(approved_file_event)

    buffer = TemporalEventBuffer()
    assert buffer.add(approved_file_event, 1)

    return TemporalGraphBuilder().build_window(
        buffer.snapshot(),
        context.graph_snapshot(),
        start=at(0),
        end=at(60),
        target_event_ids={approved_file_event.event_id},
    )


def test_node_targets_include_approved_file_entity_but_exclude_context_only_process():
    window = _reviewed_file_window()
    model_input = GraphInputBuilder().build(window)

    file_index = model_input.node_keys.index("file:/tmp/reviewed-file")
    process_index = model_input.node_keys.index("process:100:1000")
    names = model_input.node_feature_names

    assert model_input.node_target_mask is not None
    file_mask = model_input.node_target_mask[file_index]
    process_mask = model_input.node_target_mask[process_index]

    assert file_mask[names.index("node_kind__file")]
    assert file_mask[names.index("window_file_operation_count")]
    assert file_mask[names.index("event_category_count__file")]
    assert file_mask[names.index("event_type_count__file_modified")]
    assert not file_mask[names.index("in_degree")]
    assert not file_mask[names.index("out_degree")]
    assert not any(process_mask)


def test_system_temporal_targets_exclude_context_graph_statistics():
    features = TemporalFeatureExtractor().extract(_reviewed_file_window())
    mask = dict(zip(features.system.names, features.system.target_mask))

    assert mask["event_count"] is True
    assert mask["event_type_count__file_modified"] is True
    assert mask["category_count__file"] is True
    # No approved network events is not evidence that network activity was absent:
    # those events may have been retained as context-only observations.
    assert mask["category_count__network"] is False
    assert mask["process_count"] is False
    assert mask["node_count"] is False
    assert mask["edge_count"] is False
    assert mask["node_kind_count__process"] is False
    assert features.processes == {}


def test_node_reconstruction_loss_uses_only_eligible_node_feature_cells():
    predictions = torch.zeros((2, 2), requires_grad=True)
    targets = torch.ones((2, 2))
    loss_fn = GraphReconstructionLoss()

    losses = loss_fn(
        node_predictions=predictions,
        node_targets=targets,
        node_binary_mask=torch.tensor([True, False]),
        node_numeric_scale=torch.ones(2),
        node_target_mask=torch.tensor([
            [True, False],
            [False, False],
        ]),
        relation_logits=torch.empty((0, 3)),
        relation_targets=torch.empty((0,), dtype=torch.long),
        confidence_logits=torch.empty((0, 3)),
        confidence_targets=torch.empty((0,), dtype=torch.long),
        time_predictions=torch.empty((0, 1)),
        time_targets=torch.empty((0, 1)),
    )

    losses["node"].backward()
    assert losses["node"].item() > 0
    assert predictions.grad[0, 0].abs().item() > 0
    assert predictions.grad[0, 1].item() == 0
    assert predictions.grad[1].abs().sum().item() == 0


def test_feature_target_masks_survive_temporal_and_fitted_normalization():
    vector = FeatureVector(
        ("event_count", "node_count"),
        (2.0, 10.0),
        (True, False),
    )
    transformed = TemporalFeatureTransformer().transform(vector)
    normalizer = FeatureNormalizer().fit((transformed,))
    normalized = normalizer.transform(transformed)

    assert transformed.target_mask == (True, False)
    assert normalized.target_mask == (True, False)
