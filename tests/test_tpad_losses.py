import pytest
import torch

from sentinel.tpad.losses import GraphReconstructionLoss


@pytest.fixture
def loss_fn():
    return GraphReconstructionLoss(edge_time_scale_seconds=60.0)


def _node_inputs(requires_grad=False):
    predictions = torch.randn(3, 4, requires_grad=requires_grad)
    targets = torch.tensor([
        [1.0, 0.0, 2.0, 4.0],
        [0.0, 1.0, 1.0, 8.0],
        [1.0, 0.0, 3.0, 6.0],
    ])
    binary_mask = torch.tensor([True, True, False, False])
    numeric_scale = torch.tensor([1.0, 1.0, 2.0, 4.0])
    return predictions, targets, binary_mask, numeric_scale


def test_reconstruction_loss_returns_all_components(loss_fn):
    nodes, targets, mask, scales = _node_inputs()
    relation_logits = torch.randn(2, 5)
    relation_targets = torch.tensor([1, 3], dtype=torch.long)
    confidence_logits = torch.randn(2, 3)
    confidence_targets = torch.tensor([0, 2], dtype=torch.long)
    time_predictions = torch.tensor([[12.0], [30.0]])
    time_targets = torch.tensor([[10.0], [25.0]])

    result = loss_fn(
        node_predictions=nodes,
        node_targets=targets,
        node_binary_mask=mask,
        node_numeric_scale=scales,
        relation_logits=relation_logits,
        relation_targets=relation_targets,
        confidence_logits=confidence_logits,
        confidence_targets=confidence_targets,
        time_predictions=time_predictions,
        time_targets=time_targets,
    )

    assert set(result) == {"total", "node", "edge_relation", "edge_confidence", "edge_time"}
    assert all(torch.isfinite(value) for value in result.values())
    expected = result["node"] + result["edge_relation"] + result["edge_confidence"] + result["edge_time"]
    assert torch.allclose(result["total"], expected)


def test_node_loss_supports_empty_node_batch(loss_fn):
    nodes = torch.empty((0, 3), requires_grad=True)
    targets = torch.empty((0, 3))
    result = loss_fn(
        node_predictions=nodes,
        node_targets=targets,
        node_binary_mask=torch.tensor([True, False, False]),
        node_numeric_scale=torch.ones(3),
    )

    assert result["node"].item() == 0.0
    assert result["total"].item() == 0.0


def test_edge_losses_support_empty_candidate_edges(loss_fn):
    nodes, targets, mask, scales = _node_inputs()
    result = loss_fn(
        node_predictions=nodes,
        node_targets=targets,
        node_binary_mask=mask,
        node_numeric_scale=scales,
        relation_logits=torch.empty((0, 4)),
        relation_targets=torch.empty((0,), dtype=torch.long),
        confidence_logits=torch.empty((0, 3)),
        confidence_targets=torch.empty((0,), dtype=torch.long),
        time_predictions=torch.empty((0, 1)),
        time_targets=torch.empty((0, 1)),
    )

    assert result["edge_relation"].item() == 0.0
    assert result["edge_confidence"].item() == 0.0
    assert result["edge_time"].item() == 0.0
    assert torch.isfinite(result["total"])


def test_reconstruction_loss_backpropagates_through_all_branches(loss_fn):
    nodes, targets, mask, scales = _node_inputs(requires_grad=True)
    relation_logits = torch.randn(2, 4, requires_grad=True)
    confidence_logits = torch.randn(2, 3, requires_grad=True)
    time_predictions = torch.randn(2, 1, requires_grad=True)

    result = loss_fn(
        node_predictions=nodes,
        node_targets=targets,
        node_binary_mask=mask,
        node_numeric_scale=scales,
        relation_logits=relation_logits,
        relation_targets=torch.tensor([1, 2]),
        confidence_logits=confidence_logits,
        confidence_targets=torch.tensor([0, 1]),
        time_predictions=time_predictions,
        time_targets=torch.tensor([10.0, 20.0]),
    )
    result["total"].backward()

    for tensor in (nodes, relation_logits, confidence_logits, time_predictions):
        assert tensor.grad is not None
        assert torch.isfinite(tensor.grad).all()


def test_loss_weights_control_total(loss_fn):
    nodes, targets, mask, scales = _node_inputs()
    weighted = GraphReconstructionLoss(
        node_weight=2.0,
        relation_weight=0.0,
        confidence_weight=0.0,
        time_weight=0.0,
    )
    result = weighted(
        node_predictions=nodes,
        node_targets=targets,
        node_binary_mask=mask,
        node_numeric_scale=scales,
    )
    assert torch.allclose(result["total"], 2.0 * result["node"])


def test_loss_requires_paired_edge_logits_and_targets(loss_fn):
    nodes, targets, mask, scales = _node_inputs()
    with pytest.raises(ValueError, match="supplied together"):
        loss_fn(
            node_predictions=nodes,
            node_targets=targets,
            node_binary_mask=mask,
            node_numeric_scale=scales,
            relation_logits=torch.randn(2, 4),
        )


def test_loss_rejects_invalid_node_masks_and_scales(loss_fn):
    nodes, targets, mask, scales = _node_inputs()
    with pytest.raises(ValueError, match="bool tensor"):
        loss_fn(
            node_predictions=nodes,
            node_targets=targets,
            node_binary_mask=mask.long(),
            node_numeric_scale=scales,
        )
    scales[2] = 0.0
    with pytest.raises(ValueError, match="must be positive"):
        loss_fn(
            node_predictions=nodes,
            node_targets=targets,
            node_binary_mask=mask,
            node_numeric_scale=scales,
        )


def test_loss_rejects_invalid_class_targets(loss_fn):
    nodes, targets, mask, scales = _node_inputs()
    with pytest.raises(ValueError, match="out of range"):
        loss_fn(
            node_predictions=nodes,
            node_targets=targets,
            node_binary_mask=mask,
            node_numeric_scale=scales,
            confidence_logits=torch.randn(1, 3),
            confidence_targets=torch.tensor([3]),
        )


def test_loss_rejects_nonbinary_node_targets(loss_fn):
    nodes, targets, mask, scales = _node_inputs()
    targets[0, 0] = 2.0
    with pytest.raises(ValueError, match=r"\[0, 1\]"):
        loss_fn(
            node_predictions=nodes,
            node_targets=targets,
            node_binary_mask=mask,
            node_numeric_scale=scales,
        )


def test_loss_validates_time_shapes_and_finite_values(loss_fn):
    nodes, targets, mask, scales = _node_inputs()
    with pytest.raises(ValueError, match="matching"):
        loss_fn(
            node_predictions=nodes,
            node_targets=targets,
            node_binary_mask=mask,
            node_numeric_scale=scales,
            time_predictions=torch.randn(2, 2),
            time_targets=torch.randn(2, 1),
        )
    bad_time = torch.tensor([float("nan")])
    with pytest.raises(ValueError, match="must be finite"):
        loss_fn(
            node_predictions=nodes,
            node_targets=targets,
            node_binary_mask=mask,
            node_numeric_scale=scales,
            time_predictions=bad_time,
            time_targets=torch.zeros(1),
        )


def test_loss_validates_configuration():
    with pytest.raises(ValueError, match="at least one"):
        GraphReconstructionLoss(
            node_weight=0.0,
            relation_weight=0.0,
            confidence_weight=0.0,
            time_weight=0.0,
        )
    with pytest.raises(ValueError, match="edge_time_scale_seconds"):
        GraphReconstructionLoss(edge_time_scale_seconds=0.0)
