"""Multi-branch reconstruction losses for TPAD.

PyTorch is optional. Import this module only when TPAD model training is used.
Feature scales and binary-feature masks are supplied by the training pipeline
and must be fitted/derived from the reviewed-benign training split only.
"""
from __future__ import annotations

import torch
import torch.nn.functional as F
from torch import nn


class GraphReconstructionLoss(nn.Module):
    """Combine node, edge-relation, edge-confidence, and edge-time losses.

    Node indicator columns use binary cross entropy with logits. Remaining
    node columns use Smooth L1 on residuals divided by benign-training scales.
    Relationship and confidence branches use cross entropy. Event-time offsets
    use Smooth L1 after division by edge_time_scale_seconds.

    Edge branches are optional, which supports staged training and graphs
    without candidate edges. Missing branches contribute differentiable zero.
    The returned mapping contains each unweighted component and the weighted
    total. No scales are fitted from validation or live data here.
    """

    def __init__(
        self,
        *,
        node_weight: float = 1.0,
        relation_weight: float = 1.0,
        confidence_weight: float = 1.0,
        time_weight: float = 1.0,
        edge_time_scale_seconds: float = 60.0,
    ) -> None:
        super().__init__()
        weights = (node_weight, relation_weight, confidence_weight, time_weight)
        if any(not torch.isfinite(torch.tensor(value)) or value < 0 for value in weights):
            raise ValueError("loss weights must be finite and non-negative")
        if not any(value > 0 for value in weights):
            raise ValueError("at least one loss weight must be positive")
        if not torch.isfinite(torch.tensor(edge_time_scale_seconds)) or edge_time_scale_seconds <= 0:
            raise ValueError("edge_time_scale_seconds must be finite and positive")

        self.node_weight = float(node_weight)
        self.relation_weight = float(relation_weight)
        self.confidence_weight = float(confidence_weight)
        self.time_weight = float(time_weight)
        self.edge_time_scale_seconds = float(edge_time_scale_seconds)

    @staticmethod
    def _check_finite(name: str, value: torch.Tensor) -> None:
        if not torch.isfinite(value).all():
            raise ValueError(f"{name} must be finite")

    @staticmethod
    def _check_same_device_dtype(reference: torch.Tensor, name: str, value: torch.Tensor) -> None:
        if value.device != reference.device:
            raise ValueError(f"{name} must be on the same device")
        if value.dtype != reference.dtype:
            raise ValueError(f"{name} must have the same dtype")

    def forward(
        self,
        *,
        node_predictions: torch.Tensor,
        node_targets: torch.Tensor,
        node_binary_mask: torch.Tensor,
        node_numeric_scale: torch.Tensor,
        node_target_mask: torch.Tensor | None = None,
        relation_logits: torch.Tensor | None = None,
        relation_targets: torch.Tensor | None = None,
        confidence_logits: torch.Tensor | None = None,
        confidence_targets: torch.Tensor | None = None,
        time_predictions: torch.Tensor | None = None,
        time_targets: torch.Tensor | None = None,
    ) -> dict[str, torch.Tensor]:
        if node_predictions.ndim != 2 or node_targets.shape != node_predictions.shape:
            raise ValueError("node predictions and targets must have matching [N, F] shapes")
        if not torch.is_floating_point(node_predictions) or not torch.is_floating_point(node_targets):
            raise ValueError("node predictions and targets must be floating point")
        self._check_same_device_dtype(node_predictions, "node_targets", node_targets)
        self._check_finite("node_predictions", node_predictions)
        self._check_finite("node_targets", node_targets)

        feature_count = node_predictions.size(1)
        if node_binary_mask.shape != (feature_count,) or node_binary_mask.dtype != torch.bool:
            raise ValueError("node_binary_mask must be a bool tensor with shape [F]")
        if node_numeric_scale.shape != (feature_count,):
            raise ValueError("node_numeric_scale must have shape [F]")
        if not torch.is_floating_point(node_numeric_scale):
            raise ValueError("node_numeric_scale must be floating point")
        if node_binary_mask.device != node_predictions.device or node_numeric_scale.device != node_predictions.device:
            raise ValueError("node masks and scales must be on the same device")
        if node_numeric_scale.dtype != node_predictions.dtype:
            raise ValueError("node_numeric_scale must have the same dtype as node predictions")
        self._check_finite("node_numeric_scale", node_numeric_scale)
        numeric_mask = ~node_binary_mask
        if numeric_mask.any() and (node_numeric_scale[numeric_mask] <= 0).any():
            raise ValueError("numeric feature scales must be positive")
        if node_target_mask is None:
            target_mask = torch.ones_like(node_targets, dtype=torch.bool)
        else:
            if node_target_mask.shape != node_targets.shape or node_target_mask.dtype != torch.bool:
                raise ValueError("node_target_mask must be bool with shape [N, F]")
            if node_target_mask.device != node_predictions.device:
                raise ValueError("node_target_mask must be on the same device")
            target_mask = node_target_mask

        binary_mask = node_binary_mask.unsqueeze(0).expand_as(node_targets) & target_mask
        numeric_feature_mask = numeric_mask.unsqueeze(0).expand_as(node_targets) & target_mask
        binary_targets = node_targets[binary_mask]
        if binary_targets.numel() and ((binary_targets < 0) | (binary_targets > 1)).any():
            raise ValueError("binary node targets must be in [0, 1]")

        zero = node_predictions.sum() * 0.0
        node_parts = []
        if binary_mask.any():
            node_parts.append(F.binary_cross_entropy_with_logits(
                node_predictions[binary_mask],
                binary_targets,
            ))
        if numeric_feature_mask.any():
            normalized_residual = (
                (node_predictions - node_targets)
                / node_numeric_scale.unsqueeze(0)
            )
            selected_residual = normalized_residual[numeric_feature_mask]
            node_parts.append(F.smooth_l1_loss(
                selected_residual,
                torch.zeros_like(selected_residual),
            ))
        node_loss = torch.stack(node_parts).mean() if node_parts else zero

        relation_loss = self._classification_loss(
            node_predictions, relation_logits, relation_targets, "relation"
        )
        confidence_loss = self._classification_loss(
            node_predictions, confidence_logits, confidence_targets, "confidence"
        )
        time_loss = self._time_loss(node_predictions, time_predictions, time_targets)

        total = (
            self.node_weight * node_loss
            + self.relation_weight * relation_loss
            + self.confidence_weight * confidence_loss
            + self.time_weight * time_loss
        )
        return {
            "total": total,
            "node": node_loss,
            "edge_relation": relation_loss,
            "edge_confidence": confidence_loss,
            "edge_time": time_loss,
        }

    @classmethod
    def _classification_loss(
        cls,
        reference: torch.Tensor,
        logits: torch.Tensor | None,
        targets: torch.Tensor | None,
        name: str,
    ) -> torch.Tensor:
        if logits is None and targets is None:
            return reference.sum() * 0.0
        if logits is None or targets is None:
            raise ValueError(f"{name} logits and targets must be supplied together")
        if logits.ndim != 2 or targets.ndim != 1 or logits.size(0) != targets.size(0):
            raise ValueError(f"{name} logits and targets have incompatible shapes")
        if not torch.is_floating_point(logits) or logits.device != reference.device:
            raise ValueError(f"{name} logits must be floating point on the same device")
        if logits.dtype != reference.dtype:
            raise ValueError(f"{name} logits must have the same dtype as node predictions")
        if targets.dtype != torch.long or targets.device != reference.device:
            raise ValueError(f"{name} targets must be torch.long on the same device")
        cls._check_finite(f"{name} logits", logits)
        if targets.numel() and ((targets < 0) | (targets >= logits.size(1))).any():
            raise ValueError(f"{name} target class is out of range")
        if targets.numel() == 0:
            return logits.sum() * 0.0
        return F.cross_entropy(logits, targets)

    def _time_loss(
        self,
        reference: torch.Tensor,
        predictions: torch.Tensor | None,
        targets: torch.Tensor | None,
    ) -> torch.Tensor:
        if predictions is None and targets is None:
            return reference.sum() * 0.0
        if predictions is None or targets is None:
            raise ValueError("time predictions and targets must be supplied together")
        if predictions.ndim == 1:
            predictions = predictions.unsqueeze(1)
        if targets.ndim == 1:
            targets = targets.unsqueeze(1)
        if predictions.ndim != 2 or predictions.size(1) != 1 or targets.shape != predictions.shape:
            raise ValueError("time predictions and targets must have matching [E] or [E, 1] shapes")
        if not torch.is_floating_point(predictions) or not torch.is_floating_point(targets):
            raise ValueError("time predictions and targets must be floating point")
        if predictions.device != reference.device or targets.device != reference.device:
            raise ValueError("time predictions and targets must be on the same device")
        if predictions.dtype != reference.dtype or targets.dtype != reference.dtype:
            raise ValueError("time predictions and targets must have the same dtype as node predictions")
        self._check_finite("time_predictions", predictions)
        self._check_finite("time_targets", targets)
        if predictions.size(0) == 0:
            return predictions.sum() * 0.0
        residual = (predictions - targets) / self.edge_time_scale_seconds
        return F.smooth_l1_loss(residual, torch.zeros_like(residual))
