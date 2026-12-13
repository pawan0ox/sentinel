"""Combined graph-reconstruction and next-window temporal TPAD objective.

This composes the existing encoder, decoders, temporal predictor, and
GraphReconstructionLoss without changing their implementations. The current
graph is the only model input; next-window features are supervision targets.
"""
from __future__ import annotations

from typing import Mapping

import torch
import torch.nn.functional as F
from torch import nn

from .decoder import EdgeAttributeDecoder, EdgeRelationDecoder, NodeFeatureDecoder
from .encoder import EdgeAwareGraphSAGEEncoder, graph_input_to_tensors
from .features import FeatureVector
from .losses import GraphReconstructionLoss
from .model_input import CONFIDENCES, EDGE_RELATIONS, GraphModelInput
from .temporal import TemporalFeaturePredictor
from .dataset.normalization import NormalizedSequenceSample


def _feature_target(vector: FeatureVector, expected_names: tuple[str, ...],
                    *, reference: torch.Tensor, label: str) -> torch.Tensor:
    if tuple(vector.names) != expected_names:
        raise ValueError(f"{label} feature schema does not match the predictor")
    result = torch.as_tensor(vector.values, dtype=reference.dtype, device=reference.device)
    if result.ndim != 1 or not torch.isfinite(result).all():
        raise ValueError(f"{label} targets must be a finite one-dimensional vector")
    return result


class CombinedTPADObjective(nn.Module):
    """Compute weighted graph reconstruction plus temporal prediction loss.

    Graph reconstruction targets current graph nodes and only edges observed
    inside the current window. Older context edges remain encoder inputs but
    are not reconstruction targets. Temporal prediction consumes embeddings
    from that same current
    graph and is supervised by the normalized next-window system/process
    features. Process forecasts are scored only where the process also exists
    in the target window; newly appearing processes remain represented by the
    system-level target rather than receiving fabricated process targets.

    The caller must provide node numeric scales derived from the training
    split only. Raw graph values remain reconstruction targets, while numeric
    node inputs and the edge-time encoder input are scale-normalized before
    message passing. Binary node-kind and categorical edge indicators remain
    unchanged.
    """

    def __init__(
        self,
        encoder: EdgeAwareGraphSAGEEncoder,
        node_decoder: NodeFeatureDecoder,
        relation_decoder: EdgeRelationDecoder,
        edge_attribute_decoder: EdgeAttributeDecoder,
        temporal_predictor: TemporalFeaturePredictor,
        *,
        node_binary_mask: torch.Tensor,
        node_numeric_scale: torch.Tensor,
        graph_weight: float = 1.0,
        temporal_weight: float = 1.0,
        process_temporal_weight: float = 1.0,
        edge_time_scale_seconds: float = 60.0,
    ) -> None:
        super().__init__()
        weights = (graph_weight, temporal_weight, process_temporal_weight)
        if any(not torch.isfinite(torch.tensor(value)) or value < 0 for value in weights):
            raise ValueError("objective weights must be finite and non-negative")
        if graph_weight == 0 and temporal_weight == 0:
            raise ValueError("at least one top-level objective weight must be positive")
        if node_binary_mask.ndim != 1 or node_binary_mask.dtype != torch.bool:
            raise ValueError("node_binary_mask must be a one-dimensional bool tensor")
        if node_numeric_scale.ndim != 1 or not torch.is_floating_point(node_numeric_scale):
            raise ValueError("node_numeric_scale must be a one-dimensional floating tensor")
        if node_binary_mask.shape != node_numeric_scale.shape:
            raise ValueError("node mask and numeric scales must have matching shapes")
        if node_binary_mask.numel() != encoder.node_input_dim:
            raise ValueError("node mask width must match encoder node input dimension")
        if not torch.isfinite(node_numeric_scale).all():
            raise ValueError("node_numeric_scale must be finite")
        if ((~node_binary_mask) & (node_numeric_scale <= 0)).any():
            raise ValueError("numeric node feature scales must be positive")
        if relation_decoder.num_relations != len(EDGE_RELATIONS):
            raise ValueError("relation decoder width does not match graph relation schema")
        if edge_attribute_decoder.num_confidences != len(CONFIDENCES):
            raise ValueError("edge attribute decoder width does not match confidence schema")
        if node_decoder.node_feature_dim != encoder.node_input_dim:
            raise ValueError("node decoder width must match encoder node input dimension")
        if relation_decoder.latent_dim != encoder.output_dim:
            raise ValueError("relation decoder latent width must match encoder output")
        if edge_attribute_decoder.latent_dim != encoder.output_dim:
            raise ValueError("edge attribute decoder latent width must match encoder output")
        if temporal_predictor.latent_dim != encoder.output_dim:
            raise ValueError("temporal predictor latent width must match encoder output")

        self.encoder = encoder
        self.node_decoder = node_decoder
        self.relation_decoder = relation_decoder
        self.edge_attribute_decoder = edge_attribute_decoder
        self.temporal_predictor = temporal_predictor
        self.register_buffer("node_binary_mask", node_binary_mask.detach().clone())
        self.register_buffer("node_numeric_scale", node_numeric_scale.detach().clone())
        self.edge_time_scale_seconds = float(edge_time_scale_seconds)
        self.graph_weight = float(graph_weight)
        self.temporal_weight = float(temporal_weight)
        self.process_temporal_weight = float(process_temporal_weight)
        self.graph_loss = GraphReconstructionLoss(
            edge_time_scale_seconds=edge_time_scale_seconds
        )

    def forward(self, sample: NormalizedSequenceSample) -> dict[str, torch.Tensor]:
        if not isinstance(sample.current_input, GraphModelInput):
            raise TypeError("sample.current_input must be a GraphModelInput")
        graph = sample.current_input
        parameter = next(self.encoder.parameters())
        device, dtype = parameter.device, parameter.dtype
        if dtype != torch.float32:
            raise ValueError("TPAD graph inputs currently require float32 model parameters")
        if len(graph.node_feature_names) != self.encoder.node_input_dim:
            raise ValueError("current graph node feature schema has the wrong width")
        if len(graph.edge_feature_names) != self.encoder.edge_input_dim:
            raise ValueError("current graph edge feature schema has the wrong width")
        if tuple(graph.edge_feature_names[:len(EDGE_RELATIONS)]) != tuple(
            f"relation__{name}" for name in EDGE_RELATIONS
        ):
            raise ValueError("current graph relation feature order is incompatible")
        confidence_start = len(EDGE_RELATIONS)
        if tuple(graph.edge_feature_names[confidence_start:confidence_start + len(CONFIDENCES)]) != tuple(
            f"confidence__{name}" for name in CONFIDENCES
        ):
            raise ValueError("current graph confidence feature order is incompatible")
        time_index = confidence_start + len(CONFIDENCES)
        if graph.edge_feature_names[time_index:] != ("edge_time_offset_seconds",):
            raise ValueError("current graph time-offset feature schema is incompatible")

        nodes, edge_index, edge_features = graph_input_to_tensors(graph, device=device)

        # Keep raw tensors as reconstruction targets, but prevent large count
        # values and second-based offsets from dominating message passing.
        encoder_nodes = nodes.clone()
        numeric_mask = ~self.node_binary_mask
        if numeric_mask.any():
            encoder_nodes[:, numeric_mask] = (
                encoder_nodes[:, numeric_mask]
                / self.node_numeric_scale[numeric_mask]
            )

        encoder_edge_features = edge_features.clone()
        encoder_edge_features[:, time_index] = (
            encoder_edge_features[:, time_index] / self.edge_time_scale_seconds
        )
        embeddings = self.encoder(
            encoder_nodes, edge_index, encoder_edge_features
        )

        node_predictions = self.node_decoder(embeddings)
        # All historical context edges remain available to message passing,
        # but only edges observed inside this window are reconstruction targets.
        # Their offsets are in the half-open interval [0, window_duration).
        window_duration = (graph.end - graph.start).total_seconds()
        edge_time_offsets = edge_features[:, time_index]
        in_window_mask = (
            (edge_time_offsets >= 0.0)
            & (edge_time_offsets < window_duration)
        )
        if graph.edge_target_mask is None:
            # Compatibility for hand-built legacy inputs; production inputs
            # always carry the explicit event-review-derived mask.
            approved_edge_mask = torch.ones_like(in_window_mask)
        else:
            approved_edge_mask = torch.as_tensor(
                graph.edge_target_mask, dtype=torch.bool, device=device
            )
        target_edge_mask = in_window_mask & approved_edge_mask
        target_edge_index = edge_index[:, target_edge_mask]
        target_edge_features = edge_features[target_edge_mask]

        if target_edge_index.size(1):
            relation_targets = target_edge_features[:, :len(EDGE_RELATIONS)].argmax(dim=1)
            confidence_targets = target_edge_features[
                :, confidence_start:confidence_start + len(CONFIDENCES)
            ].argmax(dim=1)
            time_targets = target_edge_features[:, time_index]
        else:
            relation_targets = torch.empty((0,), dtype=torch.long, device=device)
            confidence_targets = torch.empty((0,), dtype=torch.long, device=device)
            time_targets = torch.empty((0,), dtype=dtype, device=device)

        relation_logits = self.relation_decoder(embeddings, target_edge_index)
        confidence_logits, raw_time_predictions = self.edge_attribute_decoder(
            embeddings, target_edge_index
        )
        # Edge offsets are defined relative to a fixed temporal window, so a
        # valid prediction must lie inside [0, edge_time_scale_seconds].
        # An unconstrained linear head can otherwise predict offsets many
        # windows outside the target range and dominate the reconstruction loss.
        time_predictions = (
            torch.sigmoid(raw_time_predictions) * self.edge_time_scale_seconds
        )
        graph_losses = self.graph_loss(
            node_predictions=node_predictions,
            node_targets=nodes,
            node_binary_mask=self.node_binary_mask,
            node_numeric_scale=self.node_numeric_scale,
            relation_logits=relation_logits,
            relation_targets=relation_targets,
            confidence_logits=confidence_logits,
            confidence_targets=confidence_targets,
            time_predictions=time_predictions,
            time_targets=time_targets,
        )

        temporal_prediction = self.temporal_predictor(
            embeddings, graph.process_node_indices
        )
        if tuple(sample.current_features.system.names) != tuple(sample.target_features.system.names):
            raise ValueError("current and target system feature schemas must match")
        system_target = _feature_target(
            sample.target_features.system,
            tuple(sample.current_features.system.names),
            reference=temporal_prediction.system_features,
            label="target system",
        )
        if system_target.numel() != self.temporal_predictor.system_feature_dim:
            raise ValueError("target system feature width does not match temporal predictor")
        system_loss = F.smooth_l1_loss(
            temporal_prediction.system_features, system_target
        )

        process_losses = []
        for process_key, prediction in temporal_prediction.process_features.items():
            target_vector = sample.target_features.processes.get(process_key)
            if target_vector is None:
                continue
            current_vector = sample.current_features.processes.get(process_key)
            if current_vector is None:
                raise ValueError(f"current process features are missing for {process_key}")
            if tuple(current_vector.names) != tuple(target_vector.names):
                raise ValueError(f"current and target feature schemas differ for {process_key}")
            target = _feature_target(
                target_vector, tuple(current_vector.names),
                reference=prediction, label=f"target process {process_key}",
            )
            if target.numel() != self.temporal_predictor.process_feature_dim:
                raise ValueError("target process feature width does not match temporal predictor")
            process_losses.append(F.smooth_l1_loss(prediction, target))

        zero = system_loss * 0.0
        process_loss = torch.stack(process_losses).mean() if process_losses else zero
        temporal_loss = (
            system_loss + self.process_temporal_weight * process_loss
        ) / (1.0 + self.process_temporal_weight if process_losses else 1.0)
        total = self.graph_weight * graph_losses["total"] + self.temporal_weight * temporal_loss

        return {
            "total": total,
            "graph_reconstruction": graph_losses["total"],
            "temporal_prediction": temporal_loss,
            "temporal_system": system_loss,
            "temporal_process": process_loss,
            "graph_node": graph_losses["node"],
            "graph_edge_relation": graph_losses["edge_relation"],
            "graph_edge_confidence": graph_losses["edge_confidence"],
            "graph_edge_time": graph_losses["edge_time"],
            "matched_process_count": torch.tensor(
                len(process_losses), dtype=dtype, device=device
            ),
        }
