"""Target-free TPAD inference for graph reconstruction and temporal forecasting."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

import torch

from .model_input import GraphModelInput, CONFIDENCES, EDGE_RELATIONS
from .objective import CombinedTPADObjective
from .temporal import TemporalPrediction


@dataclass(frozen=True, slots=True)
class TPADInferenceOutput:
    """Model outputs for one observed graph window, without future-window inputs."""

    window_start: datetime
    window_end: datetime
    node_keys: tuple[str, ...]
    edge_index: tuple[tuple[int, int], ...]
    node_reconstruction: torch.Tensor
    edge_relation_logits: torch.Tensor
    edge_confidence_logits: torch.Tensor
    edge_time_offsets: torch.Tensor
    temporal_prediction: TemporalPrediction


@torch.no_grad()
def infer_window(
    objective: CombinedTPADObjective,
    graph: GraphModelInput,
) -> TPADInferenceOutput:
    """Reconstruct an observed graph and forecast its next-window features.

    This inference API accepts only the current graph. It does not accept or
    inspect target-window graphs/features, so future observations cannot leak
    into the model's reconstruction or forecast outputs.
    """
    if not isinstance(objective, CombinedTPADObjective):
        raise TypeError("objective must be a CombinedTPADObjective")
    if not isinstance(graph, GraphModelInput):
        raise TypeError("graph must be a GraphModelInput")

    objective.eval()
    parameter = next(objective.encoder.parameters())
    device, dtype = parameter.device, parameter.dtype
    if dtype != torch.float32:
        raise ValueError("TPAD graph inputs currently require float32 model parameters")
    _, edge_index, _, encoder_nodes, encoder_edge_features = (
        objective.prepare_encoder_inputs(graph, device=device)
    )
    embeddings = objective.encoder(
        encoder_nodes, edge_index, encoder_edge_features
    )

    node_reconstruction = objective.node_decoder(embeddings)
    edge_relation_logits = objective.relation_decoder(embeddings, edge_index)
    edge_confidence_logits, raw_edge_time_offsets = objective.edge_attribute_decoder(
        embeddings, edge_index
    )
    edge_time_offsets = (
        torch.sigmoid(raw_edge_time_offsets) * objective.edge_time_scale_seconds
    )
    temporal_prediction = objective.temporal_predictor(
        embeddings, graph.process_node_indices
    )

    outputs = (
        node_reconstruction,
        edge_relation_logits,
        edge_confidence_logits,
        edge_time_offsets,
        temporal_prediction.system_features,
        *temporal_prediction.process_features.values(),
    )
    if any(not torch.isfinite(value).all() for value in outputs):
        raise FloatingPointError("TPAD inference produced non-finite output")

    return TPADInferenceOutput(
        window_start=graph.start,
        window_end=graph.end,
        node_keys=tuple(graph.node_keys),
        edge_index=tuple(tuple(edge) for edge in graph.edge_index),
        node_reconstruction=node_reconstruction.detach(),
        edge_relation_logits=edge_relation_logits.detach(),
        edge_confidence_logits=edge_confidence_logits.detach(),
        edge_time_offsets=edge_time_offsets.detach(),
        temporal_prediction=TemporalPrediction(
            system_features=temporal_prediction.system_features.detach(),
            process_features={
                key: value.detach()
                for key, value in temporal_prediction.process_features.items()
            },
        ),
    )
