"""Next-window feature prediction from current-window GraphSAGE embeddings.

The predictor consumes only embeddings from the current graph. It emits a
system-level feature forecast and forecasts for process identities present in
the current graph. Newly appearing processes are represented in system-level
features and are not assigned a process-specific forecast until observed.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Mapping

import torch
from torch import nn

from .encoder import EdgeAwareGraphSAGEEncoder, graph_input_to_tensors
from .model_input import GraphModelInput


@dataclass(frozen=True, slots=True)
class TemporalPrediction:
    system_features: torch.Tensor
    process_features: Mapping[str, torch.Tensor]


class TemporalFeaturePredictor(nn.Module):
    """Predict normalized next-window system/process feature vectors."""

    def __init__(
        self,
        latent_dim: int,
        system_feature_dim: int,
        process_feature_dim: int,
        hidden_dim: int = 64,
        dropout: float = 0.1,
    ) -> None:
        super().__init__()
        if min(latent_dim, system_feature_dim, process_feature_dim, hidden_dim) <= 0:
            raise ValueError("all feature dimensions must be positive")
        if not 0.0 <= dropout < 1.0:
            raise ValueError("dropout must be in [0, 1)")
        self.latent_dim = latent_dim
        self.system_feature_dim = system_feature_dim
        self.process_feature_dim = process_feature_dim
        self.system_head = nn.Sequential(
            nn.Linear(latent_dim * 2, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, system_feature_dim),
        )
        self.process_head = nn.Sequential(
            nn.Linear(latent_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, process_feature_dim),
        )

    def forward(
        self,
        node_embeddings: torch.Tensor,
        process_node_indices: Mapping[str, int],
    ) -> TemporalPrediction:
        """Forecast next-window vectors from current graph node embeddings."""
        if node_embeddings.ndim != 2:
            raise ValueError("node_embeddings must have shape [N, latent_dim]")
        if node_embeddings.size(1) != self.latent_dim:
            raise ValueError("unexpected latent feature dimension")
        if not torch.is_floating_point(node_embeddings):
            raise ValueError("node_embeddings must be floating point")
        if not torch.isfinite(node_embeddings).all():
            raise ValueError("node_embeddings must be finite")

        parameter = next(self.parameters())
        if node_embeddings.device != parameter.device:
            raise ValueError("node embeddings and predictor must be on the same device")
        if node_embeddings.dtype != parameter.dtype:
            raise ValueError("node embeddings and predictor must have the same dtype")

        node_count = node_embeddings.size(0)
        indices = dict(process_node_indices)
        if len(indices) != len(process_node_indices):
            raise ValueError("process node mapping contains duplicate keys")
        if any(not isinstance(key, str) or not key for key in indices):
            raise ValueError("process node keys must be non-empty strings")
        if any(type(index) is not int or index < 0 or index >= node_count
               for index in indices.values()):
            raise ValueError("process node mapping references an unknown node")

        if node_count:
            mean_pool = node_embeddings.mean(dim=0)
            max_pool = node_embeddings.max(dim=0).values
        else:
            mean_pool = node_embeddings.new_zeros((self.latent_dim,))
            max_pool = node_embeddings.new_zeros((self.latent_dim,))
        system_context = torch.cat((mean_pool, max_pool), dim=0)
        system_prediction = self.system_head(system_context)

        process_predictions = {
            key: self.process_head(node_embeddings[index])
            for key, index in sorted(indices.items())
        }
        return TemporalPrediction(
            system_features=system_prediction,
            process_features=process_predictions,
        )


def encode_and_predict_next(
    encoder: EdgeAwareGraphSAGEEncoder,
    predictor: TemporalFeaturePredictor,
    current_graph: GraphModelInput,
    *,
    device=None,
) -> TemporalPrediction:
    """Encode one current graph and forecast its next-window features.

    The target graph/features are intentionally not accepted by this API,
    making it impossible to leak future-window inputs into the prediction.
    """
    if not isinstance(current_graph, GraphModelInput):
        raise TypeError("current_graph must be a GraphModelInput")
    if device is None:
        device = next(encoder.parameters()).device
    if next(predictor.parameters()).device != device:
        raise ValueError("encoder and temporal predictor must be on the same device")
    nodes, edge_index, edge_features = graph_input_to_tensors(current_graph, device=device)
    embeddings = encoder(nodes, edge_index, edge_features)
    return predictor(embeddings, current_graph.process_node_indices)
