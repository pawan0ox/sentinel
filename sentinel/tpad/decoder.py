"""Node-feature reconstruction decoder for TPAD.

PyTorch is an optional dependency. Import this module only when the
TPAD model functionality is required.
"""
from __future__ import annotations

import torch
from torch import nn


class NodeFeatureDecoder(nn.Module):
    """Decode per-node latent embeddings into original node features.

    The final layer is linear because the input schema contains both binary
    indicators and non-negative counts/continuous values. Reconstruction
    constraints and loss weighting are handled by the training objective,
    not by clipping decoder outputs.
    """

    def __init__(
        self,
        latent_dim: int,
        node_feature_dim: int,
        hidden_dim: int = 64,
        dropout: float = 0.1,
    ) -> None:
        super().__init__()
        if min(latent_dim, node_feature_dim, hidden_dim) <= 0:
            raise ValueError("All feature dimensions must be positive")
        if not 0.0 <= dropout < 1.0:
            raise ValueError("dropout must be in [0, 1)")

        self.latent_dim = latent_dim
        self.node_feature_dim = node_feature_dim
        self.network = nn.Sequential(
            nn.Linear(latent_dim, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, node_feature_dim),
        )

    def forward(self, embeddings: torch.Tensor) -> torch.Tensor:
        """Return one reconstructed node-feature row per embedding."""
        if embeddings.ndim != 2:
            raise ValueError("embeddings must have shape [N, latent_dim]")
        if embeddings.size(1) != self.latent_dim:
            raise ValueError("unexpected latent feature dimension")
        if not torch.is_floating_point(embeddings):
            raise ValueError("embeddings must be floating point")

        parameter = next(self.parameters())
        if embeddings.device != parameter.device:
            raise ValueError("embeddings and decoder must be on the same device")
        if embeddings.dtype != parameter.dtype:
            raise ValueError("embeddings and decoder must have the same dtype")
        if not torch.isfinite(embeddings).all():
            raise ValueError("embeddings must be finite")

        return self.network(embeddings)


class EdgeRelationDecoder(nn.Module):
    """Predict directed relationship classes for candidate node pairs.

    Candidate pairs are supplied explicitly so training can combine observed
    positive edges with a controlled set of sampled non-edges. This module
    predicts relationship classes only; edge confidence and time-offset
    reconstruction are handled by the edge-attribute decoder.
    """

    def __init__(
        self,
        latent_dim: int,
        num_relations: int,
        hidden_dim: int = 64,
        dropout: float = 0.1,
    ) -> None:
        super().__init__()
        if min(latent_dim, num_relations, hidden_dim) <= 0:
            raise ValueError("All dimensions must be positive")
        if not 0.0 <= dropout < 1.0:
            raise ValueError("dropout must be in [0, 1)")

        self.latent_dim = latent_dim
        self.num_relations = num_relations
        self.network = nn.Sequential(
            nn.Linear(latent_dim * 2, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
            nn.Linear(hidden_dim, num_relations),
        )

    def forward(
        self,
        embeddings: torch.Tensor,
        edge_index: torch.Tensor,
    ) -> torch.Tensor:
        """Return relation logits with shape [E, num_relations].

        edge_index is directed: row 0 contains source indices and row 1
        contains destination indices. Reversing a pair changes its input
        representation and therefore its predicted relation distribution.
        """
        if embeddings.ndim != 2:
            raise ValueError("embeddings must have shape [N, latent_dim]")
        if embeddings.size(1) != self.latent_dim:
            raise ValueError("unexpected latent feature dimension")
        if edge_index.ndim != 2 or edge_index.size(0) != 2:
            raise ValueError("edge_index must have shape [2, E]")
        if edge_index.dtype != torch.long:
            raise ValueError("edge_index must use torch.long")
        if not torch.is_floating_point(embeddings):
            raise ValueError("embeddings must be floating point")

        parameter = next(self.parameters())
        if embeddings.device != parameter.device or edge_index.device != parameter.device:
            raise ValueError("embeddings, edge_index, and decoder must be on the same device")
        if embeddings.dtype != parameter.dtype:
            raise ValueError("embeddings and decoder must have the same dtype")
        if not torch.isfinite(embeddings).all():
            raise ValueError("embeddings must be finite")

        node_count = embeddings.size(0)
        if edge_index.numel():
            if edge_index.min() < 0 or edge_index.max() >= node_count:
                raise ValueError("edge_index references an unknown node")

        if edge_index.size(1) == 0:
            return embeddings.new_empty((0, self.num_relations))

        source, destination = edge_index
        pair_features = torch.cat(
            (embeddings[source], embeddings[destination]),
            dim=1,
        )
        return self.network(pair_features)



class EdgeAttributeDecoder(nn.Module):
    """Reconstruct edge confidence classes and event-time offsets.

    The decoder uses directed source/destination embeddings. Confidence is
    predicted as categorical logits; the time offset is a raw regression
    output in seconds relative to the temporal window start. The training
    objective is responsible for choosing the appropriate losses and scaling.
    """

    def __init__(
        self,
        latent_dim: int,
        num_confidences: int = 3,
        hidden_dim: int = 64,
        dropout: float = 0.1,
    ) -> None:
        super().__init__()
        if min(latent_dim, num_confidences, hidden_dim) <= 0:
            raise ValueError("All dimensions must be positive")
        if not 0.0 <= dropout < 1.0:
            raise ValueError("dropout must be in [0, 1)")

        self.latent_dim = latent_dim
        self.num_confidences = num_confidences
        self.network = nn.Sequential(
            nn.Linear(latent_dim * 2, hidden_dim),
            nn.ReLU(),
            nn.Dropout(dropout),
        )
        self.confidence_head = nn.Linear(hidden_dim, num_confidences)
        self.time_offset_head = nn.Linear(hidden_dim, 1)

    def forward(
        self,
        embeddings: torch.Tensor,
        edge_index: torch.Tensor,
    ) -> tuple[torch.Tensor, torch.Tensor]:
        """Return confidence logits [E, C] and time offsets [E, 1]."""
        if embeddings.ndim != 2:
            raise ValueError("embeddings must have shape [N, latent_dim]")
        if embeddings.size(1) != self.latent_dim:
            raise ValueError("unexpected latent feature dimension")
        if edge_index.ndim != 2 or edge_index.size(0) != 2:
            raise ValueError("edge_index must have shape [2, E]")
        if edge_index.dtype != torch.long:
            raise ValueError("edge_index must use torch.long")
        if not torch.is_floating_point(embeddings):
            raise ValueError("embeddings must be floating point")

        parameter = next(self.parameters())
        if embeddings.device != parameter.device or edge_index.device != parameter.device:
            raise ValueError("embeddings, edge_index, and decoder must be on the same device")
        if embeddings.dtype != parameter.dtype:
            raise ValueError("embeddings and decoder must have the same dtype")
        if not torch.isfinite(embeddings).all():
            raise ValueError("embeddings must be finite")

        node_count = embeddings.size(0)
        if edge_index.numel():
            if edge_index.min() < 0 or edge_index.max() >= node_count:
                raise ValueError("edge_index references an unknown node")

        if edge_index.size(1) == 0:
            return (
                embeddings.new_empty((0, self.num_confidences)),
                embeddings.new_empty((0, 1)),
            )

        source, destination = edge_index
        pair_features = torch.cat(
            (embeddings[source], embeddings[destination]),
            dim=1,
        )
        hidden = self.network(pair_features)
        return self.confidence_head(hidden), self.time_offset_head(hidden)
