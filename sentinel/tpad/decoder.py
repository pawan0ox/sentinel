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
