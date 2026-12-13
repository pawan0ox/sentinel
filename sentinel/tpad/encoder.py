"""Edge-aware GraphSAGE encoder for TPAD.

PyTorch is an optional dependency. Import this module only when the
TPAD model functionality is required.
"""
from __future__ import annotations

import torch
from torch import nn

from .model_input import GraphModelInput


def graph_input_to_tensors(graph: GraphModelInput, device=None):
    """Convert framework-neutral TPAD graph input into PyTorch tensors."""
    if not isinstance(graph, GraphModelInput):
        raise TypeError("graph must be a GraphModelInput")

    node_count = len(graph.node_keys)
    node_dim = len(graph.node_feature_names)
    edge_dim = len(graph.edge_feature_names)

    nodes = torch.tensor(
        graph.node_features,
        dtype=torch.float32,
        device=device,
    ).reshape(node_count, node_dim)

    edges = torch.tensor(
        graph.edge_index,
        dtype=torch.long,
        device=device,
    ).reshape(-1, 2).transpose(0, 1).contiguous()

    edge_features = torch.tensor(
        graph.edge_features,
        dtype=torch.float32,
        device=device,
    ).reshape(len(graph.edge_index), edge_dim)

    return nodes, edges, edge_features


class _EdgeAwareSAGELayer(nn.Module):
    """One directed, incoming-neighbour GraphSAGE message-passing layer."""

    def __init__(
        self,
        input_dim: int,
        edge_dim: int,
        output_dim: int,
        dropout: float,
    ) -> None:
        super().__init__()
        self.message = nn.Linear(input_dim + edge_dim, output_dim)
        self.update = nn.Linear(input_dim + output_dim, output_dim)
        self.activation = nn.ReLU()
        self.dropout = nn.Dropout(dropout)

    def forward(
        self,
        node_features: torch.Tensor,
        edge_index: torch.Tensor,
        edge_features: torch.Tensor,
    ) -> torch.Tensor:
        node_count = node_features.size(0)

        if edge_index.size(1) == 0:
            aggregated = node_features.new_zeros(
                (node_count, self.message.out_features)
            )
        else:
            source, destination = edge_index
            messages = self.activation(
                self.message(
                    torch.cat((node_features[source], edge_features), dim=1)
                )
            )
            aggregated = messages.new_zeros(
                (node_count, messages.size(1))
            ).index_add(0, destination, messages)

            degree = messages.new_zeros((node_count, 1))
            degree = degree.index_add(
                0,
                destination,
                messages.new_ones((destination.numel(), 1)),
            )
            aggregated = aggregated / degree.clamp_min(1.0)

        combined = torch.cat((node_features, aggregated), dim=1)
        return self.dropout(self.activation(self.update(combined)))


class EdgeAwareGraphSAGEEncoder(nn.Module):
    """Two-layer GraphSAGE encoder preserving directed edge semantics."""

    def __init__(
        self,
        node_input_dim: int,
        edge_input_dim: int,
        hidden_dim: int = 64,
        output_dim: int = 32,
        dropout: float = 0.1,
    ) -> None:
        super().__init__()
        if min(node_input_dim, edge_input_dim, hidden_dim, output_dim) <= 0:
            raise ValueError("All feature dimensions must be positive")
        if not 0.0 <= dropout < 1.0:
            raise ValueError("dropout must be in [0, 1)")

        self.node_input_dim = node_input_dim
        self.edge_input_dim = edge_input_dim
        self.output_dim = output_dim

        self.layer1 = _EdgeAwareSAGELayer(
            node_input_dim, edge_input_dim, hidden_dim, dropout
        )
        self.layer2 = _EdgeAwareSAGELayer(
            hidden_dim, edge_input_dim, output_dim, dropout
        )

    def forward(
        self,
        node_features: torch.Tensor,
        edge_index: torch.Tensor,
        edge_features: torch.Tensor,
    ) -> torch.Tensor:
        """Return one latent embedding per node."""
        if node_features.ndim != 2:
            raise ValueError("node_features must have shape [N, F]")
        if edge_index.ndim != 2 or edge_index.size(0) != 2:
            raise ValueError("edge_index must have shape [2, E]")
        if edge_features.ndim != 2:
            raise ValueError("edge_features must have shape [E, F]")

        if node_features.size(1) != self.node_input_dim:
            raise ValueError("unexpected node feature dimension")
        if edge_features.size(1) != self.edge_input_dim:
            raise ValueError("unexpected edge feature dimension")
        if edge_index.size(1) != edge_features.size(0):
            raise ValueError("edge index and edge features must align")
        if edge_index.dtype != torch.long:
            raise ValueError("edge_index must use torch.long")

        if not (
            node_features.device == edge_index.device
            == edge_features.device
        ):
            raise ValueError("all input tensors must be on the same device")
        if not torch.is_floating_point(node_features):
            raise ValueError("node_features must be floating point")
        if not torch.is_floating_point(edge_features):
            raise ValueError("edge_features must be floating point")
        if node_features.dtype != edge_features.dtype:
            raise ValueError("node and edge features must have the same dtype")
        if not torch.isfinite(node_features).all():
            raise ValueError("node_features must be finite")
        if not torch.isfinite(edge_features).all():
            raise ValueError("edge_features must be finite")

        node_count = node_features.size(0)
        if edge_index.numel():
            if edge_index.min() < 0 or edge_index.max() >= node_count:
                raise ValueError("edge_index references an unknown node")

        if node_count == 0:
            if edge_index.size(1) != 0:
                raise ValueError("an empty graph cannot contain edges")
            return node_features.new_empty((0, self.output_dim))

        hidden = self.layer1(node_features, edge_index, edge_features)
        return self.layer2(hidden, edge_index, edge_features)
