"""Self-supervised Temporal Provenance Anomaly Detection (TPAD)."""

from .buffer import EventAggregate, TemporalBufferStats, TemporalEventBuffer
from .features import FeatureVector, TemporalFeatureExtractor, TemporalWindowFeatures
from .model_input import GraphInputBuilder, GraphModelInput, node_binary_feature_mask
from .normalization import FeatureNormalizer, TemporalFeatureTransformer
from .graph import (
    ProcessTemporalSubgraph,
    TemporalEventRecord,
    TemporalGraphBuilder,
    TemporalGraphWindow,
)
from .worker import TpadWorker
from .memory_training import train_tpad_memory_safe

__all__ = [
    "EventAggregate",
    "TemporalBufferStats",
    "TemporalEventBuffer",
    "ProcessTemporalSubgraph",
    "TemporalEventRecord",
    "TemporalGraphBuilder",
    "TemporalGraphWindow",
    "FeatureVector",
    "FeatureNormalizer",
    "TemporalFeatureTransformer",
    "GraphInputBuilder",
    "GraphModelInput",
    "node_binary_feature_mask",
    "TemporalFeatureExtractor",
    "TemporalWindowFeatures",
    "TpadWorker",
    "train_tpad_memory_safe",
]
