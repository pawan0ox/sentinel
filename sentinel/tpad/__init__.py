"""Self-supervised Temporal Provenance Anomaly Detection (TPAD)."""

from .buffer import EventAggregate, TemporalBufferStats, TemporalEventBuffer
from .features import FeatureVector, TemporalFeatureExtractor, TemporalWindowFeatures
from .model_input import GraphInputBuilder, GraphModelInput
from .normalization import FeatureNormalizer, TemporalFeatureTransformer
from .graph import (
    ProcessTemporalSubgraph,
    TemporalEventRecord,
    TemporalGraphBuilder,
    TemporalGraphWindow,
)
from .worker import TpadWorker
from .inference import TPADInferenceOutput, infer_window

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
    "TemporalFeatureExtractor",
    "TemporalWindowFeatures",
    "TpadWorker",
    "TPADInferenceOutput",
    "infer_window",
]
