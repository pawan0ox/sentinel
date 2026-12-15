"""Validation-calibrated TPAD anomaly scoring for adjacent temporal windows.

Scores combine current-graph reconstruction error with next-window feature
prediction error. Thresholds are fitted only from the benign validation split.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

import torch
from .dataset.normalization import NormalizedSequenceSample, NormalizedSplitDataset
from .objective import CombinedTPADObjective


@dataclass(frozen=True, slots=True)
class AnomalyScore:
    """Component errors and weighted score for one observed window pair."""

    session_name: str
    current_start: str
    target_start: str
    graph_error: float
    temporal_error: float
    score: float
    supervision_target_count: int = 0


@dataclass(frozen=True, slots=True)
class AnomalyThreshold:
    """Validation-derived decision threshold and its calibration metadata."""

    threshold: float
    percentile: float
    sample_count: int
    graph_weight: float
    temporal_weight: float

    def __post_init__(self) -> None:
        _finite_nonnegative(self.threshold, "threshold")
        if not torch.isfinite(torch.tensor(self.percentile)) or not 0.0 < self.percentile <= 100.0:
            raise ValueError("percentile must be greater than 0 and at most 100")
        if type(self.sample_count) is not int or self.sample_count < 1:
            raise ValueError("sample_count must be a positive integer")
        _validate_weights(self.graph_weight, self.temporal_weight)

    def is_anomaly(self, score: float) -> bool:
        """Return true when a score meets or exceeds the calibrated threshold."""
        value = _finite_nonnegative(score, "score")
        return value >= self.threshold


def _finite_nonnegative(value: float, name: str) -> float:
    tensor = torch.tensor(value, dtype=torch.float64)
    if not torch.isfinite(tensor).item() or value < 0:
        raise ValueError(f"{name} must be finite and non-negative")
    return float(value)


def _validate_weights(graph_weight: float, temporal_weight: float) -> tuple[float, float]:
    graph = _finite_nonnegative(graph_weight, "graph_weight")
    temporal = _finite_nonnegative(temporal_weight, "temporal_weight")
    if graph == 0.0 and temporal == 0.0:
        raise ValueError("at least one anomaly score weight must be positive")
    return graph, temporal


def score_sample(
    objective: CombinedTPADObjective,
    sample: NormalizedSequenceSample,
    *,
    graph_weight: float = 1.0,
    temporal_weight: float = 1.0,
) -> AnomalyScore:
    """Score one observed current/next-window pair without updating model weights.

    The current graph is reconstructed and used to predict the next window.
    The next-window features are used only as targets after that window exists.
    """
    if not isinstance(objective, CombinedTPADObjective):
        raise TypeError("objective must be a CombinedTPADObjective")
    if not isinstance(sample, NormalizedSequenceSample):
        raise TypeError("sample must be a NormalizedSequenceSample")
    graph_weight, temporal_weight = _validate_weights(
        graph_weight, temporal_weight
    )

    was_training = objective.training
    objective.eval()
    try:
        with torch.no_grad():
            losses = objective(sample)
            graph_error = float(losses["graph_reconstruction"].detach().cpu().item())
            temporal_error = float(losses["temporal_prediction"].detach().cpu().item())
            supervision_target_count = int(
                losses["supervision_target_count"].detach().cpu().item()
            )
    finally:
        objective.train(was_training)

    if not torch.isfinite(torch.tensor(graph_error)) or graph_error < 0:
        raise FloatingPointError("graph reconstruction error must be finite and non-negative")
    if not torch.isfinite(torch.tensor(temporal_error)) or temporal_error < 0:
        raise FloatingPointError("temporal prediction error must be finite and non-negative")

    if supervision_target_count <= 0:
        raise ValueError(
            "cannot score a sample without eligible reviewed supervision targets"
        )

    combined_score = graph_weight * graph_error + temporal_weight * temporal_error
    if not torch.isfinite(torch.tensor(combined_score)):
        raise FloatingPointError("weighted anomaly score is not finite")

    return AnomalyScore(
        session_name=sample.session_name,
        current_start=sample.current_start.isoformat(),
        target_start=sample.target_start.isoformat(),
        graph_error=graph_error,
        temporal_error=temporal_error,
        score=combined_score,
        supervision_target_count=supervision_target_count,
    )


def score_samples(
    objective: CombinedTPADObjective,
    samples: Iterable[NormalizedSequenceSample],
    *,
    graph_weight: float = 1.0,
    temporal_weight: float = 1.0,
) -> tuple[AnomalyScore, ...]:
    """Score a collection of samples with consistent component weights."""
    results = []
    for sample in samples:
        try:
            results.append(score_sample(
                objective, sample,
                graph_weight=graph_weight,
                temporal_weight=temporal_weight,
            ))
        except ValueError as exc:
            if "without eligible reviewed supervision targets" not in str(exc):
                raise
            continue
    return tuple(results)


def calibrate_threshold(
    objective: CombinedTPADObjective,
    validation: NormalizedSplitDataset,
    *,
    percentile: float = 99.0,
    graph_weight: float = 1.0,
    temporal_weight: float = 1.0,
) -> AnomalyThreshold:
    """Fit a percentile threshold from validation samples only.

    The caller must supply the normalized, human-reviewed benign validation
    split produced by the approved dataset preparation pipeline. Test samples
    are not accepted by this API.
    """
    if not isinstance(objective, CombinedTPADObjective):
        raise TypeError("objective must be a CombinedTPADObjective")
    if not isinstance(validation, NormalizedSplitDataset):
        raise TypeError("validation must be a NormalizedSplitDataset")
    if validation.name != "validation":
        raise ValueError("threshold calibration requires the validation split")
    if not validation.samples:
        raise ValueError("validation split must contain at least one sample")
    for index, sample in enumerate(validation.samples):
        if sample.split != "validation":
            raise ValueError(
                f"validation sample {index} is assigned to {sample.split!r}"
            )

    percentile = float(percentile)
    if not torch.isfinite(torch.tensor(percentile)) or not 0.0 < percentile <= 100.0:
        raise ValueError("percentile must be greater than 0 and at most 100")
    graph_weight, temporal_weight = _validate_weights(
        graph_weight, temporal_weight
    )
    scored = score_samples(
        objective,
        validation.samples,
        graph_weight=graph_weight,
        temporal_weight=temporal_weight,
    )
    if not scored:
        raise ValueError(
            "validation split contains no samples with eligible reviewed supervision targets"
        )
    values = torch.tensor([item.score for item in scored], dtype=torch.float64)
    threshold = float(torch.quantile(
        values, percentile / 100.0, interpolation="linear"
    ).item())
    return AnomalyThreshold(
        threshold=threshold,
        percentile=percentile,
        sample_count=len(scored),
        graph_weight=graph_weight,
        temporal_weight=temporal_weight,
    )
