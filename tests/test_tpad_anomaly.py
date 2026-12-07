import pytest
import torch

from sentinel.tpad.anomaly import (
    AnomalyThreshold,
    calibrate_threshold,
    score_sample,
    score_samples,
)
from test_tpad_training import _dataset, _objective, _sample


def test_score_sample_combines_graph_and_temporal_errors_and_restores_mode():
    objective = _objective()
    objective.train()

    result = score_sample(
        objective,
        _sample("validation", 2),
        graph_weight=0.25,
        temporal_weight=2.0,
    )

    assert result.graph_error >= 0
    assert result.temporal_error >= 0
    assert result.score == pytest.approx(
        0.25 * result.graph_error + 2.0 * result.temporal_error
    )
    assert result.session_name == "session-validation-2"
    assert objective.training is True


def test_score_samples_returns_one_score_per_sample():
    objective = _objective()
    samples = (_sample("validation", 2), _sample("validation", 3))

    results = score_samples(objective, samples)

    assert len(results) == 2
    assert all(result.score >= 0 for result in results)


def test_calibration_uses_validation_percentile_only():
    objective = _objective()
    dataset = _dataset()

    threshold = calibrate_threshold(
        objective, dataset.validation, percentile=99.0,
        graph_weight=1.0, temporal_weight=1.0,
    )
    validation_scores = score_samples(objective, dataset.validation.samples)
    expected = torch.quantile(
        torch.tensor([item.score for item in validation_scores], dtype=torch.float64),
        0.99,
        interpolation="linear",
    ).item()

    assert threshold.threshold == pytest.approx(expected)
    assert threshold.percentile == 99.0
    assert threshold.sample_count == len(dataset.validation.samples)
    assert threshold.graph_weight == 1.0
    assert threshold.temporal_weight == 1.0


def test_calibration_rejects_test_split():
    dataset = _dataset()
    with pytest.raises(ValueError, match="validation split"):
        calibrate_threshold(_objective(), dataset.test)


def test_calibration_rejects_mislabeled_validation_sample():
    from sentinel.tpad.dataset.normalization import NormalizedSplitDataset

    invalid = NormalizedSplitDataset(
        "validation", ("2026-12-02",), (_sample("test", 3),)
    )
    with pytest.raises(ValueError, match="assigned"):
        calibrate_threshold(_objective(), invalid)


@pytest.mark.parametrize("percentile", (0.0, -1.0, 100.1, float("nan")))
def test_calibration_rejects_invalid_percentile(percentile):
    dataset = _dataset()
    with pytest.raises(ValueError, match="percentile"):
        calibrate_threshold(_objective(), dataset.validation, percentile=percentile)


@pytest.mark.parametrize(
    "graph_weight,temporal_weight",
    ((0.0, 0.0), (-1.0, 1.0), (float("inf"), 1.0)),
)
def test_scoring_rejects_invalid_weights(graph_weight, temporal_weight):
    with pytest.raises(ValueError, match="weight"):
        score_sample(
            _objective(), _sample("validation", 2),
            graph_weight=graph_weight,
            temporal_weight=temporal_weight,
        )


def test_anomaly_threshold_uses_inclusive_threshold_boundary():
    threshold = AnomalyThreshold(
        threshold=0.75, percentile=99.0, sample_count=100,
        graph_weight=1.0, temporal_weight=1.0,
    )

    assert threshold.is_anomaly(0.75) is True
    assert threshold.is_anomaly(0.749) is False
