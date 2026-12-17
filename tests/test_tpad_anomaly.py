from datetime import datetime, timedelta, timezone
from types import MappingProxyType

import pytest
import torch

from sentinel.tpad.anomaly import (
    AnomalyThreshold,
    calibrate_threshold,
    score_sample,
    score_samples,
)
from sentinel.tpad.dataset.normalization import (
    NormalizedDatasetBundle,
    NormalizedSequenceSample,
    NormalizedSplitDataset,
    NormalizedWindowFeatures,
)
from sentinel.tpad.decoder import EdgeAttributeDecoder, EdgeRelationDecoder, NodeFeatureDecoder
from sentinel.tpad.encoder import EdgeAwareGraphSAGEEncoder
from sentinel.tpad.features import FeatureVector
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS, GraphModelInput
from sentinel.tpad.objective import CombinedTPADObjective
from sentinel.tpad.normalization import TemporalFeatureTransformer
from sentinel.tpad.temporal import TemporalFeaturePredictor


SYSTEM_NAMES = ("event_rate", "process_count")
PROCESS_NAMES = ("event_count", "network_count")
EDGE_NAMES = (
    *(f"relation__{name}" for name in EDGE_RELATIONS),
    *(f"confidence__{name}" for name in CONFIDENCES),
    "edge_time_offset_seconds",
)


def _sample(split, offset=0):
    start = datetime(2026, 12, 1, tzinfo=timezone.utc) + timedelta(days=offset)
    end = start + timedelta(seconds=60)
    edge_row = (
        tuple(float(name == "created") for name in EDGE_RELATIONS)
        + tuple(float(name == "observed") for name in CONFIDENCES)
        + (12.0,)
    )
    graph = GraphModelInput(
        start=start,
        end=end,
        node_keys=("process:10:100", "file:/tmp/a"),
        node_feature_names=("kind_process", "kind_file"),
        node_features=((1.0, 0.0), (0.0, 1.0)),
        edge_index=((0, 1),),
        edge_feature_names=EDGE_NAMES,
        edge_features=(edge_row,),
        process_node_indices=MappingProxyType({"process:10:100": 0}),
        edge_target_mask=(True,),
        node_target_mask=((True, True), (True, True)),
    )

    def features(a, b):
        return NormalizedWindowFeatures(
            start=start,
            end=end,
            system=FeatureVector(SYSTEM_NAMES, (a, b), (True, True)),
            processes=MappingProxyType({
                "process:10:100": FeatureVector(PROCESS_NAMES, (a / 2, b / 2), (True, True))
            }),
        )

    return NormalizedSequenceSample(
        session_name=f"session-{split}-{offset}",
        split=split,
        current_features=features(0.1, 0.2),
        target_features=features(0.2, 0.3),
        current_input=graph,
        target_input=graph,
        current_start=start,
        current_end=end,
        target_start=start + timedelta(seconds=10),
        target_end=start + timedelta(seconds=70),
    )


def _objective():
    torch.manual_seed(7)
    encoder = EdgeAwareGraphSAGEEncoder(
        node_input_dim=2, edge_input_dim=len(EDGE_NAMES),
        hidden_dim=8, output_dim=4, dropout=0.0,
    )
    return CombinedTPADObjective(
        encoder,
        NodeFeatureDecoder(4, 2, hidden_dim=8, dropout=0.0),
        EdgeRelationDecoder(4, len(EDGE_RELATIONS), hidden_dim=8, dropout=0.0),
        EdgeAttributeDecoder(4, len(CONFIDENCES), hidden_dim=8, dropout=0.0),
        TemporalFeaturePredictor(4, 2, 2, hidden_dim=8, dropout=0.0),
        node_binary_mask=torch.tensor([True, True]),
        node_numeric_scale=torch.ones(2),
    )


def _dataset():
    train = NormalizedSplitDataset(
        "train", ("2026-12-01",), (_sample("train", 0), _sample("train", 1))
    )
    validation = NormalizedSplitDataset(
        "validation", ("2026-12-02",), (_sample("validation", 2),)
    )
    test = NormalizedSplitDataset(
        "test", ("2026-12-03",), (_sample("test", 3),)
    )
    return NormalizedDatasetBundle(
        train=train,
        validation=validation,
        test=test,
        system_normalizer=None,
        process_normalizer=None,
        feature_transformer=TemporalFeatureTransformer(),
    )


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
