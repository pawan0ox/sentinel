from datetime import datetime, timedelta, timezone
from types import MappingProxyType

import pytest
import torch

from sentinel.tpad.dataset.normalization import (
    NormalizedDatasetBundle,
    NormalizedSequenceSample,
    NormalizedSplitDataset,
    NormalizedWindowFeatures,
)
from sentinel.tpad.decoder import EdgeAttributeDecoder, EdgeRelationDecoder, NodeFeatureDecoder
from sentinel.tpad.features import FeatureVector
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS, GraphModelInput
from sentinel.tpad.objective import CombinedTPADObjective
from sentinel.tpad.temporal import TemporalFeaturePredictor
from sentinel.tpad.training import (
    TrainingConfig,
    resolve_device,
    seed_everything,
    train_tpad,
)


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
    )

    def features(a, b):
        return NormalizedWindowFeatures(
            start=start,
            end=end,
            system=FeatureVector(SYSTEM_NAMES, (a, b)),
            processes=MappingProxyType({
                "process:10:100": FeatureVector(PROCESS_NAMES, (a / 2, b / 2))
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
        target_end=end + timedelta(seconds=70),
    )


def _objective():
    torch.manual_seed(7)
    encoder = __import__(
        "sentinel.tpad.encoder", fromlist=["EdgeAwareGraphSAGEEncoder"]
    ).EdgeAwareGraphSAGEEncoder(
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
    train = NormalizedSplitDataset("train", ("2026-12-01",), (_sample("train", 0), _sample("train", 1)))
    validation = NormalizedSplitDataset("validation", ("2026-12-02",), (_sample("validation", 2),))
    test = NormalizedSplitDataset("test", ("2026-12-03",), (_sample("test", 3),))
    return NormalizedDatasetBundle(
        train=train,
        validation=validation,
        test=test,
        system_normalizer=None,
        process_normalizer=None,
    )


def test_training_config_defaults_and_validation():
    config = TrainingConfig()
    assert config.seed == 42
    assert config.device == "auto"
    assert config.epochs == 50
    assert config.batch_size == 8
    with pytest.raises(ValueError, match="positive integer"):
        TrainingConfig(epochs=0)
    with pytest.raises(ValueError, match="non-negative"):
        TrainingConfig(seed=-1)
    with pytest.raises(ValueError, match="device"):
        TrainingConfig(device="tpu")


def test_seed_everything_reproduces_torch_random_values():
    seed_everything(123, deterministic=False)
    first = torch.rand(5)
    seed_everything(123, deterministic=False)
    second = torch.rand(5)
    assert torch.equal(first, second)


def test_resolve_device_auto_and_cpu():
    assert resolve_device("cpu").type == "cpu"
    assert resolve_device("auto").type in ("cpu", "cuda")


def test_training_runs_train_and_validation_epochs_without_using_test_split():
    objective = _objective()
    history = train_tpad(
        objective,
        _dataset(),
        TrainingConfig(
            seed=19, device="cpu", epochs=3, batch_size=2,
            learning_rate=1e-3, shuffle=True, deterministic=True,
        ),
    )

    assert history.device == "cpu"
    assert len(history.epochs) == 3
    for expected_epoch, metrics in enumerate(history.epochs, start=1):
        assert metrics.epoch == expected_epoch
        assert "total" in metrics.train
        assert "total" in metrics.validation
        assert all(torch.isfinite(torch.tensor(value)) for value in metrics.train.values())
        assert all(torch.isfinite(torch.tensor(value)) for value in metrics.validation.values())
    assert objective.training is False  # validation leaves the module in eval mode


def test_training_rejects_empty_validation_split():
    dataset = _dataset()
    empty_validation = NormalizedSplitDataset("validation", (), ())
    invalid = NormalizedDatasetBundle(
        train=dataset.train,
        validation=empty_validation,
        test=dataset.test,
        system_normalizer=None,
        process_normalizer=None,
    )
    with pytest.raises(ValueError, match="validation split"):
        train_tpad(_objective(), invalid, TrainingConfig(epochs=1, device="cpu"))


def test_training_rejects_samples_assigned_to_wrong_split():
    dataset = _dataset()
    invalid_validation = NormalizedSplitDataset(
        "validation", dataset.validation.utc_days, (_sample("test", 9),)
    )
    invalid = NormalizedDatasetBundle(
        train=dataset.train,
        validation=invalid_validation,
        test=dataset.test,
        system_normalizer=None,
        process_normalizer=None,
    )
    with pytest.raises(ValueError, match="assigned to"):
        train_tpad(_objective(), invalid, TrainingConfig(epochs=1, device="cpu"))
