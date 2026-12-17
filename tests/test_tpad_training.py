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
from sentinel.tpad.normalization import TemporalFeatureTransformer
from sentinel.tpad.decoder import EdgeAttributeDecoder, EdgeRelationDecoder, NodeFeatureDecoder
from sentinel.tpad.features import FeatureVector
from sentinel.tpad.encoder import EdgeAwareGraphSAGEEncoder
from sentinel.tpad.model_input import CONFIDENCES, EDGE_RELATIONS, GraphModelInput
from sentinel.tpad.objective import CombinedTPADObjective
from sentinel.tpad.temporal import TemporalFeaturePredictor
from sentinel.tpad.checkpoint import load_checkpoint
from sentinel.tpad.normalization import FeatureNormalizer
from sentinel.tpad.training import (
    TrainingConfig,
    resolve_device,
    seed_everything,
    train_tpad,
)
import sentinel.tpad.training as training_module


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
        target_end=end + timedelta(seconds=70),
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
    train = NormalizedSplitDataset("train", ("2026-12-01",), (_sample("train", 0), _sample("train", 1)))
    validation = NormalizedSplitDataset("validation", ("2026-12-02",), (_sample("validation", 2),))
    test = NormalizedSplitDataset("test", ("2026-12-03",), (_sample("test", 3),))
    return NormalizedDatasetBundle(
        train=train,
        validation=validation,
        test=test,
        system_normalizer=None,
        process_normalizer=None,
        feature_transformer=TemporalFeatureTransformer(),
    )


def test_training_config_defaults_and_validation():
    config = TrainingConfig()
    assert config.seed == 42
    assert config.device == "auto"
    assert config.epochs == 50
    assert config.patience == 5
    assert config.min_delta == 0.0
    with pytest.raises(ValueError, match="patience"):
        TrainingConfig(patience=0)
    with pytest.raises(ValueError, match="min_delta"):
        TrainingConfig(min_delta=-0.1)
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


def test_training_runs_train_and_validation_epochs_without_using_test_split(tmp_path):
    objective = _objective()
    checkpoint = tmp_path / "nested" / "best.pt"
    history = train_tpad(
        objective,
        _dataset(),
        TrainingConfig(
            seed=19, device="cpu", epochs=3, batch_size=2,
            learning_rate=1e-3, shuffle=True, deterministic=True,
            checkpoint_path=checkpoint,
        ),
    )

    assert history.device == "cpu"
    assert len(history.epochs) == 3
    assert checkpoint.is_file()
    saved = torch.load(checkpoint, map_location="cpu", weights_only=True)
    assert saved["epoch"] == history.best_epoch
    assert saved["best_validation_loss"] == pytest.approx(history.best_validation_loss)
    assert history.checkpoint_path == str(checkpoint)
    assert history.best_epoch in (1, 2, 3)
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
        feature_transformer=dataset.feature_transformer,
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
        feature_transformer=dataset.feature_transformer,
    )
    with pytest.raises(ValueError, match="assigned to"):
        train_tpad(_objective(), invalid, TrainingConfig(epochs=1, device="cpu"))



def test_early_stopping_saves_and_restores_best_validation_checkpoint(tmp_path, monkeypatch):
    objective = _objective()
    validation_losses = iter((1.0, 0.5, 0.6, 0.7))

    def controlled_validation(_objective, _samples):
        return {"total": next(validation_losses)}

    monkeypatch.setattr(
        training_module, "_run_validation_epoch", controlled_validation
    )
    checkpoint = tmp_path / "best_model.pt"
    history = train_tpad(
        objective,
        _dataset(),
        TrainingConfig(
            seed=23, device="cpu", epochs=10, batch_size=2,
            patience=2, min_delta=0.0, checkpoint_path=checkpoint,
        ),
    )

    assert len(history.epochs) == 4
    assert history.stopped_early is True
    assert history.best_epoch == 2
    assert history.best_validation_loss == pytest.approx(0.5)

    saved = torch.load(checkpoint, map_location="cpu", weights_only=True)
    assert saved["epoch"] == 2
    assert saved["best_validation_loss"] == pytest.approx(0.5)
    for name, tensor in objective.state_dict().items():
        assert torch.equal(tensor.cpu(), saved["model_state_dict"][name])


def test_training_can_disable_checkpoint_file_and_still_restore_best_weights(
    monkeypatch,
):
    objective = _objective()
    validation_losses = iter((0.4, 0.3, 0.35))

    def controlled_validation(_objective, _samples):
        return {"total": next(validation_losses)}

    monkeypatch.setattr(
        training_module, "_run_validation_epoch", controlled_validation
    )
    history = train_tpad(
        objective,
        _dataset(),
        TrainingConfig(
            seed=29, device="cpu", epochs=3, batch_size=2,
            patience=3, checkpoint_path=None,
        ),
    )

    assert history.best_epoch == 2
    assert history.checkpoint_path is None
    assert objective.training is False



def test_checkpoint_loader_restores_weights_and_fitted_normalizers(tmp_path):
    from dataclasses import replace

    dataset = _dataset()
    system_normalizer = FeatureNormalizer().fit((
        FeatureVector(SYSTEM_NAMES, (0.1, 0.2)),
        FeatureVector(SYSTEM_NAMES, (0.2, 0.3)),
    ))
    process_normalizer = FeatureNormalizer().fit((
        FeatureVector(PROCESS_NAMES, (0.05, 0.1)),
        FeatureVector(PROCESS_NAMES, (0.1, 0.15)),
    ))
    dataset = replace(
        dataset,
        system_normalizer=system_normalizer,
        process_normalizer=process_normalizer,
    )
    checkpoint = tmp_path / "inference.pt"
    trained = _objective()
    train_tpad(
        trained,
        dataset,
        TrainingConfig(device="cpu", epochs=1, checkpoint_path=checkpoint),
    )

    restored = _objective()
    loaded = load_checkpoint(checkpoint, restored)

    assert loaded.device == "cpu"
    assert loaded.epoch == 1
    assert loaded.system_normalizer.feature_names == SYSTEM_NAMES
    assert loaded.process_normalizer.feature_names == PROCESS_NAMES
    assert loaded.feature_schema["node"] == ("kind_process", "kind_file")
    assert restored.training is False
    for name, tensor in restored.state_dict().items():
        assert torch.equal(tensor.cpu(), trained.state_dict()[name].cpu())


def test_checkpoint_loader_rejects_legacy_or_incomplete_checkpoint(tmp_path):
    checkpoint = tmp_path / "legacy.pt"
    torch.save({"format_version": 1}, checkpoint)
    with pytest.raises(ValueError, match="format version"):
        load_checkpoint(checkpoint, _objective())


def test_system_mode_checkpoint_loads_without_process_normalizer(tmp_path):
    from dataclasses import replace

    dataset = _dataset()
    system_normalizer = FeatureNormalizer().fit((
        FeatureVector(SYSTEM_NAMES, (0.1, 0.2)),
        FeatureVector(SYSTEM_NAMES, (0.2, 0.3)),
    ))
    dataset = replace(
        dataset,
        system_normalizer=system_normalizer,
        process_normalizer=None,
        mode="system",
    )
    checkpoint = tmp_path / "system-only.pt"
    trained = _objective()
    train_tpad(
        trained,
        dataset,
        TrainingConfig(device="cpu", epochs=1, checkpoint_path=checkpoint),
    )

    restored = _objective()
    loaded = load_checkpoint(checkpoint, restored)

    assert loaded.system_normalizer.feature_names == SYSTEM_NAMES
    assert loaded.process_normalizer is None
    assert loaded.feature_schema["process"] == PROCESS_NAMES
    assert restored.training is False
