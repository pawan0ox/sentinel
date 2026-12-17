from dataclasses import replace
from types import MappingProxyType

import pytest

from sentinel.tpad.memory_training import (
    bounded_sample_indices,
    train_tpad_memory_safe,
)
from sentinel.tpad.training import TrainingConfig
from tests.test_tpad_training import _dataset, _objective


def _without_eligible_supervision(sample):
    target_system = replace(
        sample.target_features.system,
        target_mask=(False,) * len(sample.target_features.system.names),
    )
    target_processes = MappingProxyType({
        key: replace(vector, target_mask=(False,) * len(vector.names))
        for key, vector in sample.target_features.processes.items()
    })
    target_features = replace(
        sample.target_features,
        system=target_system,
        processes=target_processes,
    )
    graph = replace(
        sample.current_input,
        node_target_mask=tuple(
            (False,) * len(sample.current_input.node_feature_names)
            for _ in sample.current_input.node_features
        ),
        edge_target_mask=(False,) * len(sample.current_input.edge_features),
    )
    return replace(
        sample,
        target_features=target_features,
        current_input=graph,
    )


def test_bounded_indices_returns_all_when_under_limit():
    assert bounded_sample_indices(4, 8) == (0, 1, 2, 3)


def test_bounded_indices_are_evenly_spaced_and_include_endpoints():
    selected = bounded_sample_indices(2514, 32)
    assert len(selected) == 32
    assert selected[0] == 0
    assert selected[-1] == 2513
    assert tuple(sorted(set(selected))) == selected


def test_bounded_indices_single_sample_uses_middle():
    assert bounded_sample_indices(10, 1) == (5,)


def test_bounded_indices_empty_split():
    assert bounded_sample_indices(0, 4) == ()


@pytest.mark.parametrize("total,limit", [(-1, 2), (3, 0), (3, -1), (3, 1.5)])
def test_bounded_indices_rejects_invalid_limits(total, limit):
    with pytest.raises(ValueError):
        bounded_sample_indices(total, limit)


def test_memory_safe_training_rejects_train_split_without_reviewed_targets():
    dataset = _dataset()
    train = replace(
        dataset.train,
        samples=tuple(_without_eligible_supervision(sample)
                      for sample in dataset.train.samples),
    )
    invalid = replace(dataset, train=train)

    with pytest.raises(ValueError, match="training split contains no samples"):
        train_tpad_memory_safe(
            _objective(), invalid,
            TrainingConfig(device="cpu", epochs=1, batch_size=1, checkpoint_path=None),
        )


def test_memory_safe_training_rejects_validation_split_without_reviewed_targets():
    dataset = _dataset()
    validation = replace(
        dataset.validation,
        samples=tuple(_without_eligible_supervision(sample)
                      for sample in dataset.validation.samples),
    )
    invalid = replace(dataset, validation=validation)

    with pytest.raises(ValueError, match="validation split contains no samples"):
        train_tpad_memory_safe(
            _objective(), invalid,
            TrainingConfig(device="cpu", epochs=1, batch_size=1, checkpoint_path=None),
        )
