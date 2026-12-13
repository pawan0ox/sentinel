from types import SimpleNamespace

import pytest

from sentinel.tpad import FeatureVector
from sentinel.tpad.dataset.normalization import normalize_training_dataset


def fv(a, b):
    return FeatureVector(("activity", "count"), (float(a), float(b)))


def window(system, process, *, start=0):
    return SimpleNamespace(
        start=start, end=start + 60, system=fv(*system),
        processes={"proc:1:10": fv(*process)}
    )


def sample(split, current, target):
    return SimpleNamespace(
        session_name=f"{split}-session", split=split,
        current_features=current, target_features=target,
        current_input=object(), target_input=object(),
        current_start=0, current_end=60, target_start=10, target_end=70,
    )


def split(name, samples):
    return SimpleNamespace(name=name, utc_days=(f"2026-12-0{1 if name == 'train' else 2 if name == 'validation' else 3}",),
                           samples=tuple(samples))


def bundle():
    return SimpleNamespace(
        train=split("train", [sample("train", window((1, 2), (2, 4), start=0),
                                     window((3, 4), (4, 6), start=10))]),
        validation=split("validation", [sample("validation", window((100, 200), (200, 400), start=0),
                                               window((120, 220), (220, 420), start=10))]),
        test=split("test", [sample("test", window((1000, 2000), (2000, 4000), start=0),
                                   window((1200, 2200), (2200, 4200), start=10))]),
    )


def test_normalization_fits_only_training_and_reuses_for_validation_test():
    result = normalize_training_dataset(bundle())

    # Training system values are 1 and 3, so mean=2; validation/test do not
    # alter the fitted statistics.
    state = result.system_normalizer.to_dict()
    assert state["means"] == [2.0, 3.0]
    assert result.validation.samples[0].current_features.system.values[0] == 8.0
    assert result.test.samples[0].current_features.system.values[0] == 8.0
    assert result.train.samples[0].current_features.system.values[0] == -1.0


def test_process_normalizer_is_separate_and_training_only():
    result = normalize_training_dataset(bundle())

    assert result.process_normalizer.to_dict()["means"] == [3.0, 5.0]
    assert result.validation.samples[0].current_features.processes["proc:1:10"].values[0] == 8.0


def test_normalization_preserves_graph_inputs_and_original_vectors():
    original = bundle()
    current = original.train.samples[0].current_features.system
    graph_input = original.train.samples[0].current_input

    result = normalize_training_dataset(original)

    assert current.values == (1.0, 2.0)
    assert result.train.samples[0].current_input is graph_input


def test_normalization_exports_json_compatible_reproducible_state():
    import json

    result = normalize_training_dataset(bundle())
    state = result.normalizer_state()
    restored = json.loads(json.dumps(state))

    assert restored["fit_scope"] == "training_split_current_and_target_windows_only"
    assert restored["system"]["means"] == [2.0, 3.0]
    assert restored["process"]["means"] == [3.0, 5.0]


def test_normalization_rejects_empty_training_process_features():
    source = bundle()
    source.train = split("train", [
        sample("train", SimpleNamespace(start=0, end=60, system=fv(1, 2), processes={}),
               SimpleNamespace(start=10, end=70, system=fv(2, 3), processes={}))
    ])

    with pytest.raises(ValueError, match="no process feature vectors"):
        normalize_training_dataset(source)


def test_normalization_rejects_mismatched_sample_split():
    source = bundle()
    source.validation.samples = (sample("test", window((1, 2), (2, 3)),
                                        window((2, 3), (3, 4))),)

    with pytest.raises(ValueError, match="does not match"):
        normalize_training_dataset(source)



def test_overlapping_sequence_pairs_do_not_double_weight_shared_windows():
    source = bundle()
    one = source.train.samples[0]
    source.train.samples = (one, one)

    result = normalize_training_dataset(source)

    # The duplicated pair refers to the same two temporal windows. They are
    # counted once when fitting, so the fitted mean remains unchanged.
    assert result.system_normalizer.to_dict()["means"] == [2.0, 3.0]



def test_dataset_normalization_applies_log1p_before_training_zscore():
    from math import log1p

    source = bundle()

    def count_window(event_count, start):
        vector = FeatureVector(
            ("event_count", "event_count_log1p", "coalesced_ratio"),
            (float(event_count), log1p(event_count), 0.25),
        )
        return SimpleNamespace(
            start=start, end=start + 60, system=vector,
            processes={"proc:1:10": vector},
        )

    source.train = split("train", [
        sample("train", count_window(0, 0), count_window(9, 10))
    ])
    source.validation = split("validation", [
        sample("validation", count_window(99, 0), count_window(199, 10))
    ])
    source.test = split("test", [
        sample("test", count_window(999, 0), count_window(1999, 10))
    ])

    result = normalize_training_dataset(source)

    # Training statistics are fitted on log1p(0) and log1p(9), not raw counts.
    expected_mean = (0.0 + log1p(9.0)) / 2
    assert result.system_normalizer.to_dict()["means"][0] == pytest.approx(
        expected_mean
    )
    # The already-logarithmic feature is passed through without a second log.
    assert result.feature_transformer.transforms_feature("event_count") is True
    assert result.feature_transformer.transforms_feature("event_count_log1p") is False
    # Graph inputs remain the original objects.
    assert result.validation.samples[0].current_input is source.validation.samples[0].current_input


def test_system_mode_normalizes_without_process_vectors():
    source = bundle()
    source.train = split("train", [
        sample("train",
               SimpleNamespace(start=0, end=60, system=fv(1, 2), processes={}),
               SimpleNamespace(start=10, end=70, system=fv(3, 4), processes={})),
    ])
    source.validation = split("validation", [
        sample("validation",
               SimpleNamespace(start=0, end=60, system=fv(100, 200), processes={}),
               SimpleNamespace(start=10, end=70, system=fv(120, 220), processes={})),
    ])
    source.test = split("test", [])

    result = normalize_training_dataset(source, mode="system")

    assert result.mode == "system"
    assert result.process_normalizer is None
    assert result.train.samples[0].current_features.processes == {}
    assert result.normalizer_state()["mode"] == "system"
    assert "process" not in result.normalizer_state()
    assert result.system_normalizer.to_dict()["means"] == [2.0, 3.0]


def test_normalization_rejects_unknown_mode():
    with pytest.raises(ValueError, match="mode"):
        normalize_training_dataset(bundle(), mode="hybrid")
