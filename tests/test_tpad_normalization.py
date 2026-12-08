import json
import pytest

from sentinel.tpad import FeatureNormalizer, FeatureVector


def vector(a, b):
    return FeatureVector(("activity", "constant"), (float(a), float(b)))


def test_normalizer_fits_training_statistics_and_transforms():
    normalizer = FeatureNormalizer()
    transformed = normalizer.fit_transform([
        vector(1, 5),
        vector(3, 5),
        vector(5, 5),
    ])

    assert transformed[0].names == ("activity", "constant")
    assert [item.values[0] for item in transformed] == pytest.approx(
        [-1.224744871, 0.0, 1.224744871]
    )
    assert [item.values[1] for item in transformed] == [0.0, 0.0, 0.0]


def test_normalizer_reuses_training_statistics_for_new_data():
    normalizer = FeatureNormalizer().fit([vector(2, 7), vector(4, 7)])

    result = normalizer.transform(vector(6, 7))

    assert result.values == pytest.approx((3.0, 0.0))


def test_normalizer_clips_extreme_values():
    normalizer = FeatureNormalizer(clip=2).fit([vector(0, 1), vector(1, 1)])

    result = normalizer.transform(vector(100, 1))

    assert result.values == (2.0, 0.0)


def test_normalizer_rejects_empty_training_data_and_unfitted_transform():
    normalizer = FeatureNormalizer()
    with pytest.raises(ValueError, match="at least one"):
        normalizer.fit([])
    with pytest.raises(RuntimeError, match="not been fitted"):
        normalizer.transform(vector(1, 1))


def test_normalizer_rejects_schema_mismatch():
    normalizer = FeatureNormalizer().fit([vector(1, 2)])
    with pytest.raises(ValueError, match="schema mismatch"):
        normalizer.transform(FeatureVector(("other", "constant"), (1.0, 2.0)))
    with pytest.raises(ValueError, match="schema mismatch"):
        normalizer.fit([vector(1, 2), FeatureVector(("x",), (3.0,))])


def test_normalizer_rejects_non_finite_values_and_invalid_clip():
    with pytest.raises(ValueError, match="clip"):
        FeatureNormalizer(clip=0)
    with pytest.raises(ValueError, match="finite"):
        FeatureNormalizer().fit([
            FeatureVector(("x",), (float("nan"),))
        ])


def test_normalizer_state_round_trip_is_json_compatible():
    fitted = FeatureNormalizer(clip=5).fit([vector(1, 4), vector(3, 4)])
    state = fitted.to_dict()
    restored = FeatureNormalizer.from_dict(json.loads(json.dumps(state)))

    assert restored.to_dict() == state
    assert restored.transform(vector(5, 4)).values == pytest.approx((3.0, 0.0))


def test_normalizer_rejects_invalid_serialized_state():
    with pytest.raises(ValueError, match="inconsistent dimensions"):
        FeatureNormalizer.from_dict({
            "version": 1,
            "method": "standard",
            "clip": 8,
            "feature_names": ["x"],
            "means": [],
            "scales": [1],
        })


def test_fit_transform_does_not_mutate_original_vectors():
    original = vector(1, 5)
    FeatureNormalizer().fit_transform([original, vector(3, 5)])

    assert original.values == (1.0, 5.0)



def test_temporal_transform_applies_log1p_only_to_selected_counts():
    from math import log1p
    from sentinel.tpad import TemporalFeatureTransformer

    source = FeatureVector(
        ("event_count", "event_count_log1p", "coalesced_ratio",
         "event_type_count__file_accessed", "mean_inter_aggregate_seconds"),
        (99.0, 4.605170185988092, 0.25, 9.0, 0.5),
    )

    transformed = TemporalFeatureTransformer().transform(source)

    assert transformed.values == pytest.approx(
        (log1p(99.0), 4.605170185988092, 0.25, log1p(9.0), 0.5)
    )
    assert source.values[0] == 99.0


def test_temporal_transform_preserves_zero_and_rejects_negative_counts():
    from sentinel.tpad import TemporalFeatureTransformer

    transformer = TemporalFeatureTransformer()
    zero = FeatureVector(("unique_network_target_count",), (0.0,))
    assert transformer.transform(zero).values == (0.0,)

    negative = FeatureVector(("node_count",), (-1.0,))
    with pytest.raises(ValueError, match="nonnegative"):
        transformer.transform(negative)


def test_temporal_transform_policy_round_trips_and_rejects_changes():
    from sentinel.tpad import TemporalFeatureTransformer

    transformer = TemporalFeatureTransformer()
    state = json.loads(json.dumps(transformer.to_dict()))

    assert TemporalFeatureTransformer.from_dict(state).to_dict() == state
    state["excluded_features"] = []
    with pytest.raises(ValueError, match="unsupported"):
        TemporalFeatureTransformer.from_dict(state)
