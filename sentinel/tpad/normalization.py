"""Training-only feature preprocessing for TPAD.

Fit separate standardizers for system-level and process-level feature vectors.
Only reviewed-benign training samples should be passed to fit().
"""
from __future__ import annotations

from math import isfinite, log1p, sqrt
from typing import Sequence

from .features import FeatureVector


class TemporalFeatureTransformer:
    """Apply a fixed log1p policy to nonnegative temporal count features.

    This transform is stateless: it has no learned statistics and therefore
    cannot leak validation/test information. It intentionally excludes
    event_count_log1p, which is already transformed by the feature extractor.
    Graph node and edge matrices are outside this transform's scope.
    """

    VERSION = 1
    METHOD = "log1p_temporal_counts"

    _EXACT_COUNT_FEATURES = frozenset({
        "event_count",
        "aggregate_count",
        "coalesced_event_count",
        "process_count",
        "node_count",
        "edge_count",
        "unattributed_event_count",
        "unique_file_target_count",
        "unique_network_target_count",
        "unique_source_count",
    })
    _COUNT_PREFIXES = (
        "event_type_count__",
        "category_count__",
        "node_kind_count__",
        "edge_confidence_count__",
    )

    def __init__(self) -> None:
        pass

    @classmethod
    def transforms_feature(cls, name: str) -> bool:
        """Return whether a feature belongs to the fixed count transform."""
        return (
            name in cls._EXACT_COUNT_FEATURES
            or name.startswith(cls._COUNT_PREFIXES)
        )

    def transform(self, vector: FeatureVector) -> FeatureVector:
        """Return a new vector with selected counts transformed by log1p."""
        values: list[float] = []
        for name, value in zip(vector.names, vector.values):
            if self.transforms_feature(name):
                if value < 0:
                    raise ValueError(
                        f"log1p count feature {name!r} must be nonnegative"
                    )
                values.append(log1p(value))
            else:
                values.append(value)
        return FeatureVector(vector.names, tuple(values), vector.target_mask)

    def to_dict(self) -> dict[str, object]:
        """Return the fixed transformation policy as JSON-compatible data."""
        return {
            "version": self.VERSION,
            "method": self.METHOD,
            "exact_features": sorted(self._EXACT_COUNT_FEATURES),
            "feature_prefixes": list(self._COUNT_PREFIXES),
            "excluded_features": ["event_count_log1p"],
        }

    @classmethod
    def from_dict(cls, state: dict[str, object]) -> TemporalFeatureTransformer:
        """Restore only the supported, exact transformation policy."""
        expected = cls().to_dict()
        if state != expected:
            raise ValueError("unsupported temporal feature transformation state")
        return cls()


class FeatureNormalizer:
    """Z-score standardizer with safe constant-column handling and clipping.

    Statistics are learned once from training vectors and reused unchanged
    for validation and inference. This class deliberately has no dependency
    on NumPy or scikit-learn.
    """

    def __init__(self, clip: float = 8.0) -> None:
        if not isfinite(clip) or clip <= 0:
            raise ValueError("clip must be a finite positive number")
        self.clip = float(clip)
        self._names: tuple[str, ...] | None = None
        self._means: tuple[float, ...] | None = None
        self._scales: tuple[float, ...] | None = None

    @property
    def fitted(self) -> bool:
        return self._names is not None

    @property
    def feature_names(self) -> tuple[str, ...]:
        self._require_fitted()
        assert self._names is not None
        return self._names

    def fit(self, vectors: Sequence[FeatureVector]) -> FeatureNormalizer:
        """Learn population mean/std from benign training vectors only."""
        if not vectors:
            raise ValueError("at least one training feature vector is required")

        names = vectors[0].names
        if not names:
            raise ValueError("feature vectors must contain at least one feature")

        for vector in vectors:
            self._validate_vector(vector)
            if vector.names != names:
                raise ValueError("feature schema mismatch in training vectors")

        columns = tuple(
            tuple(vector.values[index] for vector in vectors)
            for index in range(len(names))
        )
        means = tuple(sum(column) / len(column) for column in columns)
        scales = tuple(
            deviation if (deviation := sqrt(
                sum((value - mean) ** 2 for value in column) / len(column)
            )) > 0 else 1.0
            for column, mean in zip(columns, means)
        )

        self._names = names
        self._means = means
        self._scales = scales
        return self

    def transform(self, vector: FeatureVector) -> FeatureVector:
        """Normalize one vector without changing the fitted training stats."""
        self._require_fitted()
        self._validate_vector(vector)
        assert self._names is not None
        assert self._means is not None
        assert self._scales is not None
        if vector.names != self._names:
            raise ValueError("feature schema mismatch")

        values = tuple(
            max(-self.clip, min(self.clip, (value - mean) / scale))
            for value, mean, scale in zip(
                vector.values, self._means, self._scales
            )
        )
        return FeatureVector(self._names, values, vector.target_mask)

    def fit_transform(
        self, vectors: Sequence[FeatureVector]
    ) -> tuple[FeatureVector, ...]:
        """Fit on the supplied training set and return its normalized vectors."""
        self.fit(vectors)
        return tuple(self.transform(vector) for vector in vectors)

    def to_dict(self) -> dict[str, object]:
        """Return JSON-compatible fitted state; no executable serialization."""
        self._require_fitted()
        assert self._names is not None
        assert self._means is not None
        assert self._scales is not None
        return {
            "version": 1,
            "method": "standard",
            "clip": self.clip,
            "feature_names": list(self._names),
            "means": list(self._means),
            "scales": list(self._scales),
        }

    @classmethod
    def from_dict(cls, state: dict[str, object]) -> FeatureNormalizer:
        """Restore validated normalizer state from plain data."""
        if state.get("version") != 1 or state.get("method") != "standard":
            raise ValueError("unsupported normalizer state format")

        clip = state.get("clip")
        names = state.get("feature_names")
        means = state.get("means")
        scales = state.get("scales")
        if not isinstance(clip, (int, float)) or isinstance(clip, bool):
            raise ValueError("invalid normalizer clip value")
        if not isinstance(names, list) or not all(
            isinstance(name, str) for name in names
        ):
            raise ValueError("invalid normalizer feature names")
        if not isinstance(means, list) or not isinstance(scales, list):
            raise ValueError("invalid normalizer statistics")
        if not names or len(names) != len(means) or len(names) != len(scales):
            raise ValueError("normalizer state has inconsistent dimensions")
        if len(set(names)) != len(names):
            raise ValueError("normalizer feature names must be unique")
        if any(
            not isinstance(value, (int, float)) or isinstance(value, bool)
            or not isfinite(value)
            for value in (*means, *scales)
        ):
            raise ValueError("normalizer statistics must be finite numbers")
        if any(scale <= 0 for scale in scales):
            raise ValueError("normalizer scales must be positive")

        normalizer = cls(float(clip))
        normalizer._names = tuple(names)
        normalizer._means = tuple(float(value) for value in means)
        normalizer._scales = tuple(float(value) for value in scales)
        return normalizer

    def _require_fitted(self) -> None:
        if not self.fitted:
            raise RuntimeError("normalizer has not been fitted")

    @staticmethod
    def _validate_vector(vector: FeatureVector) -> None:
        if any(not isfinite(value) for value in vector.values):
            raise ValueError("feature values must be finite")
