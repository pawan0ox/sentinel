"""Fit TPAD feature preprocessors on training samples and reuse unchanged.

Only numerical system/process feature vectors are transformed here. Graph node
and edge matrices retain their existing schemas and are not mutated.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from types import MappingProxyType
from typing import Mapping

from ..features import FeatureVector
from ..normalization import FeatureNormalizer, TemporalFeatureTransformer
from .sequence import TemporalSequenceSample


@dataclass(frozen=True, slots=True)
class NormalizedWindowFeatures:
    start: datetime
    end: datetime
    system: FeatureVector
    processes: Mapping[str, FeatureVector]


@dataclass(frozen=True, slots=True)
class NormalizedSequenceSample:
    session_name: str
    split: str
    current_features: NormalizedWindowFeatures
    target_features: NormalizedWindowFeatures
    current_input: object
    target_input: object
    current_start: datetime
    current_end: datetime
    target_start: datetime
    target_end: datetime


@dataclass(frozen=True, slots=True)
class NormalizedSplitDataset:
    name: str
    utc_days: tuple[str, ...]
    samples: tuple[NormalizedSequenceSample, ...]

    @property
    def sample_count(self) -> int:
        return len(self.samples)


@dataclass(frozen=True, slots=True)
class NormalizedDatasetBundle:
    train: NormalizedSplitDataset
    validation: NormalizedSplitDataset
    test: NormalizedSplitDataset
    system_normalizer: FeatureNormalizer
    process_normalizer: FeatureNormalizer | None
    feature_transformer: TemporalFeatureTransformer
    mode: str = "process"

    def normalizer_state(self) -> dict[str, object]:
        state = {
            "version": 3,
            "mode": self.mode,
            "fit_scope": "training_split_current_and_target_windows_only",
            "temporal_feature_transformer": self.feature_transformer.to_dict(),
            "system": self.system_normalizer.to_dict(),
        }
        if self.process_normalizer is not None:
            state["process"] = self.process_normalizer.to_dict()
        return state


def _fit_vectors(
    samples: tuple[TemporalSequenceSample, ...],
    attribute: str,
    transformer: TemporalFeatureTransformer,
) -> list[FeatureVector]:
    """Collect each distinct training window once despite overlapping pairs."""
    windows = {}
    for sample in samples:
        for window in (sample.current_features, sample.target_features):
            windows[(sample.session_name, window.start, window.end)] = window

    vectors: list[FeatureVector] = []
    for key in sorted(windows):
        window = windows[key]
        if attribute == "system":
            vectors.append(transformer.transform(window.system))
        else:
            vectors.extend(
                transformer.transform(vector)
                for vector in window.processes.values()
            )
    return vectors


def _transform_window(
    window,
    transformer: TemporalFeatureTransformer,
    system: FeatureNormalizer,
    process: FeatureNormalizer | None,
) -> NormalizedWindowFeatures:
    return NormalizedWindowFeatures(
        start=window.start,
        end=window.end,
        system=system.transform(transformer.transform(window.system)),
        processes=MappingProxyType({
            key: process.transform(transformer.transform(vector))
            for key, vector in window.processes.items()
        }) if process is not None else MappingProxyType({}),
    )


def normalize_training_dataset(
    bundle, *, clip: float = 8.0, mode: str = "process"
) -> NormalizedDatasetBundle:
    """Log-transform selected counts, fit z-scores on train, transform all splits.

    The fixed log1p transform is applied before standardization. Z-score
    statistics are fitted only on distinct current/target windows from the
    training split. Validation and test are transform-only. GraphModelInput
    objects pass through unchanged for the GraphSAGE encoder.
    """
    if mode not in {"process", "system"}:
        raise ValueError("normalization mode must be 'process' or 'system'")
    train_samples = tuple(bundle.train.samples)
    if not train_samples:
        raise ValueError("training split must contain sequence samples")

    feature_transformer = TemporalFeatureTransformer()
    system_normalizer = FeatureNormalizer(clip=clip).fit(
        _fit_vectors(train_samples, "system", feature_transformer)
    )
    process_normalizer = None
    if mode == "process":
        process_vectors = _fit_vectors(
            train_samples, "process", feature_transformer
        )
        if not process_vectors:
            raise ValueError("training split contains no process feature vectors")
        process_normalizer = FeatureNormalizer(clip=clip).fit(process_vectors)

    def transform_split(split):
        transformed: list[NormalizedSequenceSample] = []
        for sample in split.samples:
            if sample.split != split.name:
                raise ValueError(
                    f"sample split {sample.split!r} does not match dataset {split.name!r}"
                )
            transformed.append(NormalizedSequenceSample(
                session_name=sample.session_name,
                split=sample.split or split.name,
                current_features=_transform_window(
                    sample.current_features, feature_transformer,
                    system_normalizer, process_normalizer
                ),
                target_features=_transform_window(
                    sample.target_features, feature_transformer,
                    system_normalizer, process_normalizer
                ),
                current_input=sample.current_input,
                target_input=sample.target_input,
                current_start=sample.current_start,
                current_end=sample.current_end,
                target_start=sample.target_start,
                target_end=sample.target_end,
            ))
        return NormalizedSplitDataset(
            name=split.name, utc_days=tuple(split.utc_days), samples=tuple(transformed)
        )

    return NormalizedDatasetBundle(
        train=transform_split(bundle.train),
        validation=transform_split(bundle.validation),
        test=transform_split(bundle.test),
        system_normalizer=system_normalizer,
        process_normalizer=process_normalizer,
        feature_transformer=feature_transformer,
        mode=mode,
    )
