"""Fit TPAD feature normalizers on training samples and reuse them unchanged.

Only numerical system/process feature vectors are normalized here. Graph node
and edge matrices retain their existing schemas and are not mutated.
"""
from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType
from typing import Mapping

from ..features import FeatureVector
from ..normalization import FeatureNormalizer
from .sequence import TemporalSequenceSample


@dataclass(frozen=True, slots=True)
class NormalizedWindowFeatures:
    start: object
    end: object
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
    current_start: object
    current_end: object
    target_start: object
    target_end: object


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
    process_normalizer: FeatureNormalizer

    def normalizer_state(self) -> dict[str, object]:
        return {
            "version": 1,
            "fit_scope": "training_split_current_and_target_windows_only",
            "system": self.system_normalizer.to_dict(),
            "process": self.process_normalizer.to_dict(),
        }


def _fit_vectors(samples: tuple[TemporalSequenceSample, ...], attribute: str) -> list[FeatureVector]:
    vectors: list[FeatureVector] = []
    for sample in samples:
        for window_name in ("current_features", "target_features"):
            window = getattr(sample, window_name)
            if attribute == "system":
                vectors.append(window.system)
            else:
                vectors.extend(window.processes.values())
    return vectors


def _transform_window(window, system: FeatureNormalizer,
                      process: FeatureNormalizer) -> NormalizedWindowFeatures:
    return NormalizedWindowFeatures(
        start=window.start,
        end=window.end,
        system=system.transform(window.system),
        processes=MappingProxyType({
            key: process.transform(vector)
            for key, vector in window.processes.items()
        }),
    )


def _transform_split(split) -> NormalizedSplitDataset:
    # Normalizers are injected by normalize_training_dataset via closure.
    raise RuntimeError("internal split transformer must be bound to fitted normalizers")


def normalize_training_dataset(bundle, *, clip: float = 8.0) -> NormalizedDatasetBundle:
    """Fit system/process scalers on train only; transform all three splits.

    Both current and target windows from training sequence samples contribute
    to training statistics. Validation and test vectors are transform-only.
    GraphModelInput objects are passed through unchanged for the GraphSAGE
    encoder. No model, optimizer, or training loop is created.
    """
    train_samples = tuple(bundle.train.samples)
    if not train_samples:
        raise ValueError("training split must contain sequence samples")

    system_normalizer = FeatureNormalizer(clip=clip).fit(
        _fit_vectors(train_samples, "system")
    )
    process_vectors = _fit_vectors(train_samples, "process")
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
                    sample.current_features, system_normalizer, process_normalizer
                ),
                target_features=_transform_window(
                    sample.target_features, system_normalizer, process_normalizer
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
    )
