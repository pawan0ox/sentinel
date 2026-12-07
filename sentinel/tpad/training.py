"""Reproducible TPAD training and validation loops.

Training consumes only normalized train samples. Validation is evaluation-only
and is used for reporting; this module does not inspect the test split, perform
early stopping, or save checkpoints.
"""
from __future__ import annotations

import random
from dataclasses import dataclass
from typing import Mapping

import torch

try:
    import numpy as np
except ImportError:  # NumPy is optional for the TPAD training module.
    np = None

from .dataset.normalization import NormalizedDatasetBundle
from .objective import CombinedTPADObjective


@dataclass(frozen=True, slots=True)
class TrainingConfig:
    """Reproducible optimization settings for the TPAD objective."""

    seed: int = 42
    device: str = "auto"
    epochs: int = 50
    batch_size: int = 8
    learning_rate: float = 1e-3
    weight_decay: float = 1e-5
    shuffle: bool = True
    deterministic: bool = True

    def __post_init__(self) -> None:
        if type(self.seed) is not int or self.seed < 0:
            raise ValueError("seed must be a non-negative integer")
        if self.device not in ("auto", "cpu", "cuda"):
            raise ValueError("device must be 'auto', 'cpu', or 'cuda'")
        if type(self.epochs) is not int or self.epochs < 1:
            raise ValueError("epochs must be a positive integer")
        if type(self.batch_size) is not int or self.batch_size < 1:
            raise ValueError("batch_size must be a positive integer")
        if self.learning_rate <= 0 or not torch.isfinite(torch.tensor(self.learning_rate)):
            raise ValueError("learning_rate must be finite and positive")
        if self.weight_decay < 0 or not torch.isfinite(torch.tensor(self.weight_decay)):
            raise ValueError("weight_decay must be finite and non-negative")
        if type(self.shuffle) is not bool or type(self.deterministic) is not bool:
            raise ValueError("shuffle and deterministic must be booleans")


@dataclass(frozen=True, slots=True)
class EpochMetrics:
    """Mean per-sample objective components for one epoch."""

    epoch: int
    train: Mapping[str, float]
    validation: Mapping[str, float]


@dataclass(frozen=True, slots=True)
class TrainingHistory:
    """Training configuration, selected device, and epoch metrics."""

    config: TrainingConfig
    device: str
    epochs: tuple[EpochMetrics, ...]


def resolve_device(requested: str) -> torch.device:
    """Resolve auto/cpu/cuda and fail clearly when CUDA was explicitly asked for."""
    if requested == "auto":
        return torch.device("cuda" if torch.cuda.is_available() else "cpu")
    if requested == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA was requested but is not available")
    return torch.device(requested)


def seed_everything(seed: int, *, deterministic: bool = True) -> None:
    """Seed Python, NumPy (when installed), and PyTorch random generators."""
    random.seed(seed)
    if np is not None:
        np.random.seed(seed % (2**32))
    torch.manual_seed(seed)
    if torch.cuda.is_available():
        torch.cuda.manual_seed_all(seed)
    torch.use_deterministic_algorithms(deterministic)
    if hasattr(torch.backends, "cudnn"):
        torch.backends.cudnn.deterministic = deterministic
        torch.backends.cudnn.benchmark = not deterministic


def _validate_samples(samples, expected_split: str) -> tuple:
    result = tuple(samples)
    if not result:
        raise ValueError(f"{expected_split} split must contain at least one sample")
    for index, sample in enumerate(result):
        if sample.split != expected_split:
            raise ValueError(
                f"{expected_split} dataset contains sample {index} assigned to "
                f"{sample.split!r}"
            )
    return result


def _loss_values(losses: Mapping[str, torch.Tensor]) -> dict[str, float]:
    values = {}
    for name, value in losses.items():
        if value.numel() != 1 or not torch.isfinite(value).all():
            raise FloatingPointError(f"objective component {name!r} is not a finite scalar")
        values[name] = float(value.detach().cpu().item())
    return values


def _mean_metrics(totals: dict[str, float], count: int) -> dict[str, float]:
    return {name: value / count for name, value in totals.items()}


def _run_training_epoch(
    objective: CombinedTPADObjective,
    optimizer: torch.optim.Optimizer,
    samples: tuple,
    *,
    batch_size: int,
    epoch: int,
    seed: int,
    shuffle: bool,
) -> dict[str, float]:
    objective.train()
    indices = list(range(len(samples)))
    if shuffle:
        random.Random(seed + epoch).shuffle(indices)

    totals: dict[str, float] = {}
    for offset in range(0, len(indices), batch_size):
        batch_indices = indices[offset:offset + batch_size]
        optimizer.zero_grad(set_to_none=True)
        batch_total = None
        batch_metrics: list[dict[str, float]] = []

        for index in batch_indices:
            losses = objective(samples[index])
            values = _loss_values(losses)
            batch_metrics.append(values)
            scaled_loss = losses["total"] / len(batch_indices)
            batch_total = scaled_loss if batch_total is None else batch_total + scaled_loss

        if batch_total is None:
            continue
        batch_total.backward()
        optimizer.step()

        for values in batch_metrics:
            for name, value in values.items():
                totals[name] = totals.get(name, 0.0) + value

    return _mean_metrics(totals, len(samples))


@torch.no_grad()
def _run_validation_epoch(
    objective: CombinedTPADObjective,
    samples: tuple,
) -> dict[str, float]:
    objective.eval()
    totals: dict[str, float] = {}
    for sample in samples:
        values = _loss_values(objective(sample))
        for name, value in values.items():
            totals[name] = totals.get(name, 0.0) + value
    return _mean_metrics(totals, len(samples))


def train_tpad(
    objective: CombinedTPADObjective,
    dataset: NormalizedDatasetBundle,
    config: TrainingConfig | None = None,
) -> TrainingHistory:
    """Train on train samples and report validation metrics each epoch.

    The test split is deliberately never read. Each graph is evaluated
    independently because TPAD graphs have variable node/edge counts. The
    configured batch size controls gradient-accumulation groups, with one
    optimizer step per group and a correctly normalized mean loss.
    """
    if not isinstance(objective, CombinedTPADObjective):
        raise TypeError("objective must be a CombinedTPADObjective")
    if not isinstance(dataset, NormalizedDatasetBundle):
        raise TypeError("dataset must be a NormalizedDatasetBundle")
    config = config or TrainingConfig()
    train_samples = _validate_samples(dataset.train.samples, "train")
    validation_samples = _validate_samples(dataset.validation.samples, "validation")

    seed_everything(config.seed, deterministic=config.deterministic)
    device = resolve_device(config.device)
    objective.to(device)
    optimizer = torch.optim.AdamW(
        objective.parameters(),
        lr=config.learning_rate,
        weight_decay=config.weight_decay,
    )

    history = []
    for epoch in range(1, config.epochs + 1):
        train_metrics = _run_training_epoch(
            objective, optimizer, train_samples,
            batch_size=config.batch_size,
            epoch=epoch,
            seed=config.seed,
            shuffle=config.shuffle,
        )
        validation_metrics = _run_validation_epoch(
            objective, validation_samples
        )
        history.append(EpochMetrics(
            epoch=epoch,
            train=train_metrics,
            validation=validation_metrics,
        ))

    return TrainingHistory(
        config=config,
        device=str(device),
        epochs=tuple(history),
    )
