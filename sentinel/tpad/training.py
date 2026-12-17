"""Reproducible TPAD training with validation-based early stopping."""
from __future__ import annotations

import os
import random
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Mapping

import torch

try:
    import numpy as np
except ImportError:
    np = None

from .dataset.normalization import NormalizedDatasetBundle
from .objective import CombinedTPADObjective


@dataclass(frozen=True, slots=True)
class TrainingConfig:
    """Reproducible optimization and validation-based selection settings."""

    seed: int = 42
    device: str = "auto"
    epochs: int = 50
    batch_size: int = 8
    learning_rate: float = 1e-3
    weight_decay: float = 1e-5
    shuffle: bool = True
    deterministic: bool = True
    patience: int = 5
    min_delta: float = 0.0
    checkpoint_path: str | Path | None = "artifacts/tpad/best_model.pt"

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
        if type(self.patience) is not int or self.patience < 1:
            raise ValueError("patience must be a positive integer")
        if self.min_delta < 0 or not torch.isfinite(torch.tensor(self.min_delta)):
            raise ValueError("min_delta must be finite and non-negative")
        if self.checkpoint_path is not None and not str(self.checkpoint_path).strip():
            raise ValueError("checkpoint_path must be a non-empty path or None")


@dataclass(frozen=True, slots=True)
class EpochMetrics:
    """Mean per-sample objective components for one epoch."""

    epoch: int
    train: Mapping[str, float]
    validation: Mapping[str, float]


@dataclass(frozen=True, slots=True)
class TrainingHistory:
    """Training configuration, selected device, and best-model metadata."""

    config: TrainingConfig
    device: str
    epochs: tuple[EpochMetrics, ...]
    best_epoch: int
    best_validation_loss: float
    stopped_early: bool
    checkpoint_path: str | None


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
    if "total" not in values:
        raise ValueError("objective must return a 'total' loss")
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
    active_sample_count = 0
    for offset in range(0, len(indices), batch_size):
        batch_indices = indices[offset:offset + batch_size]
        active_losses = []
        batch_metrics: list[dict[str, float]] = []

        for index in batch_indices:
            losses = objective(samples[index])
            values = _loss_values(losses)
            if values.get("supervision_target_count", 1.0) <= 0:
                continue
            active_losses.append(losses["total"])
            batch_metrics.append(values)

        if not active_losses:
            continue
        optimizer.zero_grad(set_to_none=True)
        batch_total = sum(active_losses) / len(active_losses)
        batch_total.backward()
        optimizer.step()
        active_sample_count += len(batch_metrics)

        for values in batch_metrics:
            for name, value in values.items():
                totals[name] = totals.get(name, 0.0) + value

    if active_sample_count == 0:
        raise ValueError("training split contains no samples with eligible supervision targets")
    metrics = _mean_metrics(totals, active_sample_count)
    metrics["active_sample_count"] = float(active_sample_count)
    metrics["skipped_unreviewed_sample_count"] = float(len(samples) - active_sample_count)
    return metrics


@torch.no_grad()
def _run_validation_epoch(
    objective: CombinedTPADObjective,
    samples: tuple,
) -> dict[str, float]:
    objective.eval()
    totals: dict[str, float] = {}
    active_sample_count = 0
    for sample in samples:
        values = _loss_values(objective(sample))
        if values.get("supervision_target_count", 1.0) <= 0:
            continue
        active_sample_count += 1
        for name, value in values.items():
            totals[name] = totals.get(name, 0.0) + value
    if active_sample_count == 0:
        raise ValueError("validation split contains no samples with eligible supervision targets")
    metrics = _mean_metrics(totals, active_sample_count)
    metrics["active_sample_count"] = float(active_sample_count)
    metrics["skipped_unreviewed_sample_count"] = float(len(samples) - active_sample_count)
    return metrics


def _save_best_checkpoint(
    path: str | Path,
    objective: CombinedTPADObjective,
    *,
    epoch: int,
    validation_loss: float,
    config: TrainingConfig,
    dataset: NormalizedDatasetBundle,
) -> None:
    """Atomically write weights, feature schema, and fitted preprocessing state."""

    destination = Path(path)
    destination.parent.mkdir(parents=True, exist_ok=True)
    state = {
        name: tensor.detach().cpu().clone()
        for name, tensor in objective.state_dict().items()
    }
    if not dataset.train.samples:
        raise ValueError("cannot checkpoint without training samples")
    sample = dataset.train.samples[0]
    graph = sample.current_input
    feature_schema = {
        "node": list(graph.node_feature_names),
        "edge": list(graph.edge_feature_names),
        "system": list(sample.current_features.system.names),
        "process": list(next(iter(sample.current_features.processes.values())).names)
            if sample.current_features.processes else [],
    }
    normalizer_state = None
    if dataset.system_normalizer is not None and (
        dataset.mode == "system" or dataset.process_normalizer is not None
    ):
        normalizer_state = dataset.normalizer_state()
    payload = {
        "format_version": 2,
        "epoch": epoch,
        "best_validation_loss": validation_loss,
        "architecture": {
            name: list(tensor.shape) for name, tensor in objective.state_dict().items()
        },
        "feature_schema": feature_schema,
        "normalizer_state": normalizer_state,
        "model_state_dict": state,
        "training_config": {
            key: str(value) if isinstance(value, Path) else value
            for key, value in asdict(config).items()
        },
    }
    file_descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent
    )
    os.close(file_descriptor)
    try:
        torch.save(payload, temporary_name)
        os.replace(temporary_name, destination)
    finally:
        if os.path.exists(temporary_name):
            os.unlink(temporary_name)


def train_tpad(
    objective: CombinedTPADObjective,
    dataset: NormalizedDatasetBundle,
    config: TrainingConfig | None = None,
) -> TrainingHistory:
    """Train, select by validation total loss, early-stop, and restore best weights.

    The test split is deliberately never read. Graphs are evaluated
    independently because TPAD graphs have variable node/edge counts. Batch
    size controls gradient-accumulation groups and one optimizer step per
    group. Improvement requires a validation-loss reduction greater than
    min_delta. Training stops after patience consecutive non-improving epochs.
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
    best_loss = float("inf")
    best_epoch = 0
    best_state = None
    epochs_without_improvement = 0
    stopped_early = False

    for epoch in range(1, config.epochs + 1):
        train_metrics = _run_training_epoch(
            objective, optimizer, train_samples,
            batch_size=config.batch_size,
            epoch=epoch,
            seed=config.seed,
            shuffle=config.shuffle,
        )
        validation_metrics = _run_validation_epoch(objective, validation_samples)
        validation_loss = validation_metrics["total"]
        history.append(EpochMetrics(
            epoch=epoch,
            train=train_metrics,
            validation=validation_metrics,
        ))

        if validation_loss < best_loss - config.min_delta:
            best_loss = validation_loss
            best_epoch = epoch
            best_state = {
                name: tensor.detach().cpu().clone()
                for name, tensor in objective.state_dict().items()
            }
            epochs_without_improvement = 0
            if config.checkpoint_path is not None:
                _save_best_checkpoint(
                    config.checkpoint_path,
                    objective,
                    epoch=epoch,
                    validation_loss=validation_loss,
                    config=config,
                    dataset=dataset,
                )
        else:
            epochs_without_improvement += 1
            if epochs_without_improvement >= config.patience:
                stopped_early = epoch < config.epochs
                break

    if best_state is None:
        raise RuntimeError("training did not produce a valid best model")
    objective.load_state_dict(best_state)
    objective.eval()

    return TrainingHistory(
        config=config,
        device=str(device),
        epochs=tuple(history),
        best_epoch=best_epoch,
        best_validation_loss=best_loss,
        stopped_early=stopped_early,
        checkpoint_path=(
            str(config.checkpoint_path) if config.checkpoint_path is not None else None
        ),
    )
