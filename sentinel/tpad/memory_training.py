"""Bounded-memory TPAD training for controlled development experiments.

This trainer processes one variable-size graph at a time. It never builds a
batch of computation graphs and can cap train/validation samples using a
deterministic, evenly spaced selection across each chronological split.

The finalized dataset is still resident in memory; this module bounds
additional optimizer/autograd memory, not dataset-finalization memory.
"""
from __future__ import annotations

import random
from typing import Mapping

import torch

from .dataset.normalization import NormalizedDatasetBundle
from .objective import CombinedTPADObjective
from .training import (
    EpochMetrics,
    TrainingConfig,
    TrainingHistory,
    _loss_values,
    _mean_metrics,
    _save_best_checkpoint,
    resolve_device,
    seed_everything,
)


def bounded_sample_indices(total: int, limit: int | None) -> tuple[int, ...]:
    """Select up to limit indices spread deterministically over a split."""
    if type(total) is not int or total < 0:
        raise ValueError("total must be a non-negative integer")
    if limit is not None and (type(limit) is not int or limit < 1):
        raise ValueError("limit must be a positive integer or None")
    if total == 0:
        return ()
    if limit is None or limit >= total:
        return tuple(range(total))
    if limit == 1:
        return (total // 2,)
    return tuple(
        round(position * (total - 1) / (limit - 1))
        for position in range(limit)
    )


def _accumulate(
    totals: dict[str, float], values: Mapping[str, float]
) -> None:
    for name, value in values.items():
        totals[name] = totals.get(name, 0.0) + value


def train_tpad_memory_safe(
    objective: CombinedTPADObjective,
    dataset: NormalizedDatasetBundle,
    config: TrainingConfig | None = None,
    *,
    max_train_samples: int | None = 32,
    max_validation_samples: int | None = 32,
) -> TrainingHistory:
    """Train with one graph/autograd tape at a time and bounded split sampling.

    Set config.batch_size=1. The cap is applied deterministically across the
    entire chronological split, avoiding a first-N-only time bias. Samples
    without eligible reviewed supervision are skipped, matching the standard
    trainer. Validation is performed under no_grad. The test split is never
    accessed.
    """
    if not isinstance(objective, CombinedTPADObjective):
        raise TypeError("objective must be a CombinedTPADObjective")
    if not isinstance(dataset, NormalizedDatasetBundle):
        raise TypeError("dataset must be a NormalizedDatasetBundle")

    config = config or TrainingConfig(batch_size=1)
    if config.batch_size != 1:
        raise ValueError("memory-safe training requires batch_size=1")

    train_samples = dataset.train.samples
    validation_samples = dataset.validation.samples
    if not train_samples:
        raise ValueError("train split must contain at least one sample")
    if not validation_samples:
        raise ValueError("validation split must contain at least one sample")

    train_indices = list(bounded_sample_indices(len(train_samples), max_train_samples))
    validation_indices = bounded_sample_indices(
        len(validation_samples), max_validation_samples
    )
    if not train_indices or not validation_indices:
        raise ValueError("bounded train and validation selections must be non-empty")

    for index in train_indices:
        if train_samples[index].split != "train":
            raise ValueError(f"train sample {index} has an invalid split assignment")
    for index in validation_indices:
        if validation_samples[index].split != "validation":
            raise ValueError(f"validation sample {index} has an invalid split assignment")

    seed_everything(config.seed, deterministic=config.deterministic)
    device = resolve_device(config.device)
    objective.to(device)
    optimizer = torch.optim.AdamW(
        objective.parameters(),
        lr=config.learning_rate,
        weight_decay=config.weight_decay,
    )

    history: list[EpochMetrics] = []
    best_loss = float("inf")
    best_epoch = 0
    best_state = None
    epochs_without_improvement = 0
    stopped_early = False

    for epoch in range(1, config.epochs + 1):
        objective.train()
        epoch_indices = list(train_indices)
        if config.shuffle:
            random.Random(config.seed + epoch).shuffle(epoch_indices)

        train_totals: dict[str, float] = {}
        active_train_count = 0
        for index in epoch_indices:
            optimizer.zero_grad(set_to_none=True)
            losses = objective(train_samples[index])
            values = _loss_values(losses)
            if values.get("supervision_target_count", 1.0) <= 0:
                del losses
                continue
            losses["total"].backward()
            optimizer.step()
            _accumulate(train_totals, values)
            active_train_count += 1
            del losses

        if active_train_count == 0:
            raise ValueError(
                "training split contains no samples with eligible supervision targets"
            )
        train_metrics = _mean_metrics(train_totals, active_train_count)
        train_metrics["active_sample_count"] = float(active_train_count)
        train_metrics["skipped_unreviewed_sample_count"] = float(
            len(epoch_indices) - active_train_count
        )

        objective.eval()
        validation_totals: dict[str, float] = {}
        active_validation_count = 0
        with torch.no_grad():
            for index in validation_indices:
                values = _loss_values(objective(validation_samples[index]))
                if values.get("supervision_target_count", 1.0) <= 0:
                    continue
                _accumulate(validation_totals, values)
                active_validation_count += 1

        if active_validation_count == 0:
            raise ValueError(
                "validation split contains no samples with eligible supervision targets"
            )
        validation_metrics = _mean_metrics(
            validation_totals, active_validation_count
        )
        validation_metrics["active_sample_count"] = float(active_validation_count)
        validation_metrics["skipped_unreviewed_sample_count"] = float(
            len(validation_indices) - active_validation_count
        )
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
        raise RuntimeError("bounded training did not produce a valid best model")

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
