"""Safe, versioned TPAD checkpoint loading for inference.

Checkpoints contain tensor weights plus plain-data metadata only. They are
loaded with weights_only=True and applied to an explicitly constructed model;
this module never unpickles model classes or executes checkpoint content.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Mapping

import torch

from .normalization import FeatureNormalizer, TemporalFeatureTransformer
from .objective import CombinedTPADObjective

CHECKPOINT_FORMAT_VERSION = 2


@dataclass(frozen=True, slots=True)
class LoadedTPADCheckpoint:
    """Validated inference assets restored from a training checkpoint."""

    epoch: int
    best_validation_loss: float
    device: str
    system_normalizer: FeatureNormalizer
    process_normalizer: FeatureNormalizer | None
    feature_transformer: TemporalFeatureTransformer
    feature_schema: Mapping[str, tuple[str, ...]]


def _architecture_signature(objective: CombinedTPADObjective) -> dict[str, tuple[int, ...]]:
    return {
        name: tuple(tensor.shape)
        for name, tensor in objective.state_dict().items()
    }


def _feature_schema(sample) -> dict[str, tuple[str, ...]]:
    graph = sample.current_input
    return {
        "node": tuple(graph.node_feature_names),
        "edge": tuple(graph.edge_feature_names),
        "system": tuple(sample.current_features.system.names),
        "process": tuple(
            next(iter(sample.current_features.processes.values())).names
        ) if sample.current_features.processes else (),
    }


def _restore_normalizers(state: object) -> tuple[
    FeatureNormalizer, FeatureNormalizer | None, TemporalFeatureTransformer
]:
    if not isinstance(state, dict):
        raise ValueError("checkpoint does not contain fitted normalizer state")
    try:
        transformer = TemporalFeatureTransformer.from_dict(
            state["temporal_feature_transformer"]
        )
        system = FeatureNormalizer.from_dict(state["system"])
        mode = state.get("mode", "process")
        if mode == "system":
            process = None
        elif mode == "process":
            process = FeatureNormalizer.from_dict(state["process"])
        else:
            raise ValueError("unsupported checkpoint normalization mode")
    except (KeyError, TypeError, AttributeError, ValueError) as exc:
        raise ValueError("checkpoint normalizer metadata is incomplete") from exc
    return system, process, transformer


def load_checkpoint(
    path: str | Path,
    objective: CombinedTPADObjective,
    *,
    map_location: str | torch.device = "cpu",
) -> LoadedTPADCheckpoint:
    """Load validated weights and preprocessing state into an existing model.

    The caller must construct the exact model architecture first. Model tensor
    names and shapes are checked before strict loading. CUDA is optional; CPU
    is the default and explicit CUDA requests fail when unavailable.
    """
    if not isinstance(objective, CombinedTPADObjective):
        raise TypeError("objective must be a CombinedTPADObjective")
    device = torch.device(map_location)
    if device.type == "cuda" and not torch.cuda.is_available():
        raise RuntimeError("CUDA checkpoint loading requested but CUDA is unavailable")
    if device.type not in ("cpu", "cuda"):
        raise ValueError("map_location must be a CPU or CUDA device")

    try:
        payload = torch.load(Path(path), map_location=device, weights_only=True)
    except (OSError, RuntimeError, EOFError, ValueError) as exc:
        raise ValueError(f"unable to read TPAD checkpoint: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("checkpoint payload must be a dictionary")
    if payload.get("format_version") != CHECKPOINT_FORMAT_VERSION:
        raise ValueError("unsupported TPAD checkpoint format version")

    expected_architecture = _architecture_signature(objective)
    architecture = payload.get("architecture")
    if not isinstance(architecture, dict) or any(
        not isinstance(name, str) or not isinstance(shape, list)
        or any(type(size) is not int or size < 0 for size in shape)
        for name, shape in architecture.items()
    ):
        raise ValueError("checkpoint architecture metadata is invalid")
    normalized_architecture = {
        name: tuple(shape) for name, shape in architecture.items()
    }
    if normalized_architecture != expected_architecture:
        raise ValueError("checkpoint architecture is incompatible with the model")

    state = payload.get("model_state_dict")
    if not isinstance(state, dict) or not all(
        isinstance(name, str) and isinstance(value, torch.Tensor)
        for name, value in state.items()
    ):
        raise ValueError("checkpoint model_state_dict must contain tensors only")
    if set(state) != set(expected_architecture):
        raise ValueError("checkpoint model tensor names do not match the model")
    for name, tensor in state.items():
        if tuple(tensor.shape) != expected_architecture[name]:
            raise ValueError(f"checkpoint tensor shape mismatch for {name}")
        if torch.is_floating_point(tensor) and not torch.isfinite(tensor).all():
            raise ValueError(f"checkpoint tensor {name} contains non-finite values")

    schema = payload.get("feature_schema")
    if not isinstance(schema, dict) or not all(
        isinstance(key, str) and isinstance(names, list)
        and all(isinstance(name, str) for name in names)
        for key, names in schema.items()
    ):
        raise ValueError("checkpoint feature schema is missing or invalid")
    required_schema = {"node", "edge", "system", "process"}
    if set(schema) != required_schema:
        raise ValueError("checkpoint feature schema has unexpected fields")
    normalized_schema = {key: tuple(value) for key, value in schema.items()}
    if any(not names or len(set(names)) != len(names) for key, names in normalized_schema.items() if key != "process"):
        raise ValueError("checkpoint feature schema contains empty or duplicate feature names")
    if len(normalized_schema["node"]) != objective.encoder.node_input_dim:
        raise ValueError("checkpoint node feature schema width is incompatible with the model")
    if len(normalized_schema["edge"]) != objective.encoder.edge_input_dim:
        raise ValueError("checkpoint edge feature schema width is incompatible with the model")
    if len(normalized_schema["system"]) != objective.temporal_predictor.system_feature_dim:
        raise ValueError("checkpoint system feature schema width is incompatible with the model")
    if normalized_schema["process"] and len(normalized_schema["process"]) != objective.temporal_predictor.process_feature_dim:
        raise ValueError("checkpoint process feature schema width is incompatible with the model")

    system, process, transformer = _restore_normalizers(
        payload.get("normalizer_state")
    )
    epoch = payload.get("epoch")
    validation_loss = payload.get("best_validation_loss")
    if type(epoch) is not int or epoch < 1:
        raise ValueError("checkpoint epoch metadata is invalid")
    if (not isinstance(validation_loss, (int, float))
            or isinstance(validation_loss, bool)
            or not torch.isfinite(torch.tensor(validation_loss))):
        raise ValueError("checkpoint validation loss metadata is invalid")

    objective.load_state_dict(state, strict=True)
    objective.expected_feature_schema = normalized_schema
    objective.to(device)
    objective.eval()

    return LoadedTPADCheckpoint(
        epoch=epoch,
        best_validation_loss=float(validation_loss),
        device=str(device),
        system_normalizer=system,
        process_normalizer=process,
        feature_transformer=transformer,
        feature_schema=normalized_schema,
    )
