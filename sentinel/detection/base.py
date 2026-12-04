"""Detection Engine core types."""
from __future__ import annotations

import fnmatch
import os
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any

from ..config import DetectionConfig
from ..context import ContextEngine
from ..context.graph import Confidence
from ..schema import EventType, SecurityEvent


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


@dataclass
class EvidenceLink:
    """One step in the reasoning chain, with its evidential strength."""
    description: str
    confidence: Confidence

    def to_dict(self) -> dict[str, Any]:
        return {"description": self.description, "confidence": self.confidence.value}


@dataclass
class Detection:
    rule_id: str
    title: str
    severity: Severity
    timestamp: datetime
    explanation: str
    event_ids: list[str]                          # ordered evidence chain
    indicators: dict[str, list[str]]              # scoring indicator -> supporting event ids
    links: list[EvidenceLink] = field(default_factory=list)
    anchor_pid: int | None = None                 # process the behaviour is attributed to
    pids: list[int] = field(default_factory=list)
    uid: int | None = None
    process_name: str | None = None
    dedup_key: str = ""
    detection_id: str = field(default_factory=lambda: uuid.uuid4().hex)
    behavioural_context: dict[str, Any] | None = None

    @property
    def confidence(self) -> float:
        """Mean evidential weight of the reasoning links (1.0 = all directly observed)."""
        if not self.links:
            return 1.0
        return round(sum(l.confidence.weight for l in self.links) / len(self.links), 3)

    def to_dict(self) -> dict[str, Any]:
        return {"detection_id": self.detection_id, "rule_id": self.rule_id, "title": self.title,
                "severity": self.severity.value, "timestamp": self.timestamp.isoformat(),
                "explanation": self.explanation, "event_ids": self.event_ids, "indicators": self.indicators,
                "links": [l.to_dict() for l in self.links], "confidence": self.confidence,
                "anchor_pid": self.anchor_pid, "pids": self.pids, "uid": self.uid, "process_name": self.process_name,
                **({"behavioural_context": self.behavioural_context} if self.behavioural_context is not None else {})}


class Classifier:
    """Shared, config-driven classification helpers used by rules."""

    def __init__(self, cfg: DetectionConfig) -> None:
        self.cfg = cfg
        self.shells = set(cfg.shells)
        self.interpreters = set(cfg.interpreters)
        self.network_tools = set(cfg.network_tools)
        self.servers = set(cfg.server_processes)
        self.admin = set(cfg.admin_utilities)
        self.expected_priv = set(cfg.expected_privileged)
        self.untrusted = [os.path.expanduser(p) for p in cfg.untrusted_exec_prefixes]
        self.removable = [os.path.expanduser(p) for p in cfg.removable_media_prefixes]
        self.sensitive = [os.path.expanduser(p) for p in cfg.sensitive_paths]

    def is_shell_like(self, name: str | None) -> bool:
        return bool(name) and (name in self.shells or name in self.interpreters or name in self.network_tools)

    def is_sensitive(self, path: str | None) -> bool:
        return bool(path) and any(fnmatch.fnmatch(path, pat) for pat in self.sensitive)

    def untrusted_location(self, exe: str | None) -> str | None:
        if not exe:
            return None
        if exe.endswith(" (deleted)"):
            return "executable deleted from disk after launch"
        for p in self.untrusted:
            if exe.startswith(p):
                return f"executable under {p}"
        return None

    def from_removable_media(self, *paths: str | None) -> str | None:
        for path in paths:
            for p in self.removable:
                if path and p in path:
                    return p
        return None

    def external(self, event: SecurityEvent) -> bool:
        scope = event.metadata.get("remote_scope")
        return scope == "public" or (self.cfg.include_loopback_as_external and scope == "loopback")


FILE_EVENTS = frozenset({EventType.FILE_CREATED, EventType.FILE_MODIFIED, EventType.FILE_DELETED, EventType.FILE_RENAMED,
                         EventType.FILE_ATTRIB, EventType.FILE_ACCESSED})


class Rule(ABC):
    rule_id: str = ""
    title: str = ""
    description: str = ""
    severity: Severity = Severity.MEDIUM
    triggers: frozenset[EventType] = frozenset()

    def __init__(self, cfg: DetectionConfig, classifier: Classifier) -> None:
        self.cfg = cfg
        self.cls = classifier

    @abstractmethod
    def evaluate(self, event: SecurityEvent, ctx: ContextEngine) -> list[Detection]:
        ...

    def describe(self) -> dict[str, Any]:
        return {"rule_id": self.rule_id, "title": self.title, "description": self.description,
                "severity": self.severity.value, "triggers": sorted(t.value for t in self.triggers)}
