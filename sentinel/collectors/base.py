"""Collector layer base types.

Collectors only *observe*. They emit ``RawObservation`` objects that are
Linux-specific; the Event Translation Layer (``sentinel.normalize``) converts
them to ``SecurityEvent``. Collectors never decide whether something is
malicious - that is the Detection Engine's job.
"""
from __future__ import annotations

import logging
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Callable

from ..schema import utcnow


class CollectorStatus(str, Enum):
    STOPPED = "stopped"
    RUNNING = "running"
    DEGRADED = "degraded"        # running, but with partial visibility
    UNAVAILABLE = "unavailable"  # interface not present on this host


@dataclass
class RawObservation:
    kind: str                       # e.g. "proc.exec", "inotify", "sock.new", "usb.add"
    data: dict[str, Any]
    observed_at: datetime = field(default_factory=utcnow)
    collector: str = ""
    abandon_claim: Callable[[], None] | None = field(default=None, repr=False, compare=False)


@dataclass
class CollectorHealth:
    name: str
    status: CollectorStatus = CollectorStatus.STOPPED
    detail: str = ""
    observations: int = 0
    errors: int = 0
    polls: int = 0
    last_poll: datetime | None = None
    last_error: str | None = None
    warnings: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status.value,
            "detail": self.detail,
            "observations": self.observations,
            "errors": self.errors,
            "polls": self.polls,
            "last_poll": self.last_poll.isoformat() if self.last_poll else None,
            "last_error": self.last_error,
            "warnings": list(self.warnings[-10:]),
        }


class Collector(ABC):
    name: str = "collector"

    def __init__(self) -> None:
        self.health = CollectorHealth(self.name)
        self.delivery_acknowledgements = False
        self.log = logging.getLogger(f"sentinel.collector.{self.name}")

    @abstractmethod
    def availability(self) -> tuple[bool, str]:
        """Return (available, human-readable reason)."""

    def start(self) -> None:
        ok, reason = self.availability()
        self.health.status = CollectorStatus.RUNNING if ok else CollectorStatus.UNAVAILABLE
        self.health.detail = reason
        if ok:
            self._start()

    def _start(self) -> None:  # pragma: no cover - optional hook
        pass

    def stop(self) -> None:
        if self.health.status != CollectorStatus.UNAVAILABLE:
            self.health.status = CollectorStatus.STOPPED
        self._stop()

    def _stop(self) -> None:  # pragma: no cover - optional hook
        pass

    def poll(self) -> list[RawObservation]:
        if self.health.status not in (CollectorStatus.RUNNING, CollectorStatus.DEGRADED):
            return []
        self.health.polls += 1
        self.health.last_poll = utcnow()
        try:
            obs = self._poll()
        except Exception as exc:
            self.health.errors += 1
            self.health.last_error = f"{type(exc).__name__}: {exc}"
            self.log.exception("poll failed")
            return []
        for o in obs:
            o.collector = self.name
        self.health.observations += len(obs)
        return obs

    @abstractmethod
    def _poll(self) -> list[RawObservation]:
        ...

    def warn(self, msg: str) -> None:
        if msg not in self.health.warnings:
            self.health.warnings.append(msg)
            self.log.warning(msg)
        if self.health.status == CollectorStatus.RUNNING:
            self.health.status = CollectorStatus.DEGRADED
