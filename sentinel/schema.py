"""Sentinel common event schema.

This is the shared contract carried by the Unified Security Event Fabric and
consumed by the Context, Detection and Storage layers (Component Explanation §3).
Every field is validated; timestamps are always timezone-aware UTC.
"""
from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum, IntEnum
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class EventCategory(str, Enum):
    PROCESS = "process"
    FILE = "file"
    NETWORK = "network"
    PRIVILEGE = "privilege"
    DEVICE = "device"


class EventType(str, Enum):
    # Process
    PROCESS_OBSERVED = "process.observed"  # pre-existing process seen at collector start (baseline)
    PROCESS_CREATED = "process.created"
    PROCESS_EXITED = "process.exited"
    # File
    FILE_CREATED = "file.created"
    FILE_MODIFIED = "file.modified"
    FILE_DELETED = "file.deleted"
    FILE_RENAMED = "file.renamed"
    FILE_ATTRIB = "file.attrib"
    FILE_ACCESSED = "file.accessed"  # open() of an access-watched (sensitive) file
    # Network
    NETWORK_CONNECTION = "network.connection"
    NETWORK_LISTEN = "network.listen"
    # Privilege
    PRIVILEGE_CHANGE = "privilege.change"
    # Device
    USB_CONNECTED = "device.usb.connected"
    USB_DISCONNECTED = "device.usb.disconnected"
    USB_OBSERVED = "device.usb.observed"  # already attached when the collector started (baseline)

    @property
    def category(self) -> EventCategory:
        return EventCategory(self.value.split(".", 1)[0])


class Priority(IntEnum):
    LOW = 0
    NORMAL = 1
    HIGH = 2
    CRITICAL = 3


DEFAULT_PRIORITY: dict[EventType, Priority] = {
    EventType.PROCESS_OBSERVED: Priority.LOW,
    EventType.PROCESS_EXITED: Priority.LOW,
    EventType.FILE_ATTRIB: Priority.LOW,
    EventType.USB_OBSERVED: Priority.LOW,
    EventType.PRIVILEGE_CHANGE: Priority.HIGH,
    EventType.USB_CONNECTED: Priority.HIGH,
}


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class SecurityEvent(BaseModel):
    """A normalized, immutable Sentinel security event."""

    model_config = ConfigDict(frozen=True, extra="forbid")

    event_id: str = Field(default_factory=lambda: uuid.uuid4().hex)
    timestamp: datetime = Field(default_factory=utcnow)
    event_type: EventType
    pid: int | None = Field(default=None, ge=0)
    ppid: int | None = Field(default=None, ge=0)
    uid: int | None = Field(default=None, ge=0)
    process_name: str | None = Field(default=None, max_length=4096)
    source: str = Field(min_length=1, max_length=128, description="Collector that produced the event")
    target: str | None = Field(default=None, max_length=4096, description="Object acted upon (path, address, device)")
    metadata: dict[str, Any] = Field(default_factory=dict)
    priority: Priority | None = None

    @field_validator("timestamp")
    @classmethod
    def _require_tz(cls, v: datetime) -> datetime:
        if v.tzinfo is None or v.utcoffset() is None:
            raise ValueError("timestamp must be timezone-aware")
        return v.astimezone(timezone.utc)

    @model_validator(mode="after")
    def _default_priority(self) -> "SecurityEvent":
        if self.priority is None:
            object.__setattr__(self, "priority", DEFAULT_PRIORITY.get(self.event_type, Priority.NORMAL))
        return self

    @property
    def category(self) -> EventCategory:
        return self.event_type.category

    def to_record(self) -> dict[str, Any]:
        d = self.model_dump(mode="json")
        d["category"] = self.category.value
        return d
