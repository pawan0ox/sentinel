"""Local-only, bounded ingress for synthetic SecurityEvent integration tests.

Synthetic events are validated with the canonical schema, marked with
server-controlled synthetic provenance metadata, and published through USEF.
"""
from __future__ import annotations

import json
import logging
import os
import socket
import socketserver
import struct
import threading
from pathlib import Path
from typing import Any, Callable

from .schema import SecurityEvent

log = logging.getLogger("sentinel.synthetic_ingress")

PROFILE_CATEGORIES = {
    "validation": "acceptable", "background": "acceptable",
    "low_suspicion": "low_suspicion", "medium_suspicion": "medium_suspicion",
    "high_suspicion": "high_suspicion",
}
SCENARIO_IDS = {
    "validation": {"acceptable.file_lifecycle", "acceptable.process_lifecycle", "acceptable.loopback_check"},
    "background": {"acceptable.routine_file_update", "acceptable.short_process",
                   "acceptable.loopback_health_check"},
    "low_suspicion": {"low.unusual_file_churn", "low.repeated_lab_file_reads", "low.short_process_burst"},
    "medium_suspicion": {"medium.rapid_workspace_sweep", "medium.nested_process_sequence",
                         "medium.loopback_connection_burst"},
    "high_suspicion": {"high.inert_persistence_artifact", "high.sensitive_decoy_access_burst",
                       "high.process_fanout"},
}


class SyntheticIngressServer:
    """A same-user Unix socket that admits marked events into the live USEF."""

    def __init__(
        self,
        socket_path: str | Path,
        publish: Callable[[SecurityEvent], bool],
        *,
        max_event_bytes: int = 65_536,
    ) -> None:
        self.path = Path(socket_path).expanduser()
        self.publish = publish
        self.max_event_bytes = max_event_bytes
        self._server: socketserver.UnixStreamServer | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()
        self.stats = {"accepted": 0, "rejected": 0, "publish_failed": 0}

    def start(self) -> None:
        with self._lock:
            if self._server is not None:
                raise RuntimeError("synthetic ingress is already started")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if len(str(self.path).encode()) >= 104:
                raise ValueError("Unix socket path is too long")
            if self.path.exists():
                if not self.path.is_socket():
                    raise FileExistsError(f"refusing to replace non-socket path: {self.path}")
                probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    probe.settimeout(0.2)
                    probe.connect(str(self.path))
                except OSError:
                    self.path.unlink(missing_ok=True)
                else:
                    raise RuntimeError(f"synthetic ingress socket is already active: {self.path}")
                finally:
                    probe.close()

            owner = self

            class Handler(socketserver.StreamRequestHandler):
                def handle(self) -> None:
                    self.request.settimeout(2.0)
                    raw = self.rfile.readline(owner.max_event_bytes + 1)
                    if not raw or len(raw) > owner.max_event_bytes or not raw.endswith(b"\n"):
                        owner._reject(self, "invalid_or_oversized_frame")
                        return
                    try:
                        envelope = json.loads(raw)
                        if not isinstance(envelope, dict) or set(envelope) != {"event", "provenance"}:
                            raise ValueError("expected event and provenance envelope")
                        event_data = envelope["event"]
                        provenance = envelope["provenance"]
                        if not isinstance(event_data, dict) or not isinstance(provenance, dict):
                            raise ValueError("event and provenance must be objects")
                        required = ("run_id", "profile", "risk_category", "scenario_id")
                        if any(not isinstance(provenance.get(k), str) or not provenance[k] for k in required):
                            raise ValueError("synthetic provenance is incomplete")
                        if len(provenance["run_id"]) > 64:
                            raise ValueError("synthetic run_id is too long")
                        profile = provenance["profile"]
                        if profile not in PROFILE_CATEGORIES or provenance["risk_category"] != PROFILE_CATEGORIES[profile]:
                            raise ValueError("synthetic profile and risk_category do not match")
                        if provenance["scenario_id"] not in SCENARIO_IDS[profile]:
                            raise ValueError("scenario_id is not declared for the selected profile")
                        metadata = dict(event_data.get("metadata") or {})
                        metadata["synthetic"] = True
                        metadata["synthetic_provenance"] = {
                            key: provenance[key] for key in required
                        }
                        metadata["synthetic_provenance"]["label_source"] = "synthetic_scenario_design"
                        event_data = dict(event_data)
                        # Linux SO_PEERCRED binds the claimed process identity to the local socket peer.
                        credentials = self.request.getsockopt(
                            socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
                        )
                        peer_pid, peer_uid, _peer_gid = struct.unpack("3i", credentials)
                        if event_data.get("pid") != peer_pid or event_data.get("uid") != peer_uid:
                            raise ValueError("event pid/uid must match the Unix socket peer credentials")
                        stat = Path(f"/proc/{peer_pid}/stat").read_text(encoding="utf-8")
                        peer_starttime = int(stat[stat.rfind(")") + 2:].split()[19])
                        if metadata.get("starttime") != peer_starttime:
                            raise ValueError("event starttime does not match the Unix socket peer")
                        event_data.pop("event_id", None)
                        event_data["source"] = "synthetic_ingress"
                        event_data["metadata"] = metadata
                        event = SecurityEvent.model_validate(event_data)
                    except Exception as exc:
                        owner._reject(self, f"{type(exc).__name__}: {exc}")
                        return
                    try:
                        admitted = owner.publish(event)
                    except Exception as exc:
                        with owner._lock:
                            owner.stats["publish_failed"] += 1
                        self._reply({"accepted": False, "error": f"publish_failed: {type(exc).__name__}"})
                        return
                    if not admitted:
                        with owner._lock:
                            owner.stats["publish_failed"] += 1
                        self._reply({"accepted": False, "error": "usef_rejected"})
                        return
                    with owner._lock:
                        owner.stats["accepted"] += 1
                    self._reply({"accepted": True, "event_id": event.event_id})

                def _reply(self, value: dict[str, Any]) -> None:
                    self.wfile.write(json.dumps(value, separators=(",", ":")).encode() + b"\n")
                    self.wfile.flush()

            class Server(socketserver.UnixStreamServer):
                allow_reuse_address = False
                daemon_threads = True
                block_on_close = False

            server = Server(str(self.path), Handler)
            os.chmod(self.path, 0o600)
            self._server = server
            self._thread = threading.Thread(
                target=server.serve_forever, name="sentinel-synthetic-ingress", daemon=True
            )
            self._thread.start()
            log.info("synthetic ingress listening on %s", self.path)

    def _reject(self, handler: socketserver.StreamRequestHandler, reason: str) -> None:
        with self._lock:
            self.stats["rejected"] += 1
        try:
            handler.wfile.write(json.dumps({"accepted": False, "error": reason}).encode() + b"\n")
            handler.wfile.flush()
        except OSError:
            pass

    def stop(self) -> None:
        with self._lock:
            server, thread = self._server, self._thread
            self._server = None
            self._thread = None
        if server is not None:
            server.shutdown()
            server.server_close()
        if thread is not None:
            thread.join(timeout=2.0)
        try:
            if self.path.is_socket():
                self.path.unlink()
        except OSError:
            log.exception("could not remove synthetic ingress socket %s", self.path)

    def diagnostics(self) -> dict[str, Any]:
        with self._lock:
            return {**self.stats, "enabled": self._server is not None, "socket_path": str(self.path)}
