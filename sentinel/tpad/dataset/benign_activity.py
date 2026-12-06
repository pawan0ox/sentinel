"""Standalone labelled Linux workload generator for TPAD collection.

OS activity remains independently observable through Sentinel collectors.
Optional synthetic integration events are sent over the local ingress socket
and processed through the live USEF pipeline.
"""
from __future__ import annotations

import argparse
import http.client
import json
import os
import random
import socket
import signal
import ssl
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable


DEFAULT_WORKSPACE = "~/sentinel-tpad-lab/benign-generator"
DEFAULT_LOG_DIR = "~/sentinel-data/tpad-generator-logs"
MAX_OWNED_FILES = 20
PROFILE_INTERVALS = {
    "validation": (8.0, 16.0),
    "background": (60.0, 180.0),
    "low_suspicion": (60.0, 120.0),
    "medium_suspicion": (90.0, 150.0),
    "high_suspicion": (120.0, 180.0),
}
PROFILE_LABELS = {
    "validation": ("acceptable", "benign_candidate_pending_review"),
    "background": ("acceptable", "benign_candidate_pending_review"),
    "low_suspicion": ("low_suspicion", "evaluation_only"),
    "medium_suspicion": ("medium_suspicion", "evaluation_only"),
    "high_suspicion": ("high_suspicion", "evaluation_only"),
}
SCENARIOS: dict[str, tuple[str, ...]] = {
    "validation": ("acceptable.file_lifecycle", "acceptable.process_lifecycle", "acceptable.loopback_check"),
    "background": (
        "acceptable.routine_file_update", "acceptable.short_process", "acceptable.loopback_health_check",
    ),
    "low_suspicion": (
        "low.unusual_file_churn", "low.repeated_lab_file_reads", "low.short_process_burst",
    ),
    "medium_suspicion": (
        "medium.rapid_workspace_sweep", "medium.nested_process_sequence", "medium.loopback_connection_burst",
    ),
    "high_suspicion": (
        "high.inert_persistence_artifact", "high.sensitive_decoy_access_burst", "high.process_fanout",
    ),
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _monotonic_utc(started_at: datetime, started_monotonic: float, ended_monotonic: float) -> datetime:
    """Derive an end timestamp from monotonic elapsed time, immune to wall-clock jumps."""
    elapsed = ended_monotonic - started_monotonic
    if elapsed < 0:
        raise ValueError("monotonic clock moved backwards")
    return started_at + timedelta(seconds=elapsed)


def _safe_workspace(path: str | Path) -> Path:
    workspace = Path(path).expanduser().resolve()
    home = Path.home().resolve()
    if workspace in (Path("/"), home) or len(workspace.parts) < 3:
        raise ValueError("workspace must be a dedicated subdirectory, not / or the home directory")
    return workspace


class BenignActivityGenerator:
    """Generate reproducible, harmless activity in a dedicated workspace."""

    def __init__(
        self,
        workspace: str | Path = DEFAULT_WORKSPACE,
        log_dir: str | Path = DEFAULT_LOG_DIR,
        *,
        profile: str = "validation",
        external_https: bool = False,
        seed: int = 20261205,
        sentinel_dataset_dir: str | Path | None = None,
        synthetic_socket: str | Path | None = None,
    ) -> None:
        if profile not in PROFILE_INTERVALS:
            raise ValueError(f"profile must be one of: {', '.join(PROFILE_INTERVALS)}")
        self.workspace = _safe_workspace(workspace)
        self.log_dir = Path(log_dir).expanduser().resolve()
        if (self.log_dir == self.workspace or self.log_dir.is_relative_to(self.workspace)
                or self.workspace.is_relative_to(self.log_dir)):
            raise ValueError("log_dir and workspace must be separate directories")
        self.sentinel_dataset_dir = (
            Path(sentinel_dataset_dir).expanduser().resolve()
            if sentinel_dataset_dir is not None else None
        )
        if self.sentinel_dataset_dir is not None:
            if (self.sentinel_dataset_dir == self.workspace
                    or self.sentinel_dataset_dir.is_relative_to(self.workspace)
                    or self.workspace.is_relative_to(self.sentinel_dataset_dir)):
                raise ValueError("Sentinel dataset directory and workspace must be separate")
        self.synthetic_socket = Path(synthetic_socket).expanduser() if synthetic_socket else None
        self._synthetic_identity_sent = False
        self.synthetic_events_sent = 0
        self.synthetic_events_failed = 0
        self.profile = profile
        self.risk_category, self.training_partition = PROFILE_LABELS[profile]
        self.external_https = bool(external_https and self.risk_category == "acceptable")
        self.seed = seed
        self.rng = random.Random(seed)
        self.run_id = uuid.uuid4().hex[:10]
        self.prefix = f"tpad-lab-{self.run_id}"
        self._owned_files: set[Path] = set()
        self._stop = threading.Event()
        stamp = _utc_now().replace(":", "").replace("-", "")
        self._log_path = self.log_dir / f"{stamp}-{self.run_id}.jsonl"
        self._manifest_path = self.log_dir / f"{stamp}-{self.run_id}.manifest.json"
        self._log_handle = None
        self._current_scenario: str | None = None
        self.counts: dict[str, int] = {}
        self._scenario_runs: list[dict[str, Any]] = []

    def _log(self, action: str, **details: Any) -> None:
        self.counts[action] = self.counts.get(action, 0) + 1
        self._emit_synthetic_action(action, details)
        if self._log_handle is not None:
            record = {
                "timestamp": _utc_now(), "run_id": self.run_id,
                "risk_category": self.risk_category, "profile": self.profile,
                "scenario_id": self._current_scenario, "action": action, **details,
            }
            self._log_handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            self._log_handle.flush()

    @staticmethod
    def _proc_identity(pid: int) -> tuple[int, int] | None:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="utf-8")
            fields = raw[raw.rfind(")") + 2:].split()
            return int(fields[1]), int(fields[19])  # ppid, starttime (clock ticks)
        except (OSError, ValueError, IndexError):
            return None

    def _send_synthetic_event(self, event_type: str, target: str | None = None,
                              **metadata: Any) -> bool:
        if self.synthetic_socket is None or self._current_scenario is None:
            return False
        identity = self._proc_identity(os.getpid())
        if identity is None:
            self.synthetic_events_failed += 1
            self._log_ingress_failure("process_identity_unavailable")
            return False
        ppid, starttime = identity
        parent = self._proc_identity(ppid) if ppid > 0 else None
        try:
            exe = os.readlink("/proc/self/exe")
        except OSError:
            exe = sys.executable
        try:
            cmdline = [part for part in Path("/proc/self/cmdline").read_bytes().decode(errors="replace").split("\0") if part]
        except OSError:
            cmdline = [sys.executable]
        event = {
            "event_type": event_type, "timestamp": _utc_now(),
            "pid": os.getpid(), "ppid": ppid or None, "uid": os.getuid(),
            "process_name": Path(exe).name, "source": "generator",
            "target": target,
            "metadata": {
                "identity": "exact", "identity_attribution": "exact",
                "attribution": "identity_verified", "starttime": starttime,
                "parent_starttime": parent[1] if parent else None,
                "exe": exe, "cmdline": cmdline, **metadata,
            },
        }
        envelope = {
            "event": event,
            "provenance": {
                "run_id": self.run_id, "profile": self.profile,
                "risk_category": self.risk_category, "scenario_id": self._current_scenario,
            },
        }
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(2.0)
                client.connect(str(self.synthetic_socket))
                client.sendall(json.dumps(envelope, separators=(",", ":")).encode() + b"\n")
                response = json.loads(client.makefile("rb").readline(4096))
            if not response.get("accepted"):
                raise RuntimeError(response.get("error", "synthetic ingress rejected event"))
        except (OSError, ValueError, RuntimeError) as exc:
            self.synthetic_events_failed += 1
            self._log_ingress_failure(f"{type(exc).__name__}: {exc}")
            return False
        self.synthetic_events_sent += 1
        return True

    def _log_ingress_failure(self, reason: str) -> None:
        if self._log_handle is not None:
            record = {
                "timestamp": _utc_now(), "run_id": self.run_id,
                "risk_category": self.risk_category, "profile": self.profile,
                "scenario_id": self._current_scenario,
                "action": "synthetic_ingress_failed", "reason": reason,
            }
            self._log_handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            self._log_handle.flush()

    def _emit_synthetic_action(self, action: str, details: dict[str, Any]) -> None:
        if self.synthetic_socket is None:
            return
        if not self._synthetic_identity_sent:
            if self._send_synthetic_event("process.observed"):
                self._synthetic_identity_sent = True
        file_events = {
            "file_created": "file.created", "file_modified": "file.modified",
            "file_read": "file.accessed", "file_deleted": "file.deleted",
            "file_renamed": "file.renamed",
        }
        if action in file_events:
            self._send_synthetic_event(
                file_events[action], details.get("path"),
                old_path=details.get("old_path"),
            )
        elif action == "loopback_network":
            host = details.get("host", "127.0.0.1")
            port = details.get("port")
            if port is not None:
                self._send_synthetic_event(
                    "network.connection", f"{host}:{port}", proto="tcp",
                    direction="outbound", remote_scope="loopback",
                    attribution="identity_verified", remote_address=host,
                    remote_port=port, state="ESTABLISHED",
                )

    def _owned_path(self, suffix: str = ".txt") -> Path:
        if len(self._owned_files) >= MAX_OWNED_FILES:
            raise RuntimeError("generator-owned file limit reached")
        path = self.workspace / f"{self.prefix}-{uuid.uuid4().hex[:8]}{suffix}"
        if path.parent != self.workspace:
            raise RuntimeError("generated path escaped the dedicated workspace")
        return path

    def _file_create(self, *, content: str | None = None, suffix: str = ".txt") -> Path:
        self.workspace.mkdir(parents=True, exist_ok=True)
        if len(self._owned_files) >= MAX_OWNED_FILES:
            # Recycle only one file owned by this run to keep the workspace bounded.
            self._file_delete()
        path = self._owned_path(suffix)
        with path.open("x", encoding="utf-8") as handle:
            handle.write(content or f"Routine TPAD lab document created at {_utc_now()}\n")
        self._owned_files.add(path)
        self._log("file_created", path=str(path))
        return path

    def _file_modify(self) -> Path:
        if not self._owned_files:
            return self._file_create()
        path = self.rng.choice(sorted(self._owned_files))
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"Routine update at {_utc_now()}\n")
        self._log("file_modified", path=str(path))
        return path

    def _file_read(self, path: Path) -> None:
        if path not in self._owned_files or path.parent != self.workspace:
            raise ValueError("reads are restricted to files owned by this generator")
        with path.open("r", encoding="utf-8") as handle:
            handle.read()
        self._log("file_read", path=str(path))

    def _file_rename(self) -> None:
        if not self._owned_files:
            self._file_create()
            return
        old_path = self.rng.choice(sorted(self._owned_files))
        new_path = old_path.with_name(old_path.stem + "-renamed" + old_path.suffix)
        if new_path.exists():
            new_path = old_path.with_name(old_path.stem + "-" + uuid.uuid4().hex[:4] + old_path.suffix)
        old_path.rename(new_path)
        self._owned_files.remove(old_path)
        self._owned_files.add(new_path)
        self._log("file_renamed", old_path=str(old_path), path=str(new_path))

    def _file_delete(self) -> None:
        if not self._owned_files:
            self._file_create()
            return
        path = self.rng.choice(sorted(self._owned_files))
        path.unlink(missing_ok=True)
        self._owned_files.discard(path)
        self._log("file_deleted", path=str(path))

    def _process_lifecycle(self, *, sleep_seconds: float = 2.0) -> int:
        child = subprocess.Popen(
            [sys.executable, "-c", f"import time; time.sleep({sleep_seconds!r})"],
            cwd=str(self.workspace), stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            child.wait(timeout=max(5.0, sleep_seconds + 2.0))
        except subprocess.TimeoutExpired:
            child.terminate()
            child.wait(timeout=2.0)
        self._log("process_lifecycle", child_pid=child.pid, returncode=child.returncode)
        return child.pid

    def _process_fanout(self, count: int = 4) -> None:
        children = [
            subprocess.Popen(
                [sys.executable, "-c", "import time; time.sleep(2.0)"],
                cwd=str(self.workspace), stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            for _ in range(count)
        ]
        pids = [child.pid for child in children]
        for child in children:
            try:
                child.wait(timeout=5.0)
            except subprocess.TimeoutExpired:
                child.terminate()
                child.wait(timeout=2.0)
        self._log("process_fanout", child_pids=pids, count=count)

    def _process_chain(self) -> None:
        code = (
            "import subprocess,sys,time; "
            "p=subprocess.Popen([sys.executable,'-c','import time; time.sleep(1.5)']); "
            "time.sleep(2.0); p.wait()"
        )
        child = subprocess.Popen(
            [sys.executable, "-c", code], cwd=str(self.workspace),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            child.wait(timeout=6.0)
        except subprocess.TimeoutExpired:
            child.terminate()
            child.wait(timeout=2.0)
        self._log("nested_process_sequence", parent_pid=child.pid, returncode=child.returncode)

    def _loopback_network(self, *, hold_seconds: float = 2.0) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(4.0)
            port = server.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=4.0) as client:
                connection, _ = server.accept()
                with connection:
                    client.sendall(b"sentinel isolated lab health check\n")
                    connection.recv(128)
                    time.sleep(hold_seconds)
        self._log("loopback_network", host="127.0.0.1", port=port)

    def _loopback_burst(self, count: int = 4) -> None:
        ports = []
        for _ in range(count):
            self._loopback_network(hold_seconds=0.7)
            # _loopback_network logs the selected port; retain the action count.
        self._log("loopback_burst_complete", count=count)

    def _external_https_request(self) -> None:
        connection = http.client.HTTPSConnection(
            "example.com", timeout=8.0, context=ssl.create_default_context()
        )
        try:
            connection.request("HEAD", "/", headers={"User-Agent": "Sentinel-TPAD-Lab-Generator/1.0"})
            response = connection.getresponse()
            response.read(256)
            self._log("external_https", host="example.com", status=response.status)
        finally:
            connection.close()

    def _run_scenario(self, scenario_id: str, operation: Callable[[], None]) -> None:
        self._current_scenario = scenario_id
        started = _utc_now()
        self._log("scenario_started", scenario_id=scenario_id)
        status = "completed"
        error = None
        try:
            operation()
        except (OSError, subprocess.SubprocessError, socket.timeout, RuntimeError) as exc:
            status = "failed"
            error = f"{type(exc).__name__}: {exc}"
            self._log("scenario_failed", scenario_id=scenario_id, error=error)
        ended = _utc_now()
        self._scenario_runs.append({
            "scenario_id": scenario_id, "status": status,
            "started_at": started, "ended_at": ended, "error": error,
        })
        self._log("scenario_finished", scenario_id=scenario_id, status=status)
        self._current_scenario = None

    def _scenario_operation(self, scenario_id: str) -> Callable[[], None]:
        # Scenario IDs map one-to-one to operations so labels describe what ran.
        operations: dict[str, Callable[[], None]] = {
            "acceptable.routine_file_update": lambda: (self._file_create(), self._file_modify()),
            "acceptable.short_process": self._process_lifecycle,
            "acceptable.loopback_health_check": self._loopback_network,
            "low.unusual_file_churn": self._low_file_churn,
            "low.repeated_lab_file_reads": self._low_repeated_reads,
            "low.short_process_burst": self._low_process_burst,
            "medium.rapid_workspace_sweep": self._medium_workspace_sweep,
            "medium.nested_process_sequence": self._process_chain,
            "medium.loopback_connection_burst": lambda: self._loopback_burst(count=4),
            "high.inert_persistence_artifact": self._high_inert_persistence,
            "high.sensitive_decoy_access_burst": self._high_decoy_access_burst,
            "high.process_fanout": lambda: self._process_fanout(count=5),
        }
        if scenario_id == "acceptable.file_lifecycle":
            return lambda: (self._file_create(), self._file_modify(), self._file_rename(), self._file_delete())
        if scenario_id == "acceptable.process_lifecycle":
            return self._process_lifecycle
        if scenario_id == "acceptable.loopback_check":
            return self._loopback_network
        try:
            return operations[scenario_id]
        except KeyError as exc:
            raise ValueError(f"unknown scenario ID: {scenario_id}") from exc

    def _low_file_churn(self) -> None:
        for _ in range(4):
            self._file_create()
            self._file_modify()

    def _low_repeated_reads(self) -> None:
        path = self._file_create(content="Synthetic decoy document; no credentials.\\n")
        for _ in range(8):
            self._file_read(path)
            time.sleep(0.15)

    def _low_process_burst(self) -> None:
        for _ in range(3):
            self._process_lifecycle(sleep_seconds=1.2)

    def _medium_workspace_sweep(self) -> None:
        for _ in range(6):
            self._file_create(content="Synthetic lab decoy only.\\n")
        for path in sorted(self._owned_files):
            self._file_read(path)

    def _high_inert_persistence(self) -> None:
        # An inert artifact with a service-like name, stored only in the lab.
        self._file_create(
            suffix=".service.txt",
            content=(
                "# SIMULATION ONLY - not an installable service\\n"
                "[Unit]\\nDescription=Inert TPAD persistence simulation\\n"
                "# Deliberately contains no ExecStart or installation instructions\\n"
            ),
        )

    def _high_decoy_access_burst(self) -> None:
        path = self._file_create(
            suffix=".decoy.txt",
            content="SYNTHETIC DECOY DATA - no secrets or credentials.\\n",
        )
        for _ in range(20):
            self._file_read(path)
            time.sleep(0.05)

    def _write_json_atomic(self, path: Path, payload: dict[str, Any]) -> None:
        temp = path.with_suffix(path.suffix + ".tmp")
        with temp.open("x", encoding="utf-8") as handle:
            json.dump(payload, handle, indent=2, ensure_ascii=False, allow_nan=False)
            handle.write("\n")
            handle.flush()
        temp.replace(path)

    def _label_manifest(
        self, started_at: str, planned_ended_at: str,
        ended_at: str | None = None, elapsed_seconds: float | None = None,
    ) -> dict[str, Any]:
        return {
            "schema_version": 1,
            "label_source": "synthetic_scenario_design",
            "run_id": self.run_id,
            "profile": self.profile,
            "risk_category": self.risk_category,
            "training_partition": self.training_partition,
            "training_eligible": False,
            "review_status": "unreviewed",
            "seed": self.seed,
            "scenario_ids": list(SCENARIOS[self.profile]),
            "scenario_runs": list(self._scenario_runs),
            "synthetic_ingress": {
                "enabled": self.synthetic_socket is not None,
                "events_sent": self.synthetic_events_sent,
                "events_failed": self.synthetic_events_failed,
            },
            "started_at": started_at,
            "planned_ended_at": planned_ended_at,
            "ended_at": ended_at,
            "elapsed_seconds": round(elapsed_seconds, 6) if elapsed_seconds is not None else None,
            "timestamp_basis": "monotonic_elapsed_from_utc_start",
            "generator_log": str(self._log_path),
            "workspace": str(self.workspace),
            "retained_artifacts": [str(path) for path in sorted(self._owned_files) if path.exists()],
            "cleanup_policy": "explicit_after_capture",
            "scope": "All generated filesystem artifacts and file reads are restricted to generator-owned files in the dedicated workspace; all generated TCP activity is loopback-only. Artifacts are retained until explicit cleanup after Sentinel capture stops.",
        }

    def run(self, duration_seconds: float) -> dict[str, Any]:
        if duration_seconds <= 0:
            raise ValueError("duration_seconds must be greater than zero")
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        if self.sentinel_dataset_dir is not None:
            if not self.sentinel_dataset_dir.is_dir() or not (self.sentinel_dataset_dir / "events.jsonl").is_file():
                raise ValueError("sentinel_dataset_dir must be an active Sentinel dataset session containing events.jsonl")
            if (self.sentinel_dataset_dir / "manifest.json").exists():
                raise ValueError("sentinel_dataset_dir is already finalized; pass the current active session directory")
            if self.sentinel_dataset_dir == self.workspace or self.sentinel_dataset_dir.is_relative_to(self.workspace):
                raise ValueError("Sentinel dataset directory must be outside the generator workspace")

        started_datetime = datetime.now(timezone.utc)
        started_at = started_datetime.isoformat()
        started_monotonic = time.monotonic()
        planned_end = started_datetime + timedelta(seconds=duration_seconds)
        planned_ended_at = planned_end.isoformat()
        final_ended_at: str | None = None
        elapsed_seconds: float | None = None
        with self._log_path.open("x", encoding="utf-8") as log_handle:
            self._log_handle = log_handle
            self._log("session_started", profile=self.profile, duration_seconds=duration_seconds, seed=self.seed)
            label = self._label_manifest(started_at, planned_ended_at)
            self._write_json_atomic(self._manifest_path, label)
            if self.sentinel_dataset_dir is not None:
                self._write_json_atomic(self.sentinel_dataset_dir / "collection-label.json", label)

            deadline = started_monotonic + duration_seconds
            next_external_at = (
                time.monotonic() + self.rng.uniform(300.0, 900.0)
                if self.external_https and self.profile in ("validation", "background") else None
            )
            scenario_ids = SCENARIOS[self.profile]
            try:
                if self.profile == "validation":
                    warmup = (
                        ("acceptable.file_lifecycle", lambda: (
                            self._file_create(), self._file_modify(), self._file_rename(), self._file_delete()
                        )),
                        ("acceptable.process_lifecycle", self._process_lifecycle),
                        ("acceptable.loopback_check", self._loopback_network),
                    )
                    for scenario_id, operation in warmup:
                        if self._stop.is_set():
                            break
                        self._run_scenario(scenario_id, operation)
                else:
                    # Guarantee coverage of every declared scenario before randomized repetition.
                    for scenario_id in scenario_ids:
                        if self._stop.is_set() or time.monotonic() >= deadline:
                            break
                        self._run_scenario(scenario_id, self._scenario_operation(scenario_id))
                low, high = PROFILE_INTERVALS[self.profile]
                while not self._stop.is_set() and time.monotonic() < deadline:
                    scenario_id = self.rng.choice(scenario_ids)
                    self._run_scenario(scenario_id, self._scenario_operation(scenario_id))
                    if next_external_at is not None and time.monotonic() >= next_external_at:
                        try:
                            self._external_https_request()
                        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                            self._log("external_https_failed", error=f"{type(exc).__name__}: {exc}")
                        next_external_at = time.monotonic() + self.rng.uniform(300.0, 900.0)
                    remaining = deadline - time.monotonic()
                    if remaining > 0:
                        self._stop.wait(min(self.rng.uniform(low, high), remaining))
            finally:
                # Do not delete generated files while Sentinel is recording. inotify
                # reports unlink events without a PID, which can create unattributed
                # SEN-004 incidents. Cleanup is an explicit post-capture operation.
                ended_monotonic = time.monotonic()
                elapsed_seconds = max(0.0, ended_monotonic - started_monotonic)
                ended_at = _monotonic_utc(
                    started_datetime, started_monotonic, ended_monotonic,
                ).isoformat()
                final_ended_at = ended_at
                final_label = self._label_manifest(
                    started_at, planned_ended_at, ended_at, elapsed_seconds,
                )
                self._write_json_atomic(self._manifest_path.with_name(self._manifest_path.stem + ".final.json"), final_label)
                if self.sentinel_dataset_dir is not None:
                    sidecar = self.sentinel_dataset_dir / "collection-label.json"
                    sidecar.unlink(missing_ok=True)
                    self._write_json_atomic(sidecar, final_label)
                self._log("session_finished", counts=dict(self.counts), ended_at=ended_at)
                self._log_handle = None

        return {
            "run_id": self.run_id, "profile": self.profile,
            "risk_category": self.risk_category,
            "training_partition": self.training_partition,
            "seed": self.seed, "started_at": started_at, "ended_at": final_ended_at,
            "elapsed_seconds": round(elapsed_seconds, 6) if elapsed_seconds is not None else None,
            "duration_seconds": duration_seconds, "workspace": str(self.workspace),
            "log_path": str(self._log_path), "manifest_path": str(self._manifest_path),
            "scenario_runs": list(self._scenario_runs), "counts": dict(self.counts),
            "synthetic_events_sent": self.synthetic_events_sent,
            "synthetic_events_failed": self.synthetic_events_failed,
        }

    def stop(self) -> None:
        self._stop.set()


def cleanup_run_artifacts(workspace: str | Path, run_id: str) -> dict[str, Any]:
    """Delete only one run's files; call after the Sentinel capture has stopped."""
    import re

    if not re.fullmatch(r"[0-9a-f]{10}", run_id):
        raise ValueError("run_id must be the 10-character hexadecimal ID printed by the generator")
    root = _safe_workspace(workspace)
    prefix = f"tpad-lab-{run_id}-"
    removed: list[str] = []
    skipped: list[str] = []
    if not root.is_dir():
        raise ValueError(f"workspace does not exist: {root}")
    for path in sorted(root.iterdir()):
        if not path.name.startswith(prefix):
            continue
        if path.is_file() and not path.is_symlink():
            path.unlink()
            removed.append(str(path))
        else:
            skipped.append(str(path))
    return {"run_id": run_id, "workspace": str(root), "removed": removed, "skipped": skipped}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Generate harmless, labelled Linux TPAD lab activity.")
    parser.add_argument("--cleanup-run-id", default=None,
                        help="explicitly remove only this run's files; use after Sentinel capture has stopped")
    parser.add_argument("--duration-seconds", type=float, default=900.0)
    parser.add_argument("--profile", choices=tuple(PROFILE_INTERVALS), default="validation")
    parser.add_argument("--workspace", default=DEFAULT_WORKSPACE)
    parser.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    parser.add_argument("--sentinel-dataset-dir", default=None,
                        help="active Sentinel session directory; receives collection-label.json")
    parser.add_argument("--synthetic-socket", default=None,
                        help="Sentinel local synthetic-ingress Unix socket; injects marked events into live USEF")
    parser.add_argument("--external-https", action="store_true",
                        help="for acceptable profiles only: low-rate HTTPS HEAD to example.com")
    parser.add_argument("--seed", type=int, default=20261205)
    args = parser.parse_args(argv)

    if args.cleanup_run_id is not None:
        print(json.dumps(cleanup_run_artifacts(args.workspace, args.cleanup_run_id), indent=2))
        return 0

    generator = BenignActivityGenerator(
        workspace=args.workspace, log_dir=args.log_dir, profile=args.profile,
        external_https=args.external_https, seed=args.seed,
        sentinel_dataset_dir=args.sentinel_dataset_dir,
        synthetic_socket=args.synthetic_socket,
    )
    signal.signal(signal.SIGINT, lambda *_: generator.stop())
    signal.signal(signal.SIGTERM, lambda *_: generator.stop())
    try:
        summary = generator.run(args.duration_seconds)
    except KeyboardInterrupt:
        generator.stop()
        return 130
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
