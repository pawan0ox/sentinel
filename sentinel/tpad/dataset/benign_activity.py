"""Standalone benign activity generator for TPAD collection.

This utility runs independently of Sentinel. It creates bounded, ordinary
file/process/loopback-network activity so the existing Sentinel collectors
can observe it through the normal USEF pipeline. It does not import or start
the Sentinel runtime and does not write into a Sentinel dataset directory.
"""
from __future__ import annotations

import argparse
import http.client
import json
import random
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


DEFAULT_WORKSPACE = "~/sentinel-tpad-lab/benign-generator"
DEFAULT_LOG_DIR = "~/sentinel-data/tpad-generator-logs"
MAX_OWNED_FILES = 20
PROFILE_INTERVALS = {
    # Higher cadence is for a short visibility check, not representative training.
    "validation": (8.0, 16.0),
    # Lower cadence is intended for longer mixed natural/generated collection.
    "background": (60.0, 180.0),
}


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _safe_workspace(path: str | Path) -> Path:
    workspace = Path(path).expanduser().resolve()
    home = Path.home().resolve()
    if workspace in (Path("/"), home) or len(workspace.parts) < 3:
        raise ValueError("workspace must be a dedicated subdirectory, not / or the home directory")
    return workspace


class BenignActivityGenerator:
    """Generate harmless, bounded host activity in a dedicated workspace."""

    def __init__(
        self,
        workspace: str | Path = DEFAULT_WORKSPACE,
        log_dir: str | Path = DEFAULT_LOG_DIR,
        *,
        profile: str = "validation",
        external_https: bool = False,
        seed: int | None = None,
    ) -> None:
        if profile not in PROFILE_INTERVALS:
            raise ValueError(f"profile must be one of: {', '.join(PROFILE_INTERVALS)}")
        self.workspace = _safe_workspace(workspace)
        self.log_dir = Path(log_dir).expanduser().resolve()
        if (self.log_dir == self.workspace
                or self.log_dir.is_relative_to(self.workspace)
                or self.workspace.is_relative_to(self.log_dir)):
            raise ValueError("log_dir and workspace must be separate directories")
        self.profile = profile
        self.external_https = external_https
        self.rng = random.Random(seed)
        self.run_id = uuid.uuid4().hex[:10]
        self.prefix = f"tpad-benign-{self.run_id}"
        self._owned_files: set[Path] = set()
        self._stop = threading.Event()
        self._log_path = self.log_dir / f"{_utc_now().replace(':', '').replace('-', '')}-{self.run_id}.jsonl"
        self._log_handle = None
        self.counts: dict[str, int] = {}

    def _log(self, action: str, **details: Any) -> None:
        self.counts[action] = self.counts.get(action, 0) + 1
        if self._log_handle is not None:
            record = {"timestamp": _utc_now(), "run_id": self.run_id, "action": action, **details}
            self._log_handle.write(json.dumps(record, ensure_ascii=False, sort_keys=True) + "\n")
            self._log_handle.flush()

    def _file_create(self) -> None:
        # Tests and callers may invoke an individual operation without run().
        self.workspace.mkdir(parents=True, exist_ok=True)
        if len(self._owned_files) >= MAX_OWNED_FILES:
            self._file_modify()
            return
        path = self.workspace / f"{self.prefix}-{uuid.uuid4().hex[:8]}.txt"
        payload = f"Benign TPAD lab document created at {_utc_now()}\n"
        with path.open("x", encoding="utf-8") as handle:
            handle.write(payload)
        self._owned_files.add(path)
        self._log("file_created", path=str(path))

    def _file_modify(self) -> None:
        if not self._owned_files:
            self._file_create()
            return
        path = self.rng.choice(sorted(self._owned_files))
        with path.open("a", encoding="utf-8") as handle:
            handle.write(f"Routine update at {_utc_now()}\n")
        self._log("file_modified", path=str(path))

    def _file_rename(self) -> None:
        if not self._owned_files:
            self._file_create()
            return
        old_path = self.rng.choice(sorted(self._owned_files))
        new_path = old_path.with_name(old_path.stem + "-renamed.txt")
        if new_path.exists():
            new_path = old_path.with_name(old_path.stem + "-" + uuid.uuid4().hex[:4] + ".txt")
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

    def _process_lifecycle(self) -> None:
        # Keep the child alive long enough for Sentinel's procfs poller to see it.
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(2.0)"],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            child.wait(timeout=5.0)
        except subprocess.TimeoutExpired:
            child.terminate()
            child.wait(timeout=2.0)
        self._log("process_lifecycle", child_pid=child.pid, returncode=child.returncode)

    def _loopback_network(self) -> None:
        # Keep listening and established sockets open across multiple 0.5s polls.
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
            server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            server.bind(("127.0.0.1", 0))
            server.listen(1)
            server.settimeout(4.0)
            port = server.getsockname()[1]
            with socket.create_connection(("127.0.0.1", port), timeout=4.0) as client:
                connection, _ = server.accept()
                with connection:
                    client.sendall(b"sentinel benign loopback health check\n")
                    connection.recv(128)
                    time.sleep(2.0)
        self._log("loopback_network", host="127.0.0.1", port=port)

    def _external_https_request(self) -> None:
        # Opt-in only: one small HEAD request to the reserved example.com domain.
        connection = http.client.HTTPSConnection(
            "example.com", timeout=8.0, context=ssl.create_default_context()
        )
        try:
            connection.request("HEAD", "/", headers={"User-Agent": "Sentinel-TPAD-Benign-Generator/1.0"})
            response = connection.getresponse()
            response.read(256)
            time.sleep(1.5)
            self._log("external_https", host="example.com", status=response.status)
        finally:
            connection.close()

    def _validation_warmup(self) -> None:
        # One bounded sweep ensures the short validation capture exercises each
        # supported category. It is deliberately not used by the background profile.
        for operation in (self._file_create, self._file_modify, self._file_rename, self._file_delete):
            operation()
            time.sleep(0.7)
        self._process_lifecycle()
        self._loopback_network()
        if self.external_https:
            try:
                self._external_https_request()
            except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                self._log("external_https_failed", error=f"{type(exc).__name__}: {exc}")

    def _one_background_activity(self) -> None:
        operation = self.rng.choices(
            ("create", "modify", "rename", "delete", "process", "network"),
            weights=(18, 20, 14, 12, 18, 18),
            k=1,
        )[0]
        actions = {
            "create": self._file_create,
            "modify": self._file_modify,
            "rename": self._file_rename,
            "delete": self._file_delete,
            "process": self._process_lifecycle,
            "network": self._loopback_network,
        }
        actions[operation]()

    def run(self, duration_seconds: float) -> dict[str, Any]:
        if duration_seconds <= 0:
            raise ValueError("duration_seconds must be greater than zero")
        self.workspace.mkdir(parents=True, exist_ok=True)
        self.log_dir.mkdir(parents=True, exist_ok=True)
        with self._log_path.open("x", encoding="utf-8") as log_handle:
            self._log_handle = log_handle
            started = _utc_now()
            self._log(
                "session_started",
                profile=self.profile,
                duration_seconds=duration_seconds,
                workspace=str(self.workspace),
                external_https=self.external_https,
            )
            deadline = time.monotonic() + duration_seconds
            next_external_at = (
                time.monotonic() + self.rng.uniform(300.0, 900.0)
                if self.external_https and self.profile == "background" else None
            )
            try:
                if self.profile == "validation":
                    self._validation_warmup()
                low, high = PROFILE_INTERVALS[self.profile]
                while not self._stop.is_set():
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        self._one_background_activity()
                    except (OSError, subprocess.SubprocessError, socket.timeout) as exc:
                        self._log("activity_failed", error=f"{type(exc).__name__}: {exc}")
                    if next_external_at is not None and time.monotonic() >= next_external_at:
                        try:
                            self._external_https_request()
                        except (OSError, http.client.HTTPException, ssl.SSLError) as exc:
                            self._log("external_https_failed", error=f"{type(exc).__name__}: {exc}")
                        next_external_at = time.monotonic() + self.rng.uniform(300.0, 900.0)
                    remaining = deadline - time.monotonic()
                    if remaining > 0:
                        self._stop.wait(min(self.rng.uniform(low, high), remaining))
                ended = _utc_now()
                summary = {
                    "run_id": self.run_id,
                    "profile": self.profile,
                    "started_at": started,
                    "ended_at": ended,
                    "duration_seconds": duration_seconds,
                    "workspace": str(self.workspace),
                    "log_path": str(self._log_path),
                    "counts": dict(self.counts),
                }
                self._log("session_finished", counts=dict(self.counts))
                return summary
            finally:
                # Remove only files created by this run; never touch pre-existing files.
                for owned_path in list(self._owned_files):
                    try:
                        owned_path.unlink(missing_ok=True)
                        self._log("file_cleanup", path=str(owned_path))
                    except OSError as exc:
                        self._log("file_cleanup_failed", path=str(owned_path), error=str(exc))
                self._log_handle = None

    def stop(self) -> None:
        self._stop.set()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Generate harmless Linux activity independently of Sentinel."
    )
    parser.add_argument("--duration-seconds", type=float, default=900.0)
    parser.add_argument("--profile", choices=tuple(PROFILE_INTERVALS), default="validation")
    parser.add_argument("--workspace", default=DEFAULT_WORKSPACE)
    parser.add_argument("--log-dir", default=DEFAULT_LOG_DIR)
    parser.add_argument("--external-https", action="store_true",
                        help="also make low-rate HTTPS HEAD requests to https://example.com/")
    parser.add_argument("--seed", type=int, default=None, help="optional random seed for repeatable action selection")
    args = parser.parse_args(argv)

    generator = BenignActivityGenerator(
        workspace=args.workspace,
        log_dir=args.log_dir,
        profile=args.profile,
        external_https=args.external_https,
        seed=args.seed,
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
