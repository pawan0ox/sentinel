"""Opt-in, bounded USEF recorder for offline TPAD training datasets.

This component never trains a model and does not modify Sentinel's operational
event storage. The dataset may contain sensitive endpoint telemetry.
"""
from __future__ import annotations

import json
import os
import queue
import threading
from datetime import datetime, timezone
from pathlib import Path

from ...fabric import EventFabric, STAGE_TPAD
from ...schema import SecurityEvent


class TpadDatasetRecorder:
    """Persist normalized events as ordered JSONL with explicit loss accounting.

    A USEF callback only attempts queue admission; the writer owns all file IO.
    A stopped recorder is not restartable: create a new instance for each session.
    """

    def __init__(self, output_path: str | Path, *, queue_capacity: int = 10_000) -> None:
        if queue_capacity < 1:
            raise ValueError("queue_capacity must be >= 1")
        self.path = Path(output_path).expanduser()
        self.manifest_path = self.path.with_suffix(self.path.suffix + ".manifest.json")
        self._queue: queue.Queue[SecurityEvent] = queue.Queue(maxsize=queue_capacity)
        self._lock = threading.Lock()
        self._accepting = False
        self._started = False
        self._stop_requested = threading.Event()
        self._thread: threading.Thread | None = None
        self._fabric: EventFabric | None = None
        self._subscription_id: int | None = None
        self._started_at: str | None = None
        self._ended_at: str | None = None
        self._error: str | None = None
        self._counts = {
            "enqueued": 0,
            "written": 0,
            "queue_dropped": 0,
            "shutdown_discarded": 0,
            "write_errors": 0,
        }

    def start(self, fabric: EventFabric) -> None:
        """Open a new dataset and subscribe only after the writer is ready."""
        with self._lock:
            if self._started:
                raise RuntimeError("dataset recorder instances cannot be restarted")
            if self.path.exists() or self.manifest_path.exists():
                raise FileExistsError("dataset or manifest already exists")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            # Exclusive create prevents silently overwriting an existing dataset.
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            self._started = True
            self._started_at = datetime.now(timezone.utc).isoformat()
            self._accepting = True
            self._fabric = fabric
            try:
                self._thread = threading.Thread(
                    target=self._write_loop, args=(fd,), name="tpad-dataset-writer",
                    daemon=True,
                )
                self._thread.start()
                self._subscription_id = fabric.subscribe(
                    "tpad-dataset-recorder", self.submit, stage=STAGE_TPAD,
                    causal=True,
                )
            except Exception:
                self._accepting = False
                self._stop_requested.set()
                if self._thread is None or not self._thread.is_alive():
                    try:
                        os.close(fd)
                    except OSError:
                        pass
                raise

    def submit(self, event: SecurityEvent) -> bool:
        """Attempt admission without waiting for queue capacity or disk IO."""
        if not isinstance(event, SecurityEvent):
            raise TypeError("dataset recorder accepts SecurityEvent only")
        with self._lock:
            if not self._accepting:
                return False
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                self._counts["queue_dropped"] += 1
                return False
            self._counts["enqueued"] += 1
            return True

    def _write_loop(self, fd: int) -> None:
        try:
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as output:
                while True:
                    try:
                        event = self._queue.get(timeout=0.1)
                    except queue.Empty:
                        if self._stop_requested.is_set():
                            break
                        continue
                    try:
                        record = {"schema_version": 1, "event": event.model_dump(mode="json")}
                        output.write(json.dumps(record, separators=(",", ":"), allow_nan=False) + "\n")
                        with self._lock:
                            self._counts["written"] += 1
                    except Exception as exc:
                        with self._lock:
                            self._counts["write_errors"] += 1
                            self._error = f"{type(exc).__name__}: {exc}"
                            self._accepting = False
                        self._stop_requested.set()
                        break
                    finally:
                        self._queue.task_done()
                output.flush()
                os.fsync(output.fileno())
        except Exception as exc:
            with self._lock:
                self._counts["write_errors"] += 1
                self._error = f"{type(exc).__name__}: {exc}"
                self._accepting = False
            self._stop_requested.set()

    def stop(self, *, timeout: float = 10.0, drain: bool = True) -> bool:
        """Detach from USEF, stop writer and write manifest if fully stopped."""
        if timeout < 0:
            raise ValueError("timeout must be >= 0")
        with self._lock:
            self._accepting = False
            fabric, sub_id = self._fabric, self._subscription_id
            self._fabric = None
            self._subscription_id = None
            thread = self._thread
        if fabric is not None and sub_id is not None:
            fabric.unsubscribe(sub_id)
        if not drain:
            self._discard_pending()
        self._stop_requested.set()
        if thread is not None:
            thread.join(timeout)
            if thread.is_alive():
                return False
        # A failed writer may leave unconsumed records; report them explicitly.
        self._discard_pending()
        with self._lock:
            if self._ended_at is None and self._started:
                self._ended_at = datetime.now(timezone.utc).isoformat()
                manifest = self._manifest_unlocked()
            else:
                return True
        # Write manifest atomically so partial JSON is never presented as valid.
        temporary = self.manifest_path.with_suffix(self.manifest_path.suffix + ".tmp")
        try:
            with temporary.open("x", encoding="utf-8") as output:
                json.dump(manifest, output, indent=2)
                output.write("\n")
                output.flush()
                os.fsync(output.fileno())
            os.replace(temporary, self.manifest_path)
        except Exception:
            temporary.unlink(missing_ok=True)
            raise
        return True

    def _discard_pending(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                break
            else:
                self._queue.task_done()
                with self._lock:
                    self._counts["shutdown_discarded"] += 1

    def _manifest_unlocked(self) -> dict[str, object]:
        counts = dict(self._counts)
        return {
            "schema_version": 1,
            "format": "sentinel-security-event-jsonl",
            "started_at": self._started_at,
            "ended_at": self._ended_at,
            "counts": counts,
            "complete": self._ended_at is not None and self._error is None
            and counts["queue_dropped"] == 0
            and counts["shutdown_discarded"] == 0
            and counts["write_errors"] == 0,
            "writer_error": self._error,
            "note": "USEF upstream loss is not included; verify fabric and collector diagnostics separately.",
        }

    def diagnostics(self) -> dict[str, object]:
        with self._lock:
            result: dict[str, object] = self._manifest_unlocked()
            result["accepting"] = self._accepting
        result["queue_depth"] = self._queue.qsize()
        result["queue_capacity"] = self._queue.maxsize
        return result
