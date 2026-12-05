"""Bounded, opt-in USEF recorder for reviewed-benign TPAD datasets.

Records the unmodified normalized SecurityEvent stream, including baseline
observations. Recording does not declare data benign; human review is required.
"""
from __future__ import annotations

import json
import os
import queue
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ...fabric import EventFabric, STAGE_TPAD
from ...schema import SecurityEvent

# Keep dataset capture after the TPAD worker (15) and before detection (20).
STAGE_TPAD_RECORDER = STAGE_TPAD + 1


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class TpadDatasetRecorder:
    """Non-blocking USEF admission with a single JSONL writer thread.

    Each recorder instance is single-use. A fresh, exclusive directory is
    created for each session. A timed-out stop can be called again to finish
    joining the writer and persist the final manifest.
    """

    def __init__(
        self,
        directory: str | Path,
        *,
        queue_capacity: int = 10_000,
        startup_timeout: float = 5.0,
    ) -> None:
        if queue_capacity < 1:
            raise ValueError("queue_capacity must be >= 1")
        if startup_timeout < 0:
            raise ValueError("startup_timeout must be >= 0")

        self.directory = Path(directory).expanduser()
        self.path = self.directory / "events.jsonl"
        self.manifest_path = self.directory / "manifest.json"

        self._queue: queue.Queue[SecurityEvent] = queue.Queue(maxsize=queue_capacity)
        self._lock = threading.Lock()
        self._accepting = False
        self._stop = threading.Event()
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._fabric: EventFabric | None = None
        self._subscription: int | None = None
        self._started: str | None = None
        self._ended: str | None = None
        self._startup_timeout = startup_timeout
        self._startup_error: str | None = None
        self._writer_failed = False
        self._manifest_written = False
        self._upstream_start: dict[str, Any] | None = None
        self._upstream_end: dict[str, Any] | None = None
        self._process_diagnostics: dict[str, Any] = {"start": None, "end": None}
        self._stats: dict[str, int] = dict(
            enqueued=0,
            written=0,
            queue_dropped=0,
            invalid_events=0,
            write_errors=0,
            shutdown_discarded=0,
        )
        self._last_error: str | None = None

    def start(self, fabric: EventFabric) -> None:
        """Create a fresh session and wait until the JSONL file is open."""
        with self._lock:
            if self._thread is not None or self._started is not None:
                raise RuntimeError("recorder instances are single-use")

            self.directory.mkdir(parents=True, exist_ok=False)
            self._started = _now()
            self._fabric = fabric
            self._stop.clear()
            self._ready.clear()
            self._accepting = False
            try:
                self._upstream_start = fabric.snapshot()
                self._subscription = fabric.subscribe(
                    "tpad-dataset-recorder",
                    self.submit,
                    stage=STAGE_TPAD_RECORDER,
                    causal=True,
                )
                self._thread = threading.Thread(
                    target=self._run,
                    name="tpad-dataset-writer",
                    daemon=True,
                )
                self._thread.start()
            except Exception as exc:
                self._accepting = False
                if self._subscription is not None:
                    fabric.unsubscribe(self._subscription)
                self._subscription = None
                self._fabric = None
                self._startup_error = f"{type(exc).__name__}: {exc}"
                self._writer_failed = True
                self._last_error = self._startup_error
                self._stats["write_errors"] += 1
                self._ended = _now()
                startup_exception = exc
            else:
                startup_exception = None

        if startup_exception is not None:
            self._write_manifest()
            raise startup_exception

        # Do not hold _lock while waiting for the writer's startup signal.
        if not self._ready.wait(self._startup_timeout):
            self._fail_startup("TimeoutError: dataset writer did not become ready")
        elif self._startup_error is not None:
            self._fail_startup(self._startup_error)
        else:
            with self._lock:
                if not self._writer_failed:
                    self._accepting = True

        with self._lock:
            startup_error = self._startup_error
        if startup_error is not None:
            thread = self._thread
            if thread is not None:
                thread.join(timeout=self._startup_timeout)
            self._ended = _now()
            self._write_manifest()
            raise RuntimeError(f"dataset recorder failed to start: {startup_error}")

    def _fail_startup(self, message: str) -> None:
        with self._lock:
            self._startup_error = message
            self._writer_failed = True
            self._accepting = False
            if self._last_error is None:
                self._last_error = message
        self._stop.set()

    def submit(self, event: SecurityEvent) -> bool:
        """USEF callback: perform only bounded, non-blocking queue admission."""
        if not isinstance(event, SecurityEvent):
            with self._lock:
                self._stats["invalid_events"] += 1
            return False

        with self._lock:
            if not self._accepting or self._writer_failed:
                return False
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                self._stats["queue_dropped"] += 1
                return False
            self._stats["enqueued"] += 1
            return True

    def _discard_queued(self) -> None:
        while True:
            try:
                self._queue.get_nowait()
            except queue.Empty:
                return
            else:
                self._queue.task_done()
                with self._lock:
                    self._stats["shutdown_discarded"] += 1

    def _record_writer_failure(self, exc: BaseException) -> None:
        message = f"{type(exc).__name__}: {exc}"
        with self._lock:
            self._writer_failed = True
            self._accepting = False
            self._stats["write_errors"] += 1
            self._last_error = message
        self._discard_queued()

    def _run(self) -> None:
        try:
            with self.path.open("x", encoding="utf-8") as out:
                self._ready.set()
                while True:
                    try:
                        event = self._queue.get(timeout=0.1)
                    except queue.Empty:
                        if self._stop.is_set():
                            break
                        continue

                    try:
                        record = event.model_dump(mode="json")
                        line = json.dumps(
                            record, ensure_ascii=False, allow_nan=False
                        ) + "\n"
                        out.write(line)
                        with self._lock:
                            self._stats["written"] += 1
                    except Exception as exc:
                        self._record_writer_failure(exc)
                        self._queue.task_done()
                        break
                    else:
                        self._queue.task_done()

                out.flush()
                os.fsync(out.fileno())
        except Exception as exc:
            with self._lock:
                startup_phase = not self._ready.is_set()
            if startup_phase:
                with self._lock:
                    self._startup_error = f"{type(exc).__name__}: {exc}"
                    self._writer_failed = True
                    self._accepting = False
                    self._last_error = self._startup_error
                    self._stats["write_errors"] += 1
                self._ready.set()
            else:
                self._record_writer_failure(exc)
        finally:
            # If the writer exited unexpectedly, no more events can be saved.
            with self._lock:
                self._accepting = False
                failed = self._writer_failed
            if failed:
                self._discard_queued()

    def stop(self, *, timeout: float = 30.0, drain: bool = True) -> bool:
        """Detach, drain (or explicitly discard), and persist the final manifest.

        Returns False if the writer remains alive after timeout. Calling stop
        again after that timeout completes the join and writes the manifest.
        """
        if timeout < 0:
            raise ValueError("timeout must be >= 0")

        with self._lock:
            self._accepting = False
            fabric, subscription = self._fabric, self._subscription
            if fabric is not None:
                self._upstream_end = fabric.snapshot()
            self._fabric = None
            self._subscription = None
            thread = self._thread

        if fabric is not None and subscription is not None:
            fabric.unsubscribe(subscription)

        if not drain:
            self._discard_queued()

        self._stop.set()
        if thread is None:
            with self._lock:
                if self._ended is None:
                    self._ended = _now()
            self._write_manifest()
            return True

        thread.join(timeout)
        if thread.is_alive():
            return False

        with self._lock:
            self._thread = None
            if self._ended is None:
                self._ended = _now()
        self._write_manifest()
        return True

    def set_process_diagnostics(self, *, phase: str, snapshot: dict[str, Any]) -> None:
        """Attach a detached, read-only process telemetry snapshot to this session."""
        if phase not in ("start", "end"):
            raise ValueError("phase must be 'start' or 'end'")
        if not isinstance(snapshot, dict):
            raise TypeError("snapshot must be a dict")
        with self._lock:
            if self._manifest_written:
                raise RuntimeError("manifest has already been written")
            self._process_diagnostics[phase] = snapshot

    def diagnostics(self) -> dict[str, Any]:
        with self._lock:
            result: dict[str, Any] = dict(self._stats)
            result["last_error"] = self._last_error
            result["writer_failed"] = self._writer_failed
        result["queue_depth"] = self._queue.qsize()
        result["queue_capacity"] = self._queue.maxsize
        return result

    def _write_manifest(self) -> None:
        with self._lock:
            if self._manifest_written:
                return
            started = self._started
            ended = self._ended
            upstream_start = self._upstream_start
            upstream_end = self._upstream_end

        stats = self.diagnostics()
        degraded = bool(
            stats["queue_dropped"]
            or stats["invalid_events"]
            or stats["write_errors"]
            or stats["shutdown_discarded"]
            or stats["writer_failed"]
        )
        manifest = {
            "schema_version": 1,
            "format": "sentinel-security-event-jsonl-v1",
            "review_status": "unreviewed",
            "started_at": started,
            "ended_at": ended,
            "stats": stats,
            "quality": "degraded" if degraded else "complete",
            "process_telemetry": self._process_diagnostics,
            "upstream_usef": {
                "start": upstream_start,
                "end": upstream_end,
                "note": (
                    "Review published, dropped, pending, subscriber-delivery, "
                    "and collector-loss counters. Recorder counters do not "
                    "prove that upstream telemetry was complete."
                ),
            },
            "note": (
                "Complete means no recorder-reported loss; upstream "
                "USEF/collector loss must be reviewed separately."
            ),
        }

        # Write to a temporary file then atomically replace the final manifest.
        temp = self.directory / "manifest.json.tmp"
        with temp.open("x", encoding="utf-8") as out:
            json.dump(manifest, out, indent=2, ensure_ascii=False, allow_nan=False)
            out.write("\n")
            out.flush()
            os.fsync(out.fileno())
        os.replace(temp, self.manifest_path)
        with self._lock:
            self._manifest_written = True
