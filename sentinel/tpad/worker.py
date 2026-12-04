"""USEF ingress and single-consumer worker for TPAD."""

from __future__ import annotations

import queue
import threading
from typing import Any

from ..fabric import EventFabric, STAGE_TPAD
from ..schema import SecurityEvent
from .buffer import TemporalEventBuffer


class TpadWorker:
    """Receive USEF events quickly and mutate TPAD state on one worker thread.

    The USEF callback only performs a bounded, non-blocking enqueue. The worker
    is the sole owner of TemporalEventBuffer and assigns its ingestion sequence.
    """

    def __init__(
        self,
        buffer: TemporalEventBuffer | None = None,
        *,
        queue_capacity: int = 10_000,
        name: str = "tpad",
        stage: int = STAGE_TPAD,
    ) -> None:
        if queue_capacity < 1:
            raise ValueError("queue_capacity must be >= 1")
        self.buffer = buffer or TemporalEventBuffer()
        self.name = name
        self.stage = stage
        self._queue: queue.Queue[SecurityEvent] = queue.Queue(maxsize=queue_capacity)
        self._state_lock = threading.Lock()
        self._accepting = False
        self._stop_requested = threading.Event()
        self._thread: threading.Thread | None = None
        self._fabric: EventFabric | None = None
        self._subscription_id: int | None = None
        self._next_seq = 0
        self._stats = {
            "events_enqueued": 0,
            "queue_dropped": 0,
            "events_processed": 0,
            "processing_errors": 0,
            "shutdown_discarded": 0,
        }

    def start(self, fabric: EventFabric) -> None:
        """Subscribe at the TPAD stage and start the sole consumer."""
        with self._state_lock:
            if self._thread is not None and self._thread.is_alive():
                raise RuntimeError("TPAD worker is already running")
            if self._accepting:
                raise RuntimeError("TPAD worker is already accepting events")

            self._stop_requested.clear()
            self._fabric = fabric
            self._accepting = True
            try:
                self._subscription_id = fabric.subscribe(
                    self.name,
                    self.submit,
                    stage=self.stage,
                    causal=True,
                )
                self._thread = threading.Thread(
                    target=self._run,
                    name=f"{self.name}-worker",
                    daemon=True,
                )
                self._thread.start()
            except Exception:
                self._accepting = False
                if self._subscription_id is not None:
                    fabric.unsubscribe(self._subscription_id)
                    self._subscription_id = None
                self._fabric = None
                raise

    def submit(self, event: SecurityEvent) -> bool:
        """USEF callback: enqueue immediately or account for a queue drop."""
        if not isinstance(event, SecurityEvent):
            raise TypeError("TPAD accepts SecurityEvent instances only")
        with self._state_lock:
            if not self._accepting:
                return False
            try:
                self._queue.put_nowait(event)
            except queue.Full:
                self._stats["queue_dropped"] += 1
                return False
            self._stats["events_enqueued"] += 1
            return True

    def _run(self) -> None:
        while True:
            try:
                event = self._queue.get(timeout=0.1)
            except queue.Empty:
                if self._stop_requested.is_set():
                    return
                continue

            try:
                self.buffer.add(event, self._next_seq)
                self._next_seq += 1
                with self._state_lock:
                    self._stats["events_processed"] += 1
            except Exception:
                with self._state_lock:
                    self._stats["processing_errors"] += 1
            finally:
                self._queue.task_done()

    def stop(self, timeout: float = 5.0, *, drain: bool = True) -> bool:
        """Stop accepting, detach from USEF, and optionally drain queued events.

        Returns True when the worker has stopped. A False return means the
        timeout elapsed and the caller should treat shutdown as incomplete.
        """
        if timeout < 0:
            raise ValueError("timeout must be >= 0")

        with self._state_lock:
            self._accepting = False
            fabric = self._fabric
            subscription_id = self._subscription_id
            self._fabric = None
            self._subscription_id = None
            thread = self._thread

        if fabric is not None and subscription_id is not None:
            fabric.unsubscribe(subscription_id)

        if not drain:
            while True:
                try:
                    self._queue.get_nowait()
                except queue.Empty:
                    break
                else:
                    self._queue.task_done()
                    with self._state_lock:
                        self._stats["shutdown_discarded"] += 1

        self._stop_requested.set()
        if thread is None:
            return True
        thread.join(timeout=timeout)
        stopped = not thread.is_alive()
        if stopped:
            with self._state_lock:
                self._thread = None
        return stopped

    def diagnostics(self) -> dict[str, int]:
        """Return a point-in-time snapshot of queue and worker counters."""
        with self._state_lock:
            result = dict(self._stats)
        result["queue_depth"] = self._queue.qsize()
        result["queue_capacity"] = self._queue.maxsize
        result["worker_running"] = int(self._thread is not None and self._thread.is_alive())
        return result

    @property
    def subscription_id(self) -> int | None:
        with self._state_lock:
            return self._subscription_id
