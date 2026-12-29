"""Sentinel Runtime: wires the v0.1 pipeline and runs its lifecycle.

    Linux -> Collectors -> Translation -> USEF -> Context -> Storage admission -> Detection
                                                          Detection -> Incidents -> SQLite / Policy -> Response

Lifecycle (Concept Document §10): initialization, collector registration,
event collection, normalization, context construction, threat detection,
policy enforcement, response execution, state preservation, graceful shutdown.
"""
from __future__ import annotations

import logging
import threading
from pathlib import Path
import time
import uuid
from typing import Any, Iterable

from .collectors import (Collector, FileCollector, NetworkCollector, ProcessCollector, ProcessEventCollector,
                         ProcessIdentityRegistry, UsbCollector)
from .collectors.base import CollectorStatus, RawObservation
from .config import SentinelConfig
from .context import ContextEngine
from .detection import DetectionEngine
from .fabric import STAGE_CONTEXT, STAGE_DETECTION, EventFabric
from .incidents import Incident, IncidentEngine
from .normalize import Normalizer
from .policy import PolicyDecision, PolicyEngine
from .policy_evidence import EvidenceView, assess_evidence
from .response import Responder
from .response_workflow import ResponseWorkflow
from .schema import SecurityEvent, utcnow
from .scoring import ThreatScorer
from .storage import Storage
from .synthetic_ingress import SyntheticIngressServer
from .tpad.dataset import TpadDatasetRecorder
from .tpad.worker import TpadWorker

log = logging.getLogger("sentinel.runtime")


def build_collectors(cfg: SentinelConfig) -> list[Collector]:
    c = cfg.collectors
    out: list[Collector] = []
    registry = ProcessIdentityRegistry() if c.process_events.enabled else None
    if c.process_events.enabled:
        # before the poller, so the poller's diff in the same cycle reconciles anything the event source missed
        pe = c.process_events
        out.append(ProcessEventCollector(c.process.proc_root, registry=registry, rcvbuf=pe.receive_buffer_bytes,
                                         max_queue=pe.max_queue, fork_grace_s=pe.fork_grace_seconds,
                                         recovery_s=pe.recovery_seconds,
                                         self_test_timeout_s=pe.self_test_timeout_seconds,
                                         # Phase 3D.5 closure: production default OFF (config), explicit ON allowed;
                                         # the constructor's own default (True) is kept for API/benchmark callers
                                         instrument=pe.performance_instrumentation))
    if c.process.enabled:
        out.append(ProcessCollector(c.process.proc_root, registry=registry))
    if c.file.enabled:
        out.append(FileCollector(c.file.paths, c.file.access_paths, c.file.recursive, c.file.max_watches, backend=c.file.backend))
    if c.network.enabled:
        out.append(NetworkCollector(c.network.proc_root, tuple(c.network.protocols)))
    if c.usb.enabled:
        out.append(UsbCollector(c.usb.sys_root))
    return out


class SentinelRuntime:
    def __init__(self, cfg: SentinelConfig | None = None, collectors: list[Collector] | None = None,
                 storage: Storage | None = None) -> None:
        self.cfg = cfg or SentinelConfig()
        self.fabric = EventFabric(self.cfg.fabric.max_buffer, self.cfg.fabric.quarantine_after)
        self.tpad = TpadWorker()
        self.tpad_dataset_recorder: TpadDatasetRecorder | None = None
        self.synthetic_ingress: SyntheticIngressServer | None = None
        if self.cfg.synthetic_ingress.enabled:
            self.synthetic_ingress = SyntheticIngressServer(
                self.cfg.synthetic_ingress.socket_path, self._publish_synthetic_event,
                max_event_bytes=self.cfg.synthetic_ingress.max_event_bytes,
            )
        self.normalizer = Normalizer()
        self.context = ContextEngine(self.cfg.context.window_seconds, exited_retention_seconds=self.cfg.context.exited_retention_seconds,
                                     max_process_nodes=self.cfg.context.max_process_nodes,
                                     max_graph_nodes=(self.cfg.detection.behaviour.max_graph_nodes
                                                      if self.cfg.detection.behaviour.enabled else None))
        self.detection = DetectionEngine(self.cfg.detection, self.context)
        self.scorer = ThreatScorer(self.cfg.scoring)
        self.incidents = IncidentEngine(self.cfg.incidents, self.scorer, self.context)
        self.responder = Responder(self.cfg.policy.enforcement)
        self.policy = PolicyEngine(self.cfg.policy, self.responder, self.incidents)
        self.storage = storage or Storage(self.cfg.storage.path, self.cfg.storage.store_baseline_events,
                                          self.cfg.storage.max_events, max_pending=self.cfg.fabric.max_buffer)
        self.collectors = collectors if collectors is not None else build_collectors(self.cfg)
        self._response_session = uuid.uuid4().hex
        self.responses = (ResponseWorkflow(self.cfg.policy, self.storage, self.review_evidence)
                          if self.cfg.policy.evidence.enabled else None)
        if self.responses is not None:
            self.policy.evidence_review = self.review_evidence
        for collector in self.collectors:
            collector.delivery_acknowledgements = True
        self._thread: threading.Thread | None = None
        self._lifecycle_lock = threading.Lock()
        self._processing_lock = threading.RLock()
        self._shutdown_complete = False
        self.shutdown_status: dict[str, Any] = {"state": "not_requested"}
        self.shutdown_wait_timeouts = 0
        self.delivery = dict(polled=0, translation_discarded=0, translation_failed=0,
                             publication_admitted=0, publication_failed=0, fabric_dropped_before_fanout=0)
        self._stop = threading.Event()
        self.started_at = None
        self.loops = 0
        self.loop_errors = 0
        self.last_loop_ms = 0.0
        self.recovered = 0
        # wiring: event fabric subscriptions (ordered stages)
        context_id = self.fabric.subscribe("context-engine", self.context.handle, stage=STAGE_CONTEXT, causal=True)
        self.fabric.subscribe("storage", self.storage.store_event, stage=STAGE_DETECTION - 1, causal=True)
        self.fabric.subscribe("detection-engine", self.detection.handle, stage=STAGE_DETECTION,
                              causal=True, requires=context_id)
        self.detection.add_listener(self.incidents.on_detection)
        self.incidents.add_listener(self._persist_incident)  # persist before policy so decisions reference stored incidents
        self.incidents.add_listener(self.policy.on_incident)
        self.policy.add_listener(self._persist_decision)

    def _publish_synthetic_event(self, event: SecurityEvent) -> bool:
        """Admit a validated, explicitly synthetic event to the normal USEF path."""
        if not self.cfg.synthetic_ingress.enabled or self._stop.is_set():
            return False
        return self.fabric.publish(event)

    def _persist_incident(self, inc: Incident, change: str) -> None:
        self.storage.save_incident(inc.to_dict())

    def _persist_decision(self, d: PolicyDecision) -> None:
        self.storage.save_decision(d.to_dict())
        inc = self.incidents.get(d.incident_id)
        if inc is not None:
            self.storage.save_incident(inc.to_dict())

    def _evidence_view(self) -> EvidenceView:
        healthy = frozenset(c.name for c in self.collectors
                            if c.health.status == CollectorStatus.RUNNING and not c.health.errors)
        connector = next((c for c in self.collectors if isinstance(c, ProcessEventCollector)), None)
        behaviour = self.detection.behaviour
        generation = None
        if (connector and connector.name in healthy and connector.namespace_compatible is True and connector.registry
                and behaviour and not behaviour.history.degraded):
            current = connector.registry.continuity_generation()
            if current == behaviour.history.generation:
                generation = current
        return EvidenceView(self.context.get_event, healthy, generation, self._response_session)

    def review_evidence(self, inc, now) -> dict:
        return assess_evidence(inc, self.cfg.policy.evidence, self._evidence_view(), now)

    def request_response_simulation(self, incident_id: str, decision_id: str,
                                    *, approval: tuple[str, frozenset[str]] | None = None) -> dict:
        with self._processing_lock, self.incidents.locked_incident(incident_id) as inc:
            if self.responses is None or self._stop.is_set():
                raise RuntimeError("response simulation profile is unavailable")
            if inc is None:
                raise KeyError(incident_id)
            actors = None
            if approval is not None:
                approver, active_analysts = approval
                latest = inc.history[-1] if inc.history else {}
                reviewer = latest.get("actor")
                if latest.get("to") != "confirmed" or reviewer == approver or reviewer not in active_analysts:
                    raise PermissionError("simulation requires the recorded analyst and a distinct approver")
                actors = reviewer, approver
            return self.responses.request(inc, decision_id, operators=actors)

    # ---------------------------------------------------------------- lifecycle
    def recover(self) -> int:
        """Restore open incidents and policy state from storage (runtime recovery)."""
        if self.responses is not None:
            self._response_session = uuid.uuid4().hex
            self.storage.recover_response_attempts(utcnow())
        n = self.incidents.restore(self.storage.incidents(limit=1000))
        self.policy.restore(self.storage.decisions(limit=1000))
        if n:
            log.info("recovered %d open incident(s) from storage", n)
        self.recovered = n
        return n

    def start_collectors(self) -> None:
        self._shutdown_complete = False
        if self.detection.behaviour is not None and self.started_at is not None:
            self.detection.reset_behaviour()
            self.incidents.separate_behaviour_episodes()
        self.recover()
        if not self.tpad.diagnostics()["worker_running"]:
            self.tpad.start(self.fabric)
        if self.synthetic_ingress is not None:
            self.synthetic_ingress.start()

        # A recorder is single-use; create a fresh instance for every runtime session.
        self.tpad_dataset_recorder = None
        if self.cfg.tpad_dataset.enabled:
            dataset_cfg = self.cfg.tpad_dataset
            session_id = (
                f"{utcnow().strftime('%Y%m%dT%H%M%SZ')}-"
                f"{uuid.uuid4().hex[:8]}"
            )
            base_dir = Path(dataset_cfg.directory).expanduser()
            session_dir = base_dir / session_id
            recorder = TpadDatasetRecorder(
                session_dir,
                queue_capacity=dataset_cfg.queue_capacity,
                startup_timeout=dataset_cfg.startup_timeout_seconds,
            )
            # Keep the instance even on startup failure so status() exposes diagnostics.
            self.tpad_dataset_recorder = recorder
            try:
                recorder.start(self.fabric)
                log.info("TPAD dataset recording started: %s", session_dir)
            except Exception:
                self.tpad_dataset_recorder = None
                log.exception("TPAD dataset recorder failed to start; Sentinel continues")

        for c in self.collectors:
            try:
                c.start()
            except Exception as exc:
                c.health.last_error = f"{type(exc).__name__}: {exc}"
                c.health.errors += 1
                log.exception("collector %s failed to start", c.name)
            log.info("collector %-8s %s - %s", c.name, c.health.status.value, c.health.detail)
        if self.tpad_dataset_recorder is not None:
            try:
                self.tpad_dataset_recorder.set_process_diagnostics(
                    phase="start", snapshot=self._process_collector_diagnostics())
            except Exception:
                log.exception("could not capture TPAD process diagnostics at session start")
        self.started_at = utcnow()

    def _process_collector_diagnostics(self) -> dict[str, Any]:
        """Return detached diagnostics from the existing process collectors and shared registry."""
        result: dict[str, Any] = {"process_events": None, "procfs": None, "registry": None}
        registry = None
        for collector in self.collectors:
            if isinstance(collector, ProcessEventCollector):
                event_stats = collector.diagnostics()
                result["process_events"] = {
                    key: event_stats.get(key) for key in (
                        "events_received", "fork", "exec", "exit", "threads_ignored",
                        "duplicates_suppressed", "duplicate_kernel_events", "loss_events",
                        "queue_dropped", "reconnects", "listener_errors", "tracked",
                    )
                }
                registry = collector.registry or registry
            elif isinstance(collector, ProcessCollector):
                result["procfs"] = {
                    "dedup_suppressed": collector.dedup_suppressed,
                    "read_failures": dict(collector.read_failures),
                    "last_unreadable": dict(collector.last_unreadable),
                    "known_processes": len(collector._prev) if collector._prev is not None else None,
                }
                registry = collector.registry or registry
        if registry is not None:
            result["registry"] = {
                **registry.snapshot(),
                # Expose the generation used to qualify process identity in the live
                # contextual detector. Synthetic integration clients must use this
                # exact value rather than guessing across a reported continuity gap.
                "continuity_generation": registry.continuity_generation(),
            }
        return result

    def ingest(self, events: Iterable[SecurityEvent]) -> int:
        """Publish already-normalized events (replay / tests) and process them."""
        with self._processing_lock:
            if self._stop.is_set():
                raise RuntimeError("runtime is stopping")
            started_here = not self.tpad.diagnostics()["worker_running"]
            if started_here:
                self.tpad.start(self.fabric)
            try:
                n = self.fabric.publish_many(events)
                self.fabric.dispatch()
                self.storage.flush()
                return n
            finally:
                if started_here and not self.tpad.stop(drain=True):
                    log.error("TPAD worker did not stop after replay ingestion")

    def _publish_observations(self, observations: list[RawObservation]) -> int:
        self.delivery["polled"] += len(observations)
        count = 0
        for observation in observations:
            release = observation.abandon_claim
            failed = self.normalizer.failed
            try:
                event = self.normalizer.translate(observation)
            except Exception:
                self.delivery["translation_failed"] += 1
                if release is not None:
                    release()
                log.exception("unexpected translation failure for %s", observation.kind)
                continue
            if event is None:
                outcome = "translation_failed" if self.normalizer.failed != failed else "translation_discarded"
                self.delivery[outcome] += 1
                if release is not None:
                    release()
                continue

            def dropped(abandon=release):
                self.delivery["fabric_dropped_before_fanout"] += 1
                if abandon is not None:
                    abandon()

            try:
                admitted = self.fabric.publish(event, on_drop=dropped)
            except Exception:
                self.delivery["publication_failed"] += 1
                if release is not None:
                    release()
                log.exception("publication failed for %s", observation.kind)
                continue
            if admitted:
                count += 1
        self.delivery["publication_admitted"] += count
        return count

    def run_once(self) -> int:
        with self._processing_lock:
            if self._stop.is_set():
                return 0
            return self._run_once()

    def _run_once(self) -> int:
        t0 = time.perf_counter()
        published = 0
        for collector in self.collectors:
            published += self._publish_observations(collector.poll())
        self.fabric.dispatch()
        self.storage.flush()
        self.loops += 1
        self.last_loop_ms = (time.perf_counter() - t0) * 1000
        if self.loops % 120 == 0:
            self.storage.prune_events()
            self.storage.set_state("status", self.status())
        return published

    def _loop(self) -> None:
        interval = self.cfg.collectors.poll_interval_seconds
        try:
            while not self._stop.is_set():
                try:
                    self.run_once()
                except Exception:
                    self.loop_errors += 1
                    log.exception("runtime loop iteration failed")
                self._stop.wait(interval)
        finally:
            self._finish_shutdown()

    def start(self) -> None:
        with self._lifecycle_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            if self._thread is not None and not self._shutdown_complete:
                raise RuntimeError("previous runtime shutdown is incomplete")
            self.start_collectors()
            self._stop.clear()
            self.shutdown_status = {"state": "not_requested"}
            self._thread = threading.Thread(target=self._loop, name="sentinel-runtime", daemon=True)
            self._thread.start()

    def _finish_shutdown(self) -> None:
        with self._processing_lock:
            self._finish_shutdown_locked()

    def _finish_shutdown_locked(self) -> None:
        failures = []
        unfinished = 0
        if self.synthetic_ingress is not None:
            try:
                self.synthetic_ingress.stop()
            except Exception:
                failures.append("synthetic ingress shutdown failed")
                log.exception("synthetic ingress shutdown failed")
        for collector in self.collectors:
            try:
                collector.stop()
                if isinstance(collector, ProcessEventCollector):
                    self._publish_observations(collector.drain_after_stop())
                    last = collector.shutdown.get("last_stop") or {}
                    if last.get("listener_alive"):
                        unfinished += last.get("queued_observations", 0)
                        failures.append(f"{collector.name}: listener still running")
            except Exception:
                failures.append(f"{collector.name}: shutdown failed")
                log.exception("collector %s failed to stop", collector.name)
        try:
            self.fabric.dispatch(max_events=self.fabric.max_buffer)
        except Exception:
            failures.append("final USEF dispatch failed")
            log.exception("runtime final dispatch failed")

        try:
            if not self.tpad.stop(drain=True):
                failures.append("TPAD worker did not stop")
        except Exception:
            failures.append("TPAD worker shutdown failed")
            log.exception("TPAD worker shutdown failed")

        if self.tpad_dataset_recorder is not None:
            try:
                self.tpad_dataset_recorder.set_process_diagnostics(
                    phase="end", snapshot=self._process_collector_diagnostics())
            except Exception:
                failures.append("TPAD process diagnostics snapshot failed")
                log.exception("could not capture TPAD process diagnostics at session end")
            try:
                if not self.tpad_dataset_recorder.stop(
                    drain=True,
                    timeout=self.cfg.tpad_dataset.shutdown_timeout_seconds,
                ):
                    failures.append("TPAD dataset recorder did not stop")
            except Exception:
                failures.append("TPAD dataset recorder shutdown failed")
                log.exception("TPAD dataset recorder shutdown failed")

        try:
            self.storage.flush()
        except Exception:
            failures.append("storage flush failed")
            log.exception("runtime storage flush failed")
        pending = self.storage.delivery_status()["pending"]
        fabric_pending = self.fabric.pending
        self._shutdown_complete = not (failures or unfinished or pending or fabric_pending)
        self.shutdown_status = {"state": "complete" if self._shutdown_complete else "incomplete",
                                "failures": failures, "collector_pending": unfinished,
                                "fabric_pending": fabric_pending, "storage_pending": pending}
        try:
            self.storage.set_state("status", self.status())
            self.storage.set_state("last_shutdown", utcnow().isoformat())
        except Exception:
            self._shutdown_complete = False
            self.shutdown_status["state"] = "incomplete"
            failures.append("shutdown state persistence failed")
            log.exception("runtime shutdown state could not be stored")
        finally:
            self.storage.close_thread_connection()

    def stop(self, timeout: float = 10.0) -> bool:
        with self._lifecycle_lock:
            self._stop.set()
            if self._shutdown_complete:
                return True
            if self._thread is None or not self._thread.is_alive():
                self._thread = threading.Thread(target=self._finish_shutdown, name="sentinel-shutdown", daemon=True)
                self._thread.start()
            thread = self._thread
        if thread is threading.current_thread():
            return False
        thread.join(timeout=max(0.0, timeout))
        if thread.is_alive():
            self.shutdown_wait_timeouts += 1
            if self.shutdown_status["state"] not in ("complete", "incomplete"):
                self.shutdown_status = {"state": "timed_out", "pending": None}
            return False
        return self._shutdown_complete

    # ---------------------------------------------------------------- introspection
    def status(self) -> dict[str, Any]:
        return {
            "started_at": self.started_at.isoformat() if self.started_at else None,
            "running": self._thread is not None and self._thread.is_alive() and not self._stop.is_set(),
            "loops": self.loops, "loop_errors": self.loop_errors, "recovered_incidents": self.recovered, "last_loop_ms": round(self.last_loop_ms, 2),
            "collectors": [c.health.to_dict() for c in self.collectors],
            "normalizer": {"translated": self.normalizer.translated, "failed": self.normalizer.failed,
                           "unknown": self.normalizer.unknown, "discarded": self.normalizer.discarded},
            "delivery": dict(self.delivery), "shutdown": {**self.shutdown_status, "wait_timeouts": self.shutdown_wait_timeouts},
            "fabric": self.fabric.snapshot(),
            "tpad": self.tpad.diagnostics(),
            "synthetic_ingress": (
                self.synthetic_ingress.diagnostics() if self.synthetic_ingress is not None
                else {"enabled": False}
            ),
            "process_telemetry": self._process_collector_diagnostics(),
            "tpad_dataset": {
                "enabled": self.cfg.tpad_dataset.enabled,
                "directory": (
                    str(self.tpad_dataset_recorder.directory)
                    if self.tpad_dataset_recorder is not None else None
                ),
                "diagnostics": (
                    self.tpad_dataset_recorder.diagnostics()
                    if self.tpad_dataset_recorder is not None else None
                ),
            },
            "context": self.context.snapshot(),
            "detection": self.detection.snapshot(),
            "incidents": {**self.incidents.snapshot(), "listener_errors": self.incidents.listener_errors},
            "policy": {"decisions": len(self.policy.decisions), "mode": self.cfg.policy.enforcement.mode,
                       "listener_errors": self.policy.listener_errors},
            "storage": {"path": self.storage.path, **self.storage.counts(), "delivery": self.storage.delivery_status()},
        }
