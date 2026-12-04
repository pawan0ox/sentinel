"""Phase 3D.6 native preparation contracts: planner bounds, real synthetic-writer aggregation, and null semantics."""
from __future__ import annotations

import json
import hashlib
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "native_validation"))

import phase3d6_fault_injection as fault  # noqa: E402
from phase3d6_native_aggregate import aggregate_fault_results  # noqa: E402
from phase3d6_native_plan import build_plan  # noqa: E402
from phase3d6_native_runner import execute, verify_source  # noqa: E402


def test_full_native_plan_is_bounded_and_balanced(tmp_path):
    plan = build_plan(tmp_path, repetitions=5, seed=1234, max_children=100)
    repeated = build_plan(tmp_path, repetitions=5, seed=1234, max_children=100)
    different_seed = build_plan(tmp_path, repetitions=5, seed=1235, max_children=100)
    assert plan["planned_native_invocation_count"] == 33
    assert plan["planned_synthetic_campaign_count"] == 19
    assert plan["planned_commands"] == 55  # 33 native + 19 synthetic + 2 preflight + 1 regression
    assert plan["estimated_peak_live_children"] == 100
    assert plan["estimated_native_process_creations"] == 7785
    assert len([x for x in plan["native_runs"] if x["experiment"] == "E3"]) == 15
    assert plan["execution_classification"] == "planned_only_until_runner_executes_on_native_kali"
    assert plan["randomization"]["execution_order"] == repeated["randomization"]["execution_order"]
    assert plan["randomization"]["execution_order"] != different_seed["randomization"]["execution_order"]


def test_runner_plan_only_never_claims_native_acceptance(tmp_path):
    from argparse import Namespace

    args = Namespace(mode="plan-only", experiment="E1", repo=str(ROOT), out_root=str(tmp_path),
                     repetitions=5, seed=1234, max_children=100, python=sys.executable,
                     command_timeout=900, max_duration=3600)
    code, out = execute(args)
    plan = json.loads((out / "plan.json").read_text(encoding="utf-8"))
    assert code == 0
    assert plan["selected_experiments"] == ["E1"]
    assert plan["execution_classification"] == "dry_run_non_acceptance"
    assert plan["native_verification_performed"] is False


def test_native_candidate_manifest_verification_detects_tampering_and_path_escape(tmp_path):
    repo = tmp_path / "candidate"
    source = repo / "sentinel" / "probe.py"
    source.parent.mkdir(parents=True)
    source.write_text("value = 1\n", encoding="utf-8")
    manifest = repo / "scripts" / "native_validation" / "phase3d6_native_candidate_manifest.sha256"
    manifest.parent.mkdir(parents=True)
    digest = hashlib.sha256(source.read_bytes()).hexdigest()
    manifest.write_text(f"{digest}  sentinel/probe.py\n", encoding="ascii")
    assert verify_source(repo)["status"] == "pass"
    source.write_text("value = 2\n", encoding="utf-8")
    assert verify_source(repo)["failures"][0]["status"] == "hash_mismatch"
    manifest.write_text(f"{digest}  ../outside.py\n", encoding="ascii")
    assert verify_source(repo)["failures"][0]["status"] == "invalid_manifest"


def test_real_fault_harness_output_is_consumed_by_native_aggregator(tmp_path):
    out = tmp_path / "phase3d6-fi"
    result = fault.run_campaign(out, scenario="all", seed=77, workload_size=4, repetitions=1,
                               timeout_s=15, loss_indications=10, queue_capacity=2,
                               resource_counts=(2, 4))
    assert result["status"] == "pass"
    aggregate = aggregate_fault_results(out / "phase3d6_fault_results.json")
    raw_rows = json.loads((out / "phase3d6_fault_results.json").read_text(encoding="utf-8"))["results"]
    expected_queue_drops = sum(
        ((row.get("observed") or {}).get("queue") or {}).get("dropped", 0)
        for row in raw_rows if isinstance(row.get("observed"), dict))
    assert aggregate["status"] == "pass"
    assert aggregate["scenario_count"] == len(result["results"])
    assert aggregate["ground_truth_evaluation"]["fabricated_lifecycle_observations"] == 0
    assert aggregate["ground_truth_evaluation"]["incorrect_merges"] is None
    assert aggregate["queue_drops_total"] == expected_queue_drops > 0
    assert (out / "phase3d6_fault_results.sha256").is_file()
    assert list((out / "scenarios").glob("*.ground_truth.json"))


def test_aggregator_keeps_missing_measurements_null_and_failed_campaign_incomplete(tmp_path):
    path = tmp_path / "fault.json"
    path.write_text(json.dumps({"schema": "phase3d6-fault-results-v1", "status": "unsupported",
                               "results": []}), encoding="utf-8")
    aggregate = aggregate_fault_results(path)
    assert aggregate["status"] == "incomplete"
    assert aggregate["ground_truth_evaluation"]["incorrect_merges"] is None
    assert aggregate["resource_peak_bytes"] is None
    assert aggregate["queue_drops_total"] is None


def test_registry_claim_waiting_across_boundary_cannot_seed_pid_match():
    registry = fault.ProcessIdentityRegistry()
    origin = registry.continuity_generation()
    ready, release = threading.Event(), threading.Event()
    emitted = []

    def delayed_claim():
        ready.set()
        assert release.wait(2)
        emitted.append(registry.claim("create", 8123, None, continuity_generation=origin,
                                      source="delayed_event"))

    worker = threading.Thread(target=delayed_claim, name="delayed-registry-claim")
    worker.start()
    assert ready.wait(2)
    new_generation = registry.continuity_boundary("fault-test")
    release.set()
    worker.join(2)
    assert not worker.is_alive()
    assert emitted == [True]
    assert registry.claim("create", 8123, 9081, continuity_generation=new_generation, source="poller")
    snap = registry.snapshot()
    assert snap["stale_provenance_claims"] == 1
    assert snap["suppressed"] == 0


def test_truncated_datagram_prefix_keeps_pre_boundary_registry_provenance(tmp_path):
    for event_first in (True, False):
        case_root = tmp_path / ("event-first" if event_first else "poller-first")
        case_root.mkdir()
        root = fault._proc_root(case_root)
        registry = fault.ProcessIdentityRegistry()
        collector = fault._new_collector(root, registry)
        stop = threading.Event()
        pid = 81_230 if event_first else 81_231

        class TruncatedSocket:
            last_truncated = False

            def __init__(self):
                self.first = True

            def recv(self, _timeout):
                if self.first:
                    self.first = False
                    self.last_truncated = True
                    return fault.pc.encode_fork(100, pid, 10) + fault.pc.encode_exec(pid, 11)
                stop.set()
                return None

            def close(self):
                pass

        collector._session = 1
        collector._listen(1, stop, TruncatedSocket())
        assert collector._transport_epoch == 1
        assert registry.continuity_generation() == 1
        assert len(collector._out) == 1
        assert collector._out[0].continuity_generation == 0
        if not event_first:
            assert registry.claim("create", pid, 90_000 + pid, continuity_generation=1, source="poller")
        emitted = collector.poll()
        if event_first:
            assert registry.claim("create", pid, 90_000 + pid, continuity_generation=1, source="poller")
        assert len(emitted) == 1 and emitted[0].data["starttime"] is None
        assert registry.snapshot()["stale_provenance_claims"] == 1


def test_multiple_queued_facts_and_exit_keep_pre_boundary_provenance(tmp_path):
    root = fault._proc_root(tmp_path)
    registry = fault.ProcessIdentityRegistry()
    collector = fault._new_collector(root, registry)
    pids = (82_001, 82_002)
    for i, pid in enumerate(pids):
        collector.ingest(fault.pc.encode_fork(100, pid, 100 + 2 * i) +
                         fault.pc.encode_exec(pid, 101 + 2 * i))
    collector.ingest(fault.pc.encode_exit(82_003, 110))
    assert len(collector._out) == 3
    assert {p.continuity_generation for p in collector._out} == {0}
    collector._mark_loss("boundary with three queued facts", "transport_enobufs")
    for i, pid in enumerate(pids):
        assert registry.claim("create", pid, 91_000 + i, continuity_generation=1, source="poller")
    assert registry.claim("create", 82_003, 91_002, continuity_generation=1, source="poller")
    assert registry.claim("exit", 82_003, 91_002, continuity_generation=1, source="poller")
    emitted = collector.poll()
    assert len(emitted) == 3
    assert sum(o.kind == "proc.exit" for o in emitted) == 1
    assert all(o.data["starttime"] is None for o in emitted)
    assert registry.snapshot()["stale_provenance_claims"] == 3


def test_socket_reconnect_publishes_boundary_after_offline_reconciliation(tmp_path):
    root = fault._proc_root(tmp_path)
    registry = fault.ProcessIdentityRegistry()
    collector = fault._new_collector(root, registry)
    pid, starttime = 83_001, 93_001
    fault._make_proc(root, pid, 100, "reconnect-process", starttime)
    collector._tracks[pid] = fault.pe._Track(pid, starttime, None, None, collector.clock(), 1,
                                             created=True, transport_epoch=0, verified_epoch=0)
    failed = [threading.Event(), threading.Event()]
    at_retry_wait = [threading.Event(), threading.Event()]
    release_retry = [threading.Event(), threading.Event()]
    subscribed = threading.Event()
    connected = threading.Event()
    wake_receive = threading.Event()

    class StopGate:
        def __init__(self):
            self.stop = threading.Event()
            self.waits = 0

        def is_set(self):
            return self.stop.is_set()

        def set(self):
            self.stop.set()

        def wait(self, timeout=None):
            if self.waits < len(release_retry):
                index = self.waits
                self.waits += 1
                at_retry_wait[index].set()
                assert release_retry[index].wait(2)
                return self.stop.is_set()
            return self.stop.wait(timeout)

    class FailedSocket:
        def __init__(self, index):
            self.index = index
            self.closed = False

        def open(self):
            pass

        def recv(self, _timeout):
            failed[self.index].set()
            raise OSError("deterministic reconnect fault")

        def close(self):
            self.closed = True

    class ReconnectedSocket:
        def __init__(self):
            self.closed = False

        def open(self):
            subscribed.set()

        def recv(self, timeout):
            connected.set()
            wake_receive.wait(timeout)
            return None

        def close(self):
            self.closed = True

    made = []

    def socket_factory():
        sock = FailedSocket(len(made)) if len(made) < 2 else ReconnectedSocket()
        made.append(sock)
        return sock

    collector._socket_factory = socket_factory
    collector._session = 1
    stop = StopGate()
    listener = threading.Thread(target=collector._listen, args=(1, stop, None), daemon=True,
                                name="phase3d6-reconnect-contract")
    listener.start()

    for i in range(2):
        assert failed[i].wait(2)
        assert at_retry_wait[i].wait(2)
        assert collector._sock is None
        collector.poll()  # This verifies current tracked state while that socket interval is unavailable.
        diag = collector.loss_pressure_snapshot()
        assert diag["reconciliation"]["outcome"] == "complete"
        assert diag["recovery"]["reconciliation_connection_state_at_completion"] == "disconnected"
        assert diag["reconciliation"]["full_process_inventory_reconstructed"] is False
        assert diag["recovery"]["historical_continuity"] == "incomplete"
        release_retry[i].set()

    assert subscribed.wait(2)
    assert connected.wait(2)
    collector.poll()  # Successful subscription publishes a newer boundary after the offline pass.
    diag = collector.loss_pressure_snapshot()
    assert collector._transport_epoch == 4
    assert diag["reconciliation"]["completed_epoch"] == 4
    assert diag["recovery"]["reconciliation_connection_state_at_completion"] == "connected"
    assert diag["recovery"]["socket_resubscription_boundaries"] == 2
    assert registry.snapshot()["continuity_boundaries"] == 4
    stop.set()
    wake_receive.set()
    listener.join(2)
    assert not listener.is_alive()
    assert made[-1].closed

