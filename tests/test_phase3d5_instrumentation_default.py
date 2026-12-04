"""Phase 3D.5 closure: detailed performance instrumentation is OFF by default at the production runtime boundary
(SentinelConfig -> build_collectors), explicitly selectable in both directions, explicit in every benchmark path,
and functionally neutral. Precedence: runtime config value (default False) > ProcessEventCollector constructor
default (True, kept for API compatibility and benchmark/test callers that construct the collector directly)."""
import re
import sys
from pathlib import Path

import pytest

from sentinel.collectors import CollectorStatus, ProcessEventCollector
from sentinel.collectors import proc_connector as pc
from sentinel.config import ProcessEventsCollectorConfig, SentinelConfig
from sentinel.runtime import build_collectors

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts" / "native_validation"))
import phase3d5_synthetic_probes as probes  # noqa: E402

ESSENTIAL = ("loss_events", "queue_dropped", "events_received", "emitted_observations", "enrichment_attempts",
             "enrichment_identity", "lifecycle", "duplicates_suppressed", "shutdown", "tracked")


def runtime_event_collector(proc_root, **pe):
    cfg = SentinelConfig.model_validate({"collectors": {
        "process": {"proc_root": str(proc_root)},
        "process_events": {"enabled": True, **pe}}})
    [c] = [x for x in build_collectors(cfg) if isinstance(x, ProcessEventCollector)]
    return c


@pytest.fixture
def proc(tmp_path):
    return probes.proc_tree(tmp_path, "proc")


def test_config_default_is_off():
    assert ProcessEventsCollectorConfig().performance_instrumentation is False
    assert SentinelConfig().collectors.process_events.performance_instrumentation is False


def test_normal_production_construction_is_off_and_reports_unavailable(proc):
    c = runtime_event_collector(proc)
    assert c._perf is None
    d = c.diagnostics()
    assert d["perf"] == {"enabled": False, "status": "unavailable"}      # not measured zeros
    for k in ESSENTIAL:
        assert k in d, k


@pytest.mark.parametrize("value", [True, False])
def test_explicit_on_and_off_via_config(proc, value):
    c = runtime_event_collector(proc, performance_instrumentation=value)
    assert (c._perf is not None) is value
    assert c.diagnostics()["perf"]["enabled"] is value


def test_constructor_default_unchanged_and_explicit_both_ways(proc):
    assert ProcessEventCollector(proc)._perf is not None                 # API compatibility (documented)
    assert ProcessEventCollector(proc, instrument=True)._perf is not None
    assert ProcessEventCollector(proc, instrument=False)._perf is None


def test_native_benchmark_configurations_remain_explicit():
    sh = (ROOT / "scripts/native_validation/phase3d5_native_comparison.sh").read_text()
    m = re.search(r"case \$cfg in (.*?) esac", sh, re.S)
    mapping = dict(re.findall(r"([ABCD])\) tree=\w+; instr=(on|off)", m.group(1)))
    assert mapping == {"A": "on", "B": "on", "C": "off", "D": "off"}
    assert '--collector-instrumentation "$instr"' in sh
    harness = (ROOT / "scripts/native_validation/phase3d2_harness.py").read_text()
    assert 'COLLECTOR_KW["instrument"] = args.collector_instrumentation == "on"' in harness


def _observe(proc, instrument):
    c = ProcessEventCollector(proc, socket_factory=probes.FakeSock, spawn_probe=probes.Child,
                              self_test_timeout_s=0.5, instrument=instrument)
    assert c.availability()[0]
    c.health.status = CollectorStatus.RUNNING
    for i in range(6):
        pid = 7100 + i
        probes.make_proc(proc, pid, 100, f"f{i}", pid, f"/bin/f{i}")
        c.ingest(pc.encode_fork(100, pid, 10 + 3 * i) + pc.encode_exec(pid, 11 + 3 * i))
        c.ingest(pc.encode_exit(pid, 12 + 3 * i))
    obs = c.poll()
    d = c.diagnostics()
    return ([(o.kind, o.data["pid"], o.data.get("name"), o.data.get("exe"), o.data.get("enrichment"))
             for o in obs], {k: d[k] for k in ("emitted_observations", "enrichment_attempts", "loss_events",
                                               "queue_dropped", "lifecycle")})


def test_functional_results_independent_of_instrumentation(tmp_path):
    on = _observe(probes.proc_tree(tmp_path, "on"), True)
    off = _observe(probes.proc_tree(tmp_path, "off"), False)
    assert on == off and len(on[0]) == 12
