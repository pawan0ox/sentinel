import pytest

from sentinel.config import DetectionConfig
from sentinel.context import ContextEngine
from sentinel.detection import DetectionEngine, Severity
from sentinel.schema import EventType

from .conftest import ev, proc

OUT = {"direction": "outbound", "proto": "tcp"}


class Harness:
    def __init__(self, **cfg):
        self.ctx = ContextEngine()
        self.det = DetectionEngine(DetectionConfig(**cfg), self.ctx)
        self.found = []
        self.det.add_listener(self.found.append)
        self.feed(proc(1, 0, "systemd", uid=0, event_type=EventType.PROCESS_OBSERVED),
                  proc(100, 1, "bash", event_type=EventType.PROCESS_OBSERVED))

    def feed(self, *events):
        for e in events:
            self.ctx.handle(e)
            self.det.handle(e)
        return self

    def rules(self):
        return [d.rule_id for d in self.found]


def usb(t):
    return ev(EventType.USB_CONNECTED, t, target="usb:0781:5567:ABC", metadata={"idVendor": "0781"})


def net(pid, t, scope="public", target="203.0.113.9:4444", name=None):
    return ev(EventType.NETWORK_CONNECTION, t, pid=pid, target=target, process_name=name,
              metadata={**OUT, "remote_scope": scope})


# --- SEN-001 -------------------------------------------------------------------
def test_usb_shell_network_sequence():
    h = Harness()
    h.feed(usb(10), proc(200, 100, "sh", t=20), proc(201, 200, "curl", t=21), net(201, 22))
    d = [x for x in h.found if x.rule_id == "SEN-001"][0]
    assert d.anchor_pid == 200 and d.severity is Severity.HIGH
    assert set(d.indicators) == {"usb_activity", "suspicious_process", "suspicious_network"}
    confs = [l.confidence.value for l in d.links]
    assert confs == ["temporal", "inferred"]  # USB->shell is only temporal; shell->socket via descendant
    assert 0 < d.confidence < 1


def test_usb_rule_requires_order_and_window():
    h = Harness(sequence_window_seconds=60)
    h.feed(proc(200, 100, "sh", t=5), usb(10), net(200, 12))   # shell started BEFORE usb
    h.feed(usb(100), proc(300, 100, "sh", t=200), net(300, 201))  # shell too long after usb
    assert "SEN-001" not in h.rules()


def test_usb_rule_removable_media_path_is_inferred():
    h = Harness(removable_media_prefixes=["/media/"])
    h.feed(usb(10), proc(200, 100, "bash", t=11, cmdline="bash /media/stick/run.sh"), net(200, 12, scope="private"))
    d = [x for x in h.found if x.rule_id == "SEN-001"][0]
    assert [l.confidence.value for l in d.links] == ["inferred", "observed"]


# --- SEN-002 -------------------------------------------------------------------
def test_untrusted_privilege_sensitive_file_chain():
    h = Harness()
    h.feed(proc(300, 100, "dropper", t=1, exe="/tmp/dropper"),
           ev(EventType.PRIVILEGE_CHANGE, 2, pid=300, process_name="dropper",
              metadata={"from_uid": 1000, "to_uid": 0, "mechanism": "credential_change"}),
           ev(EventType.FILE_MODIFIED, 3, target="/etc/passwd", metadata={"attribution": "none"}))
    d = [x for x in h.found if x.rule_id == "SEN-002"][0]
    assert d.severity is Severity.CRITICAL
    assert [l.confidence.value for l in d.links] == ["observed", "observed", "temporal"]
    assert set(d.indicators) == {"suspicious_process", "privilege_change", "sensitive_file_access"}


def test_sensitive_file_without_untrusted_privileged_process_does_not_fire():
    h = Harness()
    h.feed(proc(300, 100, "sudo", t=1, exe="/usr/bin/sudo"),
           ev(EventType.PRIVILEGE_CHANGE, 2, pid=300, process_name="sudo", metadata={"from_uid": 1000, "to_uid": 0}),
           ev(EventType.FILE_MODIFIED, 3, target="/etc/passwd"))
    assert "SEN-002" not in h.rules()


def test_file_before_privilege_change_is_not_temporally_linked():
    h = Harness()
    h.feed(proc(300, 100, "dropper", t=1, exe="/tmp/dropper"),
           ev(EventType.FILE_MODIFIED, 2, target="/etc/shadow"),
           ev(EventType.PRIVILEGE_CHANGE, 3, pid=300, process_name="dropper", metadata={"from_uid": 1000, "to_uid": 0}))
    assert "SEN-002" not in h.rules()


# --- SEN-003 -------------------------------------------------------------------
def test_service_spawns_shell():
    h = Harness()
    h.feed(proc(400, 1, "nginx", uid=33, event_type=EventType.PROCESS_OBSERVED),
           proc(401, 400, "sh", t=1, uid=33), proc(402, 401, "whoami", t=2, uid=33))
    ds = [x for x in h.found if x.rule_id == "SEN-003"]
    assert [d.process_name for d in ds] == ["sh", "whoami"]
    assert ds[0].links[0].confidence.value == "observed" and ds[1].links[0].confidence.value == "inferred"


def test_normal_shell_does_not_trigger_service_rule():
    h = Harness()
    h.feed(proc(401, 100, "sh", t=1), proc(402, 401, "whoami", t=2))
    assert "SEN-003" not in h.rules()


# --- SEN-004 -------------------------------------------------------------------
def test_mass_file_modification_threshold():
    h = Harness(mass_modification_threshold=10, mass_modification_window_seconds=5)
    for i in range(9):
        h.feed(ev(EventType.FILE_MODIFIED, i * 0.1, target=f"/data/f{i}", metadata={"watch_root": "/data"}))
    assert "SEN-004" not in h.rules()
    h.feed(ev(EventType.FILE_MODIFIED, 1.0, target="/data/f9", metadata={"watch_root": "/data"}))
    d = [x for x in h.found if x.rule_id == "SEN-004"][0]
    assert d.anchor_pid is None and d.links[1].confidence.value == "temporal"


def test_repeated_writes_to_same_file_are_not_mass_modification():
    h = Harness(mass_modification_threshold=5)
    for i in range(50):
        h.feed(ev(EventType.FILE_MODIFIED, i * 0.01, target="/data/log", metadata={"watch_root": "/data"}))
    assert "SEN-004" not in h.rules()


# --- SEN-005 / 006 / 007 -------------------------------------------------------
def test_shell_external_connection_and_loopback_lab_mode():
    h = Harness()
    h.feed(proc(500, 100, "nc", t=1), net(500, 2, scope="loopback", target="127.0.0.1:9"))
    assert "SEN-005" not in h.rules()
    h2 = Harness(include_loopback_as_external=True)
    h2.feed(proc(500, 100, "nc", t=1), net(500, 2, scope="loopback", target="127.0.0.1:9"))
    assert "SEN-005" in h2.rules()


def test_untrusted_exec_and_unexpected_privilege():
    h = Harness()
    h.feed(proc(600, 100, "x", t=1, exe="/dev/shm/x"),
           ev(EventType.PRIVILEGE_CHANGE, 2, pid=600, process_name="x", metadata={"from_uid": 1000, "to_uid": 0}),
           ev(EventType.PRIVILEGE_CHANGE, 3, pid=601, process_name="sudo", metadata={"from_uid": 1000, "to_uid": 0}))
    assert h.rules().count("SEN-006") == 1
    assert [d.process_name for d in h.found if d.rule_id == "SEN-007"] == ["x"]


# --- engine behaviour ----------------------------------------------------------
def test_dedup_suppresses_identical_and_forwards_new_evidence():
    h = Harness()
    h.feed(proc(600, 100, "x", t=1, exe="/tmp/x"))
    e = proc(600, 100, "x", t=1.5, exe="/tmp/x")
    n_before = len(h.found)
    h.det.handle(e)  # same dedup key, new event id -> forwarded as update
    assert len(h.found) == n_before + 1
    h.det.handle(e)  # identical evidence -> suppressed
    assert len(h.found) == n_before + 1 and h.det.suppressed == 1


def test_rule_error_isolation_and_disable():
    h = Harness(disabled_rules=["SEN-006"])
    assert "SEN-006" not in [r.rule_id for r in h.det.rules]

    class Boom:
        rule_id = "BOOM"
        triggers = frozenset({EventType.PROCESS_CREATED})

        def evaluate(self, *a):
            raise RuntimeError("x")

    h.det.rules.insert(0, Boom())
    h.feed(proc(401, 100, "sh", t=1))
    assert h.det.rule_errors == {"BOOM": 1}


def test_privilege_drop_does_not_trigger_untrusted_privilege_rule():
    """Audit K3: root->user drop by an untrusted-location binary is not 'privilege gained'."""
    h = Harness()
    h.feed(proc(300, 100, "dropper", t=1, exe="/tmp/dropper", uid=0),
           ev(EventType.PRIVILEGE_CHANGE, 2, pid=300, process_name="dropper",
              metadata={"from_uid": 0, "to_uid": 1000, "direction": "drop"}),
           ev(EventType.FILE_MODIFIED, 3, target="/etc/passwd"))
    assert "SEN-002" not in h.rules() and "SEN-007" not in h.rules()


def test_usb_rule_tolerates_clock_skew_between_procfs_and_poll_time():
    """Audit D1: procfs start time (btime, 1 s granularity) may precede the USB poll stamp slightly."""
    h = Harness()
    h.feed(usb(10.0), proc(200, 100, "sh", t=9.4), net(200, 12))   # shell 'starts' 0.6 s before USB stamp
    d = [x for x in h.found if x.rule_id == "SEN-001"]
    assert d and "order uncertain" in d[0].links[0].description and d[0].links[0].confidence.value == "temporal"
    h2 = Harness(clock_skew_tolerance_seconds=0)
    h2.feed(usb(10.0), proc(200, 100, "sh", t=9.4), net(200, 12))
    assert "SEN-001" not in h2.rules()


@pytest.mark.parametrize("batch_size", [1, 2, 1000])
def test_chronological_sequence_detected_regardless_of_priority_and_batching(batch_size):
    """Priority (privilege change = HIGH) must not cause the SEN-002 chain to be missed."""
    from sentinel.config import SentinelConfig
    from sentinel.runtime import SentinelRuntime
    from sentinel.storage import Storage
    rt = SentinelRuntime(SentinelConfig(), collectors=[], storage=Storage(":memory:"))
    for e in (proc(1, 0, "systemd", uid=0, event_type=EventType.PROCESS_OBSERVED),
              proc(100, 1, "bash", event_type=EventType.PROCESS_OBSERVED),
              proc(300, 100, "dropper", t=1, exe="/tmp/dropper"),
              ev(EventType.PRIVILEGE_CHANGE, 2, pid=300, process_name="dropper",
                 metadata={"from_uid": 1000, "to_uid": 0, "direction": "elevation"}),
              ev(EventType.FILE_MODIFIED, 3, target="/etc/passwd")):
        rt.fabric.publish(e)
    rt.fabric.dispatch(batch_size=batch_size)
    incs = rt.incidents.incidents.values()
    assert len(incs) == 1 and "SEN-002" in next(iter(incs)).rule_ids


def test_mass_modification_is_linear_and_emits_bounded_updates():
    """Audit B4: SEN-004 rescanned the whole context window per file event (quadratic during a burst)."""
    import time as _t
    h = Harness(mass_modification_threshold=20, mass_modification_window_seconds=10)
    events = [ev(EventType.FILE_MODIFIED, i * 0.001, target=f"/data/f{i}", metadata={"watch_root": "/data"})
              for i in range(5000)]
    t0 = _t.perf_counter()
    h.feed(*events)
    assert _t.perf_counter() - t0 < 3.0
    n = h.rules().count("SEN-004")
    assert 1 <= n <= 5000 // 20  # once at threshold, then at most once per further 20 distinct files


def test_mass_modification_window_slides():
    h = Harness(mass_modification_threshold=10, mass_modification_window_seconds=5)
    for i in range(9):
        h.feed(ev(EventType.FILE_MODIFIED, i, target=f"/d/f{i}", metadata={"watch_root": "/d"}))  # spread over 9 s
    h.feed(ev(EventType.FILE_MODIFIED, 9, target="/d/f9", metadata={"watch_root": "/d"}))
    assert "SEN-004" not in h.rules()  # only ~6 within any 5 s window
