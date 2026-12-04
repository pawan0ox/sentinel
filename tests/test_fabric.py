import threading

import pytest

from sentinel.fabric import STAGE_CONTEXT, STAGE_DETECTION, EventFabric
from sentinel.schema import EventCategory, EventType, Priority

from .conftest import ev


def test_multiple_consumers_receive_same_event():
    f = EventFabric()
    a, b = [], []
    f.subscribe("a", a.append)
    f.subscribe("b", b.append)
    e = ev(EventType.FILE_MODIFIED)
    f.publish(e)
    assert f.dispatch() == 1
    assert a == [e] and b == [e]


def test_filtering_by_type_category_priority_predicate():
    f = EventFabric()
    by_type, by_cat, by_prio, by_pred = [], [], [], []
    f.subscribe("t", by_type.append, event_types=[EventType.PROCESS_CREATED])
    f.subscribe("c", by_cat.append, categories=[EventCategory.FILE])
    f.subscribe("p", by_prio.append, min_priority=Priority.HIGH)
    f.subscribe("x", by_pred.append, predicate=lambda e: e.pid == 7)
    f.publish(ev(EventType.PROCESS_CREATED, pid=7))
    f.publish(ev(EventType.FILE_CREATED))
    f.publish(ev(EventType.PRIVILEGE_CHANGE, pid=8))
    f.dispatch()
    assert [e.event_type for e in by_type] == [EventType.PROCESS_CREATED]
    assert [e.event_type for e in by_cat] == [EventType.FILE_CREATED]
    assert [e.event_type for e in by_prio] == [EventType.PRIVILEGE_CHANGE]
    assert [e.pid for e in by_pred] == [7]


def test_priority_order_then_fifo():
    f = EventFabric()
    got = []
    f.subscribe("s", got.append)
    low = ev(EventType.PROCESS_OBSERVED, pid=1)
    n1 = ev(EventType.FILE_MODIFIED, pid=2)
    hi = ev(EventType.PRIVILEGE_CHANGE, pid=3)
    n2 = ev(EventType.FILE_MODIFIED, pid=4)
    for e in (low, n1, hi, n2):
        f.publish(e)
    f.dispatch()
    assert [e.pid for e in got] == [3, 2, 4, 1]


def test_stage_ordering():
    f = EventFabric()
    order = []
    f.subscribe("det", lambda e: order.append("det"), stage=STAGE_DETECTION)
    f.subscribe("ctx", lambda e: order.append("ctx"), stage=STAGE_CONTEXT)
    f.publish(ev(EventType.FILE_MODIFIED))
    f.dispatch()
    assert order == ["ctx", "det"]


def test_causal_consumer_gets_publish_order_and_stage_completes_batch_first():
    f = EventFabric()
    log = []
    f.subscribe("ctx", lambda e: log.append(("ctx", e.pid)), stage=STAGE_CONTEXT, causal=True)
    f.subscribe("det", lambda e: log.append(("det", e.pid)), stage=STAGE_DETECTION)
    f.publish(ev(EventType.PROCESS_CREATED, pid=1))   # cause (NORMAL)
    f.publish(ev(EventType.PRIVILEGE_CHANGE, pid=2))  # effect (HIGH)
    f.dispatch()
    assert log == [("ctx", 1), ("ctx", 2), ("det", 2), ("det", 1)]


def test_causal_order_holds_across_batch_boundaries():
    """Audit B1: a later HIGH event must not overtake earlier causes when backlog > batch_size."""
    f = EventFabric()
    seen = []
    f.subscribe("ctx", lambda e: seen.append(e.pid), stage=STAGE_CONTEXT, causal=True)
    for i in range(3):
        f.publish(ev(EventType.FILE_MODIFIED, pid=i))
    f.publish(ev(EventType.PRIVILEGE_CHANGE, pid=99))
    assert f.dispatch(batch_size=2) == 4
    assert seen == [0, 1, 2, 99]


@pytest.mark.parametrize("batch_size,max_events", [(1, None), (2, None), (3, 5), (1000, 1), (7, 7)])
def test_every_popped_event_is_delivered_exactly_once(batch_size, max_events):
    f = EventFabric()
    got = []
    f.subscribe("s", lambda e: got.append(e.pid))
    for i in range(10):
        f.publish(ev(EventType.PRIVILEGE_CHANGE if i % 3 == 0 else EventType.FILE_MODIFIED, pid=i))
    n = f.dispatch(max_events=max_events, batch_size=batch_size)
    assert len(got) == n == len(set(got)) and f.pending == 10 - n
    f.dispatch()
    assert sorted(got) == list(range(10))


def test_accounting_invariant_under_overflow_and_failures():
    f = EventFabric(max_buffer=50, quarantine_after=0)
    f.subscribe("bad", lambda e: 1 / 0)
    ok = []
    f.subscribe("ok", ok.append)
    for i in range(500):
        f.publish(ev(EventType.PRIVILEGE_CHANGE if i % 4 == 0 else EventType.FILE_MODIFIED, pid=i))
        if i % 97 == 0:
            f.dispatch(max_events=10)
    s = f.stats
    assert s.published == s.dispatched + s.dropped + f.pending
    f.dispatch()
    assert s.published == s.dispatched + s.dropped and len(ok) == s.dispatched  # failures never cost delivery to others


def test_overflow_eviction_is_constant_time():
    """Audit B2: eviction used to heapify the whole buffer on every publish (~1.3k events/s when full)."""
    import time as _t
    f = EventFabric(max_buffer=10_000)
    for i in range(10_000):
        f.publish(ev(EventType.PROCESS_OBSERVED, pid=i))
    hi = [ev(EventType.PRIVILEGE_CHANGE, pid=i) for i in range(5_000)]
    t0 = _t.perf_counter()
    for e in hi:
        f.publish(e)
    assert _t.perf_counter() - t0 < 0.5
    assert f.pending == 10_000 and f.stats.dropped == 5_000


def test_error_isolation_and_quarantine():
    f = EventFabric(quarantine_after=3)
    good = []

    def bad(e):
        raise RuntimeError("boom")

    f.subscribe("bad", bad)
    f.subscribe("good", good.append)
    for _ in range(5):
        f.publish(ev(EventType.FILE_MODIFIED))
    f.dispatch()
    assert len(good) == 5
    snap = {s["name"]: s for s in f.snapshot()["subscribers"]}
    assert snap["bad"]["errors"] == 3 and snap["bad"]["enabled"] is False
    assert "boom" in snap["bad"]["last_error"]


def test_buffer_backpressure_evicts_lowest_priority():
    f = EventFabric(max_buffer=2)
    assert f.publish(ev(EventType.PROCESS_OBSERVED, pid=1))
    assert f.publish(ev(EventType.FILE_MODIFIED, pid=2))
    assert not f.publish(ev(EventType.PROCESS_OBSERVED, pid=3))  # low prio, buffer full -> dropped
    assert f.publish(ev(EventType.PRIVILEGE_CHANGE, pid=4))      # evicts pid 1
    got = []
    f.subscribe("s", got.append)
    f.dispatch()
    assert [e.pid for e in got] == [4, 2]
    assert f.stats.dropped == 2


def test_unsubscribe_and_reentrant_publish():
    f = EventFabric()
    got = []

    def h(e):
        got.append(e.pid)
        if e.pid == 1:
            f.publish(ev(EventType.FILE_MODIFIED, pid=2))  # derived event published during dispatch

    sid = f.subscribe("s", h)
    f.publish(ev(EventType.FILE_MODIFIED, pid=1))
    f.dispatch()
    assert got == [1, 2]
    assert f.unsubscribe(sid)
    f.publish(ev(EventType.FILE_MODIFIED, pid=3))
    f.dispatch()
    assert got == [1, 2]


def test_rejects_non_events_and_threaded_publish():
    f = EventFabric()
    with pytest.raises(TypeError):
        f.publish({"event_type": "x"})
    threads = [threading.Thread(target=lambda: [f.publish(ev(EventType.FILE_MODIFIED)) for _ in range(200)]) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert f.pending == 800
    assert f.dispatch() == 800
