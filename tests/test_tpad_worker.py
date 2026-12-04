from datetime import datetime, timezone
import threading
import time

import pytest

from sentinel.fabric import EventFabric, STAGE_CONTEXT, STAGE_DETECTION, STAGE_TPAD
from sentinel.schema import EventType, SecurityEvent
from sentinel.tpad.worker import TpadWorker


def make_event(pid: int = 100) -> SecurityEvent:
    return SecurityEvent(
        event_type=EventType.FILE_ACCESSED,
        pid=pid,
        process_name="python",
        source="test",
        target="/etc/hosts",
        timestamp=datetime.now(timezone.utc),
        metadata={"starttime": 1234},
    )


def wait_for(predicate, timeout: float = 2.0) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.01)
    assert predicate()


def test_subscribes_between_context_and_detection_stages():
    fabric = EventFabric()
    worker = TpadWorker()
    seen = []

    fabric.subscribe("context-test", lambda event: seen.append("context"), stage=STAGE_CONTEXT)
    worker.start(fabric)
    fabric.subscribe("detection-test", lambda event: seen.append("detection"), stage=STAGE_DETECTION)

    assert worker.subscription_id is not None
    subs = fabric.subscriptions()
    tpad_sub = next(sub for sub in subs if sub.name == "tpad")
    assert tpad_sub.stage == STAGE_TPAD
    assert tpad_sub.causal is True
    assert worker.stop()


def test_usef_handler_enqueues_and_worker_processes():
    fabric = EventFabric()
    worker = TpadWorker()
    worker.start(fabric)

    assert fabric.publish(make_event())
    fabric.dispatch()

    wait_for(lambda: worker.diagnostics()["events_processed"] == 1)
    records = worker.buffer.snapshot()
    assert len(records) == 1
    assert records[0].first_seq == 0
    assert worker.stop()


def test_queue_saturation_is_counted_without_blocking_submit():
    entered = threading.Event()
    release = threading.Event()

    class BlockingBuffer:
        def add(self, event, seq):
            entered.set()
            assert release.wait(2)

    fabric = EventFabric()
    worker = TpadWorker(BlockingBuffer(), queue_capacity=1)
    worker.start(fabric)
    assert worker.submit(make_event(1))
    assert entered.wait(1)
    assert worker.submit(make_event(2))
    assert worker.submit(make_event(3)) is False
    assert worker.diagnostics()["queue_dropped"] == 1

    release.set()
    wait_for(lambda: worker.diagnostics()["events_processed"] == 2)
    assert worker.stop()


def test_stop_stops_accepting_and_drains_by_default():
    fabric = EventFabric()
    worker = TpadWorker()
    worker.start(fabric)

    assert worker.submit(make_event())
    assert worker.stop(drain=True)
    assert worker.diagnostics()["events_processed"] == 1
    assert worker.submit(make_event()) is False


def test_stop_can_discard_pending_events():
    entered = threading.Event()
    release = threading.Event()

    class BlockingBuffer:
        def add(self, event, seq):
            entered.set()
            assert release.wait(2)

    fabric = EventFabric()
    worker = TpadWorker(BlockingBuffer(), queue_capacity=3)
    worker.start(fabric)
    assert worker.submit(make_event(1))
    assert entered.wait(1)
    assert worker.submit(make_event(2))
    result = []

    stopper = threading.Thread(target=lambda: result.append(worker.stop(drain=False)))
    stopper.start()
    wait_for(lambda: worker.diagnostics()["shutdown_discarded"] == 1)
    release.set()
    stopper.join(2)
    assert result == [True]


def test_invalid_configuration_and_double_start():
    with pytest.raises(ValueError):
        TpadWorker(queue_capacity=0)

    fabric = EventFabric()
    worker = TpadWorker()
    worker.start(fabric)
    with pytest.raises(RuntimeError):
        worker.start(fabric)
    assert worker.stop()



def test_queue_saturation_does_not_block_downstream_subscribers():
    entered = threading.Event()
    release = threading.Event()

    class BlockingBuffer:
        def add(self, event, seq):
            if event.pid == 1:
                entered.set()
                assert release.wait(2)

    fabric = EventFabric()
    worker = TpadWorker(BlockingBuffer(), queue_capacity=1)
    downstream = []
    worker.start(fabric)
    fabric.subscribe(
        "detection-test",
        lambda event: downstream.append(event.pid),
        stage=STAGE_DETECTION,
    )

    assert fabric.publish(make_event(1))
    fabric.dispatch()
    assert entered.wait(1)

    assert fabric.publish(make_event(2))
    assert fabric.publish(make_event(3))
    fabric.dispatch()

    # TPAD's bounded queue drops one event, but USEF still fans out all
    # three events to the later Detection stage.
    assert downstream == [1, 2, 3]
    assert worker.diagnostics()["queue_dropped"] == 1

    release.set()
    assert worker.stop(drain=True)


def test_processing_error_does_not_stop_worker_or_downstream_subscribers():
    class SometimesFailingBuffer:
        def __init__(self):
            self.processed = []

        def add(self, event, seq):
            if event.pid == 1:
                raise RuntimeError("simulated TPAD processing failure")
            self.processed.append(event.pid)

    fabric = EventFabric()
    buffer = SometimesFailingBuffer()
    worker = TpadWorker(buffer)
    downstream = []
    worker.start(fabric)
    fabric.subscribe(
        "detection-test",
        lambda event: downstream.append(event.pid),
        stage=STAGE_DETECTION,
    )

    assert fabric.publish(make_event(1))
    assert fabric.publish(make_event(2))
    fabric.dispatch()

    wait_for(lambda: worker.diagnostics()["processing_errors"] == 1)
    wait_for(lambda: worker.diagnostics()["events_processed"] == 1)

    assert downstream == [1, 2]
    assert buffer.processed == [2]
    assert worker.stop(drain=True)
