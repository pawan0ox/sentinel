from contextlib import ExitStack
import json
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep

sys.path.insert(0, '/mnt/d/skills/sentinel')
from sentinel.collectors.network import NetworkCollector
from sentinel.config import SentinelConfig
from sentinel.runtime import SentinelRuntime

def workload(stack):
    listener = stack.enter_context(socket.socket(socket.AF_INET,socket.SOCK_STREAM))
    listener.bind(('127.0.0.1',0))
    listener.listen(1)
    client = stack.enter_context(socket.create_connection(listener.getsockname(),timeout=2))
    conn = stack.enter_context(listener.accept()[0])
    return {client.getsockname()[1], conn.getsockname()[1]}

def matches(rows, ports):
    return sum(o.kind == 'sock.connect' and {o.data['local_port'],o.data['remote_port']} == ports
               for o in rows)

def case(connection_before):
    with ExitStack() as stack:
        c=NetworkCollector(protocols=('tcp',))
        c.start()
        stack.callback(c.stop)
        if connection_before:
            ports=workload(stack)
        assert not c.poll()
        if not connection_before:
            ports=workload(stack)
        visible=sum(s.proto=='tcp' and s.state=='ESTABLISHED' and {s.local_port,s.remote_port}==ports
                    for s in c.read_sockets())
        hits=[matches(c.poll(),ports) for _ in range(3)]
        assert visible==2 and hits==([0,0,0] if connection_before else [2,0,0])
        return dict(visible=visible,hits=hits,polls=c.health.polls,errors=c.health.errors)

def race():
    with TemporaryDirectory() as stage, ExitStack() as stack:
        entered,released=Event(),Event()
        class Paused(NetworkCollector):
            def _poll(self):
                entered.set()
                if not released.wait(5): raise RuntimeError('gate timeout')
                return super()._poll()
        c=Paused(protocols=('tcp',))
        r=SentinelRuntime(SentinelConfig.model_validate({'storage':{'path':str(Path(stage)/'repro.db')},
             'collectors':{'poll_interval_seconds':0.01}}),collectors=[c])
        r.start()
        try:
            assert entered.wait(5)
            assert c.health.polls==1 and r.loops==0
            ports=workload(stack)
            assert sum(s.state=='ESTABLISHED' and {s.local_port,s.remote_port}==ports for s in c.read_sockets())==2
            released.set()
            deadline=monotonic()+5
            while r.loops<4 and monotonic()<deadline: sleep(.01)
            assert r.loops>=4
            n=sum({e['metadata']['local_port'],e['metadata']['remote_port']}==ports
                  for e in r.storage.events(event_type='network.connection'))
            assert n==0
            return dict(pre_socket_poll_attempts=1, pre_socket_completed_loops=0, completed_loops=r.loops, hits=n)
        finally:
            released.set()
            assert r.stop(5)
            r.storage.close()

print(json.dumps({'before_baseline':case(True),'after_baseline':case(False),'async_before_poll_completion':race()},indent=2))
