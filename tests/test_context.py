from sentinel.context import Confidence, ContextEngine, NodeKind
from sentinel.schema import EventType

from .conftest import at, ev, proc


def build_chain(ctx: ContextEngine):
    # systemd(1) -> sshd(50) -> bash(100) -> python3(200) -> sh(300)
    for e in (proc(1, 0, "systemd", uid=0, event_type=EventType.PROCESS_OBSERVED),
              proc(50, 1, "sshd", uid=0, event_type=EventType.PROCESS_OBSERVED),
              proc(100, 50, "bash", t=1), proc(200, 100, "python3", t=2), proc(300, 200, "sh", t=3)):
        ctx.handle(e)


def test_ancestry_and_descendants():
    ctx = ContextEngine()
    build_chain(ctx)
    assert [n.label for n in ctx.ancestry(300)] == ["sh", "python3", "bash", "sshd", "systemd"]
    assert {n.attrs["pid"] for n in ctx.descendants(100)} == {200, 300}
    assert ctx.is_ancestor(100, 300) and not ctx.is_ancestor(300, 100)


def test_user_process_relationship():
    ctx = ContextEngine()
    build_chain(ctx)
    owners = ctx.graph.in_edges(ctx.process_key(200), "owns")
    assert [e.src for e in owners] == ["user:1000"]
    assert owners[0].confidence is Confidence.OBSERVED and owners[0].basis == "procfs real UID"


def test_child_before_parent_placeholder_is_rekeyed():
    ctx = ContextEngine()
    ctx.handle(proc(20, 10, "child", t=1))         # parent 10 unknown -> placeholder
    assert ctx.process_node(10).attrs["placeholder"] is True
    ctx.handle(proc(10, 1, "parent", t=0, event_type=EventType.PROCESS_OBSERVED))
    chain = ctx.ancestry(20)
    assert [n.label for n in chain][:2] == ["child", "parent"]
    assert not ctx.process_node(10).attrs["placeholder"]


def test_pid_reuse_creates_new_identity():
    ctx = ContextEngine()
    ctx.handle(proc(1, 0, "init", uid=0))
    ctx.handle(proc(70, 1, "old", t=1, starttime=111))
    ctx.handle(proc(70, 1, "new", t=5, starttime=999))
    assert ctx.process_node(70).label == "new"
    old = ctx.graph.nodes["process:70:111"].attrs
    assert old["identity_invalidated_at"] and "exited_at" not in old


def test_correlation_basis_and_confidence():
    ctx = ContextEngine()
    build_chain(ctx)
    direct = ctx.correlate_processes(200, 300)
    assert direct.related and direct.confidence is Confidence.OBSERVED
    indirect = ctx.correlate_processes(100, 300)
    assert indirect.confidence is Confidence.INFERRED and indirect.path == ["bash(100)", "python3(200)", "sh(300)"]
    ctx.handle(proc(999, 1, "cron", t=3, uid=0))
    unrelated = ctx.correlate_processes(999, 300)
    assert not unrelated.related and unrelated.score == 0.0


def test_process_network_and_privilege_relationships():
    ctx = ContextEngine()
    build_chain(ctx)
    ctx.handle(ev(EventType.NETWORK_CONNECTION, 4, pid=300, target="8.8.8.8:443",
                  metadata={"proto": "tcp", "remote_scope": "public", "direction": "outbound"}))
    ctx.handle(ev(EventType.PRIVILEGE_CHANGE, 5, pid=300, metadata={"from_uid": 1000, "to_uid": 0, "mechanism": "credential_change"}))
    key = ctx.process_key(300)
    assert [e.dst for e in ctx.graph.out_edges(key, "connected_to")] == ["net:tcp:8.8.8.8:443"]
    esc = ctx.graph.out_edges(key, "escalated_to")
    assert esc[0].dst == "user:0" and esc[0].basis == "credential_change"
    assert ctx.process_node(300).attrs["privilege_changes"] == 1
    lineage = ctx.events_for_lineage(100, [EventType.NETWORK_CONNECTION])
    assert [e.pid for e in lineage] == [300]


def test_unattributed_file_event_is_not_linked_to_any_process():
    ctx = ContextEngine()
    build_chain(ctx)
    ctx.handle(ev(EventType.FILE_MODIFIED, 4, target="/etc/passwd", metadata={"attribution": "none"}))
    fkey = "file:/etc/passwd"
    assert ctx.graph.nodes[fkey].kind is NodeKind.FILE
    assert ctx.graph.in_edges(fkey) == []  # no fabricated process->file link


def test_attributed_file_event_is_linked():
    ctx = ContextEngine()
    build_chain(ctx)
    ctx.handle(ev(EventType.FILE_MODIFIED, 4, pid=300, target="/tmp/x", metadata={"attribution": "fanotify"}))
    assert [(e.src, e.relation) for e in ctx.graph.in_edges("file:/tmp/x")] == [(ctx.process_key(300), "modified")]


def test_window_query_and_prune():
    ctx = ContextEngine(exited_retention_seconds=60)
    build_chain(ctx)
    ctx.handle(ev(EventType.PROCESS_EXITED, 10, pid=300, metadata={"starttime": 3000}))
    assert len(ctx.recent(since=at(2.5))) == 2
    ctx.handle(ev(EventType.FILE_MODIFIED, 100, target="/tmp/a"))
    assert ctx.prune() == 1 and ctx.process_node(300) is None
    sub = ctx.process_context(200)
    assert sub["process"]["label"] == "python3" and sub["graph"]["edges"]


def test_subgraph_does_not_expand_through_user_hub():
    ctx = ContextEngine()
    build_chain(ctx)
    for pid in range(1000, 1050):  # 50 unrelated processes owned by the same user
        ctx.handle(proc(pid, 1, "worker", t=4))
    labels = {n["label"] for n in ctx.process_context(300, depth=3)["graph"]["nodes"]}
    assert "uid 1000" in labels and "worker" not in labels


def test_reused_pid_of_exited_parent_is_not_linked_to_dead_process():
    """Audit C1: child whose ppid belongs to an exited process must not inherit the dead ancestry."""
    ctx = ContextEngine()
    ctx.handle(proc(1, 0, "init", uid=0))
    ctx.handle(proc(70, 1, "oldparent", t=1, starttime=111))
    ctx.handle(ev(EventType.PROCESS_EXITED, 2, pid=70, metadata={"starttime": 111}))
    ctx.handle(proc(80, 70, "child", t=10))
    chain = ctx.ancestry(80)
    assert chain[1].label != "oldparent" and chain[1].attrs["placeholder"] is True
    assert not ctx.correlate_processes(70, 80).related or ctx.process_key(70) != "process:70:111"
    # when the real new parent's event arrives, the placeholder becomes it
    ctx.handle(proc(70, 1, "newparent", t=11, starttime=777))
    assert [n.label for n in ctx.ancestry(80)][:2] == ["child", "newparent"]


def test_privilege_drop_is_not_an_escalation_edge():
    ctx = ContextEngine()
    build_chain(ctx)
    ctx.handle(ev(EventType.PRIVILEGE_CHANGE, 5, pid=50, metadata={"from_uid": 0, "to_uid": 1000, "direction": "drop"}))
    key = ctx.process_key(50)
    assert ctx.graph.out_edges(key, "escalated_to") == []
    assert [e.dst for e in ctx.graph.out_edges(key, "changed_uid_to")] == ["user:1000"]


def test_no_temporal_edges_in_graph():
    """The graph itself only ever records observed facts; temporal links live only in detection evidence."""
    ctx = ContextEngine()
    build_chain(ctx)
    ctx.handle(ev(EventType.FILE_MODIFIED, 4, target="/etc/passwd"))
    ctx.handle(ev(EventType.NETWORK_CONNECTION, 4, pid=300, target="1.1.1.1:53", metadata={"proto": "udp"}))
    confs = {e.confidence for n in ctx.graph.nodes for e in ctx.graph.out_edges(n)}
    assert confs == {Confidence.OBSERVED}


def test_graph_snapshot_is_detached_and_read_only():
    ctx = ContextEngine()
    build_chain(ctx)

    snapshot = ctx.graph_snapshot()
    process = next(node for node in snapshot.nodes if node.key == ctx.process_key(300))
    assert process.kind == "process"
    assert process.attrs["pid"] == 300
    assert any(edge.relation == "spawned" for edge in snapshot.edges)

    # Snapshot containers are immutable, including nested attribute mappings.
    import pytest
    with pytest.raises(TypeError):
        process.attrs["pid"] = 999

    # Later live graph changes do not alter an earlier snapshot.
    original_node_count = len(snapshot.nodes)
    ctx.handle(proc(999, 1, "later-process", t=10))
    assert len(snapshot.nodes) == original_node_count
    assert all(node.key != ctx.process_key(999) for node in snapshot.nodes)


def test_graph_snapshot_preserves_confidence_and_does_not_expose_live_nodes():
    ctx = ContextEngine()
    build_chain(ctx)
    snapshot = ctx.graph_snapshot()

    assert all(edge.confidence is Confidence.OBSERVED for edge in snapshot.edges)
    assert all(not hasattr(node, "attrs") or not isinstance(node, type(ctx.graph.nodes.get(node.key)))
               for node in snapshot.nodes)
