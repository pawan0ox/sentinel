from datetime import datetime, timezone

import pytest

pq = pytest.importorskip("pyarrow.parquet")

from sentinel.tpad.dataset.external import (
    ProvenanceImportError,
    load_provenance_benign_parquet,
)


def _write_table(root, name, rows):
    import pyarrow as pa

    directory = root / name
    directory.mkdir(parents=True)
    pq.write_table(pa.Table.from_pylist(rows), directory / "part-00000.parquet")


def _write_corpus(root):
    base_ns = int(datetime(2026, 3, 16, 18, 51, tzinfo=timezone.utc).timestamp()) * 1_000_000_000
    subjects = [
        {"node_uuid": "proc_1", "hash_id": "proc_1", "path": "/bin/bash", "cmd": None, "index_id": 1},
        {"node_uuid": "proc_2", "hash_id": "proc_2", "path": "/usr/bin/cat", "cmd": "cat /etc/hosts", "index_id": 2},
    ]
    files = [
        {"node_uuid": "file_1", "hash_id": "file_1", "path": "/etc/hosts", "index_id": 1},
    ]
    sockets = [
        {"node_uuid": "sock_1", "hash_id": "sock_1", "src_addr": "127.0.0.1",
         "src_port": "40000", "dst_addr": "127.0.0.1", "dst_port": "8080", "index_id": 1},
    ]
    events = [
        {"src_node": "proc_1", "src_index_id": "1", "operation": "EVENT_CLONE",
         "dst_node": "proc_2", "dst_index_id": "2", "event_uuid": "1",
         "timestamp_rec": base_ns + 1_000_000_000, "_id": 1},
        {"src_node": "file_1", "src_index_id": "1", "operation": "EVENT_READ",
         "dst_node": "proc_2", "dst_index_id": "2", "event_uuid": "2",
         "timestamp_rec": base_ns + 65_000_000_000, "_id": 2},
        {"src_node": "proc_2", "src_index_id": "2", "operation": "EVENT_CONNECT",
         "dst_node": "sock_1", "dst_index_id": "1", "event_uuid": "3",
         "timestamp_rec": base_ns + 75_000_000_000, "_id": 3},
        {"src_node": "proc_2", "src_index_id": "2", "operation": "EVENT_WRITE",
         "dst_node": "file_1", "dst_index_id": "1", "event_uuid": "4",
         "timestamp_rec": base_ns + 185_000_000_000, "_id": 4},
        {"src_node": "proc_1", "src_index_id": "1", "operation": "EVENT_EXECUTE",
         "dst_node": "proc_2", "dst_index_id": "2", "event_uuid": "5",
         "timestamp_rec": base_ns + 190_000_000_000, "_id": 5},
    ]
    _write_table(root, "subject_node_table", subjects)
    _write_table(root, "file_node_table", files)
    _write_table(root, "netflow_node_table", sockets)
    _write_table(root, "event_table", events)
    (root / "manifest.json").write_text(
        '{"format_version":1,"database":"PROVENANCE_BENIGN","source":"postgres",'
        '"tables":{"event_table":{},"subject_node_table":{},"file_node_table":{},'
        '"netflow_node_table":{}}}',
        encoding="utf-8",
    )


def test_import_builds_native_tpad_inputs_and_preserves_direction(tmp_path):
    _write_corpus(tmp_path)
    result = load_provenance_benign_parquet(tmp_path)
    assert result.entity_count == 4
    assert result.edge_count == 5
    assert result.imported_edge_count == 4
    assert result.skipped_relations == {"EVENT_EXECUTE": 1}
    assert result.labels_available is False
    assert result.benign_ground_truth_available is False
    assert result.session.window_count > 0
    assert all(item.node_feature_names for item in result.session.model_inputs)
    assert all(item.edge_feature_names for item in result.session.model_inputs)

    read_edges = [
        edge for window in result.session.windows for edge in window.edges
        if edge.relation == "accessed"
    ]
    assert read_edges
    assert all(edge.src == "file:file_1" and edge.dst == "process:2:2" for edge in read_edges)


def test_import_rejects_unknown_entity_reference(tmp_path):
    _write_corpus(tmp_path)
    table = pq.read_table(tmp_path / "event_table")
    import pyarrow as pa

    rows = table.to_pylist()
    rows[0]["src_node"] = "missing_file"
    pq.write_table(pa.Table.from_pylist(rows), tmp_path / "event_table" / "part-00000.parquet")
    with pytest.raises(ProvenanceImportError, match="unknown source or destination"):
        load_provenance_benign_parquet(tmp_path)


def test_import_rejects_wrong_manifest_database(tmp_path):
    _write_corpus(tmp_path)
    (tmp_path / "manifest.json").write_text('{"database":"OTHER"}', encoding="utf-8")
    with pytest.raises(ProvenanceImportError, match="not PROVENANCE_BENIGN"):
        load_provenance_benign_parquet(tmp_path)



def test_import_bounds_oversized_subject_command_fields(tmp_path):
    _write_corpus(tmp_path)
    subjects_path = tmp_path / "subject_node_table" / "part-00000.parquet"
    table = pq.read_table(subjects_path)
    import pyarrow as pa

    rows = table.to_pylist()
    rows[1]["path"] = None
    rows[1]["cmd"] = "x" * 12000
    pq.write_table(pa.Table.from_pylist(rows), subjects_path)

    result = load_provenance_benign_parquet(tmp_path)
    assert result.imported_edge_count == 4
    process_events = [
        record.event
        for window in result.session.windows
        for record in window.events
        if record.event.process_name is not None
    ]
    assert process_events
    assert all(len(event.process_name) <= 4096 for event in process_events)
    assert all(event.target is None or len(event.target) <= 4096 for event in process_events)
