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


def _approval_hash(root):
    import hashlib

    files = [root / "manifest.json"]
    for table_name in ("event_table", "subject_node_table", "file_node_table", "netflow_node_table"):
        files.extend(sorted((root / table_name).glob("*.parquet")))
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(path.name.encode("utf-8"))
        digest.update(path.read_bytes())
    return digest.hexdigest()


def _write_approval(root, path, approved_ids):
    import json

    reviewed_at = "2026-03-17T00:00:00+00:00"
    source_ids = {"1", "2", "3", "4", "5"}
    approved_set = set(approved_ids)
    outside_ids = sorted(source_ids - approved_set)
    path.write_text(json.dumps({
        "schema_version": 1,
        "artifact_type": "PIDSMaker external human approval sidecar",
        "source_dataset": "PROVENANCE_BENIGN",
        "source_event_count": 5,
        "review": {
            "decision": "approved_benign",
            "reviewer": "test-reviewer",
            "reviewed_at": reviewed_at,
        },
        "provenance": {"source_sha256": _approval_hash(root)},
        "approved_benign_event_ids": approved_ids,
    }), encoding="utf-8")
    path.with_name("review-record.json").write_text(json.dumps({
        "schema_version": 1,
        "artifact_type": "PIDSMaker external human review record",
        "source_dataset": "PROVENANCE_BENIGN",
        "reviewer": "test-reviewer",
        "reviewed_at": reviewed_at,
        "scenario_root": "proc_1",
        "counts": {
            "source_events": 5,
            "approved_benign": len(approved_set),
            "hold_attribution_review": 0,
            "excluded_unsupported_by_current_importer": 0,
            "outside_scenario_unreviewed": len(outside_ids),
        },
        "held_event_ids": [],
        "unsupported_event_ids": [],
        "outside_scenario_event_ids": outside_ids,
    }), encoding="utf-8")


def test_approved_import_contains_only_sidecar_approved_events(tmp_path):
    from sentinel.tpad.dataset.external import load_approved_provenance_benign_parquet

    _write_corpus(tmp_path)
    approval = tmp_path.parent / "approvals.json"
    _write_approval(tmp_path, approval, ["2", "3", "4"])
    result = load_approved_provenance_benign_parquet(tmp_path, approval)

    assert result.approval_applied is True
    assert result.approved_event_count == 3
    assert result.approval_reviewer == "test-reviewer"
    assert result.imported_edge_count == 3
    assert result.skipped_edge_count == 0
    assert result.session.event_count == 3
    imported_ids = {
        edge.event_id for window in result.session.windows for edge in window.edges
    }
    # Edge IDs share the SecurityEvent namespace, while the original source
    # UUID remains available in event metadata.
    assert imported_ids == {"pidsmaker-2", "pidsmaker-3"}
    assert imported_ids.issubset({"pidsmaker-2", "pidsmaker-3", "pidsmaker-4"})
    assert "pidsmaker-1" not in imported_ids
    assert "pidsmaker-5" not in imported_ids

    # Regression: approved source events must actually supervise their graph
    # edges, not merely appear in the imported context graph.
    assert any(
        any(model_input.edge_target_mask or ())
        for model_input in result.session.model_inputs
    )
    assert all(
        len(model_input.edge_target_mask or ()) == len(model_input.edge_index)
        for model_input in result.session.model_inputs
    )
    assert result.timestamp_start < result.timestamp_end


def test_approved_import_rejects_source_hash_mismatch(tmp_path):
    from sentinel.tpad.dataset.external import load_approved_provenance_benign_parquet

    _write_corpus(tmp_path)
    approval = tmp_path.parent / "approvals.json"
    _write_approval(tmp_path, approval, ["2", "3"])
    (tmp_path / "manifest.json").write_text(
        (tmp_path / "manifest.json").read_text(encoding="utf-8") + " ",
        encoding="utf-8",
    )
    with pytest.raises(ProvenanceImportError, match="source_sha256"):
        load_approved_provenance_benign_parquet(tmp_path, approval)


def test_approved_import_rejects_duplicate_or_unknown_uuids(tmp_path):
    from sentinel.tpad.dataset.external import load_approved_provenance_benign_parquet

    _write_corpus(tmp_path)
    approval = tmp_path.parent / "approvals.json"
    _write_approval(tmp_path, approval, ["2", "2"])
    with pytest.raises(ProvenanceImportError, match="duplicate"):
        load_approved_provenance_benign_parquet(tmp_path, approval)
    _write_approval(tmp_path, approval, ["not-in-source"])
    with pytest.raises(ProvenanceImportError, match="absent from source"):
        load_approved_provenance_benign_parquet(tmp_path, approval)


def test_approved_import_rejects_unsupported_approved_relation(tmp_path):
    from sentinel.tpad.dataset.external import load_approved_provenance_benign_parquet

    _write_corpus(tmp_path)
    approval = tmp_path.parent / "approvals.json"
    _write_approval(tmp_path, approval, ["5"])
    with pytest.raises(ProvenanceImportError, match="unsupported relation"):
        load_approved_provenance_benign_parquet(tmp_path, approval)


def test_approved_import_requires_explicit_approval_sidecar(tmp_path):
    from sentinel.tpad.dataset.external import load_approved_provenance_benign_parquet

    _write_corpus(tmp_path)
    with pytest.raises(ProvenanceImportError, match="cannot read approval sidecar"):
        load_approved_provenance_benign_parquet(tmp_path, tmp_path / "missing.json")


def test_approved_import_rejects_uuid_added_outside_review_partition(tmp_path):
    import json

    from sentinel.tpad.dataset.external import load_approved_provenance_benign_parquet

    _write_corpus(tmp_path)
    approval = tmp_path.parent / "approvals.json"
    _write_approval(tmp_path, approval, ["2", "3", "4"])
    document = json.loads(approval.read_text(encoding="utf-8"))
    document["approved_benign_event_ids"].append("1")
    approval.write_text(json.dumps(document), encoding="utf-8")

    with pytest.raises(ProvenanceImportError, match="approved count differs"):
        load_approved_provenance_benign_parquet(tmp_path, approval)
