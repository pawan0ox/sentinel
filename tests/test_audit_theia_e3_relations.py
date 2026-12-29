from __future__ import annotations

import pytest

pytest.importorskip("duckdb")
pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")

from scripts.audit_theia_e3_relations import audit


def create_dataset(root, *, unmatched_edge=False, unmatched_node=False,
                   duplicate_type=None):
    """Create a small six-table THEIA-like fixture."""

    entities = [
        ("process", "node-p1", "hash-p1", 1),
        ("file", "node-f1", "hash-f1", 2),
        ("netflow", "node-n1", "hash-n1", 3),
    ]

    for kind in ("process", "file", "netflow"):
        rows = [
            (uuid, hash_id, index_id)
            for entity_kind, uuid, hash_id, index_id in entities
            if entity_kind == kind
        ]
        pq.write_table(
            pa.table({
                "node_uuid": [r[0] for r in rows],
                "hash_id": [r[1] for r in rows],
                "index_id": pa.array(
                    [r[2] for r in rows],
                    type=pa.int64(),
                ),
            }),
            root / f"{kind}_node_table.parquet",
        )

    pq.write_table(
        pa.table({
            "src_node": ["hash-p1", "hash-p1"],
            "src_index_id": pa.array([1, 1], type=pa.int64()),
            "operation": ["EVENT_WRITE", "EVENT_CONNECT"],
            "dst_node": ["hash-f1", "hash-n1"],
            "dst_index_id": pa.array([2, 3], type=pa.int64()),
            "event_uuid": ["event-1", "event-2"],
            "timestamp_rec": pa.array([100, 200], type=pa.int64()),
        }),
        root / "event_table.parquet",
    )

    node_uuid = "missing-node" if unmatched_node else "node-f1"

    pq.write_table(
        pa.table({
            "attack_chain": ["chain-1"],
            "uuid": [node_uuid],
            "label": ["attack"],
        }),
        root / "reapr_node_labels.parquet",
    )

    edge_uuid = "missing-event" if unmatched_edge else "event-1"

    edge_rows = [
        ("chain-1", "node-f1", "attack", edge_uuid),
    ]

    if duplicate_type == "exact":
        edge_rows.append(
            ("chain-1", "node-f1", "attack", edge_uuid)
        )

    elif duplicate_type == "conflicting":
        edge_rows.append(
            ("chain-1", "node-n1", "contaminated", edge_uuid)
        )

    elif duplicate_type == "incomplete":
        edge_rows.append(
            ("chain-1", None, "attack", edge_uuid)
        )

    pq.write_table(
        pa.table({
            "attack_chain": [r[0] for r in edge_rows],
            "vertex_uuid": [r[1] for r in edge_rows],
            "vertex_label": [r[2] for r in edge_rows],
            "edge_uuid": [r[3] for r in edge_rows],
        }),
        root / "reapr_edge_labels.parquet",
    )


def test_valid_relationships_pass(tmp_path):
    create_dataset(tmp_path)

    result = audit(tmp_path)

    assert result["mapping_status"] == "PASS"
    assert result["event_endpoint_mapping"]["unmatched_hash_ids"] == 0
    assert result["reapr_node_labels"]["unmatched_entity_uuids_case_insensitive"] == 0
    assert result["reapr_edge_labels"]["unmatched_event_uuids_case_insensitive"] == 0
    assert result["training_eligibility"] == "NOT_ESTABLISHED"


def test_unmatched_edge_uuid_requires_review(tmp_path):
    create_dataset(tmp_path, unmatched_edge=True)

    result = audit(tmp_path)

    assert result["mapping_status"] == "REQUIRES_REVIEW"
    assert result["reapr_edge_labels"]["unmatched_event_uuids_case_insensitive"] == 1


def test_unmatched_node_uuid_requires_review(tmp_path):
    create_dataset(tmp_path, unmatched_node=True)

    result = audit(tmp_path)

    assert result["mapping_status"] == "REQUIRES_REVIEW"
    assert result["reapr_node_labels"]["unmatched_entity_uuids_case_insensitive"] == 1


def test_exact_duplicate_annotation_is_reported(tmp_path):
    create_dataset(tmp_path, duplicate_type="exact")

    result = audit(tmp_path)

    assert result["reapr_edge_labels"]["duplicate_chain_edge_pairs"] == 1
    assert result["reapr_edge_labels"]["duplicate_chain_edge_examples"][0]["distinct_vertices"] == 1
    assert result["reapr_edge_labels"]["duplicate_chain_edge_examples"][0]["distinct_vertex_labels"] == 1


def test_conflicting_duplicate_annotation_is_reported(tmp_path):
    create_dataset(tmp_path, duplicate_type="conflicting")

    result = audit(tmp_path)

    duplicate = result["reapr_edge_labels"]["duplicate_chain_edge_examples"][0]

    assert result["reapr_edge_labels"]["duplicate_chain_edge_pairs"] == 1
    assert duplicate["distinct_vertices"] == 2
    assert duplicate["distinct_vertex_labels"] == 2



def test_incomplete_duplicate_annotation_requires_review(tmp_path):
    create_dataset(tmp_path, duplicate_type="incomplete")

    result = audit(tmp_path)

    assert result["mapping_status"] == "REQUIRES_REVIEW"
    assert result["reapr_edge_labels"]["incomplete_duplicate_chain_edge_pairs"] == 1
