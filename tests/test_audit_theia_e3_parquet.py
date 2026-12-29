from __future__ import annotations

from datetime import datetime, timezone

import pytest

pa = pytest.importorskip("pyarrow")
pq = pytest.importorskip("pyarrow.parquet")

from scripts.audit_theia_e3_parquet import audit


def _write_parquet(path, *, duplicate_ids=False):
    timestamp = int(datetime(2026, 3, 16, tzinfo=timezone.utc).timestamp()) * 1_000_000_000
    ids = ["event-1", "event-1"] if duplicate_ids else ["event-1", "event-2"]
    table = pa.table({
        "src_node": ["proc_1", "file_1"],
        "src_index_id": pa.array([1, 2], type=pa.int64()),
        "operation": ["EVENT_CLONE", "EVENT_READ"],
        "dst_node": ["proc_2", "proc_2"],
        "dst_index_id": pa.array([2, 2], type=pa.int64()),
        "event_uuid": ids,
        "timestamp_rec": pa.array([timestamp + 1, timestamp + 2], type=pa.int64()),
    })
    pq.write_table(table, path)


def test_audit_accepts_structurally_valid_flattened_export(tmp_path):
    source = tmp_path / "part-00000.parquet"
    _write_parquet(source)

    result = audit(source, batch_size=1, check_unique_ids=True)

    assert result["structurally_valid"] is True
    assert result["row_count"] == 2
    assert result["invalid_rows"] == 0
    assert result["event_uuid"]["duplicate_count"] == 0
    assert result["operations"] == {"EVENT_CLONE": 1, "EVENT_READ": 1}
    assert result["runtime_mapping_status"] == "NOT_AUDITED"
    assert result["training_eligibility"] == "NOT_ESTABLISHED"


def test_audit_rejects_duplicate_event_uuids(tmp_path):
    source = tmp_path / "part-00000.parquet"
    _write_parquet(source, duplicate_ids=True)

    result = audit(source, batch_size=1, check_unique_ids=True)

    assert result["structurally_valid"] is False
    assert result["event_uuid"]["duplicate_count"] == 1
    assert result["invalid_rows"] == 1


def test_audit_reports_missing_required_columns(tmp_path):
    source = tmp_path / "incomplete.parquet"
    pq.write_table(pa.table({"src_node": ["proc_1"]}), source)

    result = audit(source, batch_size=8, check_unique_ids=False)

    assert result["schema_compatible"] is False
    assert result["structurally_valid"] is False
    assert result["missing_columns"][str(source)] == sorted({
        "src_index_id", "operation", "dst_node", "dst_index_id",
        "event_uuid", "timestamp_rec",
    })


def test_directory_audit_selects_event_table_not_companion_tables(tmp_path):
    event_table = tmp_path / "event_table.parquet"
    _write_parquet(event_table)
    # The node table intentionally has a different schema.
    pq.write_table(pa.table({"node_id": ["proc_1"], "name": ["init"]}),
                   tmp_path / "process_node_table.parquet")

    result = audit(tmp_path, batch_size=1, check_unique_ids=True)

    assert result["schema_compatible"] is True
    assert result["structurally_valid"] is True
    assert result["row_count"] == 2
    assert [item["path"].rsplit("/", 1)[-1] for item in result["files"]] == ["event_table.parquet"]



def test_identifier_prefix_buckets_do_not_emit_raw_opaque_hashes(tmp_path):
    source = tmp_path / "hashes.parquet"
    hashes = ["a" * 64, "b" * 64]
    table = pa.table({
        "src_node": hashes,
        "src_index_id": pa.array([1, 2], type=pa.int64()),
        "operation": ["EVENT_READ", "EVENT_WRITE"],
        "dst_node": hashes,
        "dst_index_id": pa.array([2, 1], type=pa.int64()),
        "event_uuid": ["event-1", "event-2"],
        "timestamp_rec": pa.array([
            int(datetime(2026, 3, 16, tzinfo=timezone.utc).timestamp()) * 1_000_000_000 + 1,
            int(datetime(2026, 3, 16, tzinfo=timezone.utc).timestamp()) * 1_000_000_000 + 2,
        ], type=pa.int64()),
    })
    pq.write_table(table, source)

    result = audit(source, batch_size=1, check_unique_ids=False)

    assert result["source_node_prefixes"] == {"64-char-hex": 2}
    assert result["destination_node_prefixes"] == {"64-char-hex": 2}
