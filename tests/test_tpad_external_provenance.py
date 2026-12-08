from datetime import datetime, timezone

import pytest

from sentinel.tpad.dataset.external import (
    ProvenanceImportError,
    load_provenance_benign_tsv,
)
from sentinel.tpad.dataset.sequence import build_sequence_samples


def _write_corpus(root):
    (root / "entities.tsv").write_text(
        "entity_id\tentity_type\tentity_text\n"
        "proc_1\tPROC\t/bin/bash\n"
        "proc_2\tPROC\t/usr/bin/cat\n"
        "file_1\tFILE\t/etc/hosts\n"
        "sock_1\tSOCK\t127.0.0.1 40000 127.0.0.1 8080\n",
        encoding="utf-8",
    )
    base = datetime(2026, 1, 1, tzinfo=timezone.utc).timestamp()
    rows = [
        ("proc_1", "EVENT_CLONE", "proc_2", base + 1),
        ("proc_2", "EVENT_READ", "file_1", base + 65),
        ("proc_2", "EVENT_CONNECT", "sock_1", base + 75),
        ("proc_2", "EVENT_WRITE", "file_1", base + 85),
    ]
    with (root / "edges.tsv").open("w", encoding="utf-8") as stream:
        stream.write("src_id\tevent_type\tdst_id\ttimestamp\n")
        for row in rows:
            stream.write("\t".join(map(str, row)) + "\n")


def test_import_builds_native_tpad_model_inputs(tmp_path):
    _write_corpus(tmp_path)
    result = load_provenance_benign_tsv(tmp_path)
    assert result.entity_count == 4
    assert result.imported_edge_count == 4
    assert result.skipped_edge_count == 0
    assert result.labels_available is False
    assert result.benign_ground_truth_available is False
    assert len(result.session.model_inputs) >= 2
    assert all(item.node_feature_names for item in result.session.model_inputs)
    assert all(item.edge_feature_names for item in result.session.model_inputs)
    sequence = build_sequence_samples(result.session, stride_seconds=10.0)
    assert sequence.sample_count > 0


def test_import_counts_unsupported_relations(tmp_path):
    _write_corpus(tmp_path)
    with (tmp_path / "edges.tsv").open("a", encoding="utf-8") as stream:
        stream.write("proc_1\tEVENT_OPEN\tproc_2\t1767225690\n")
    result = load_provenance_benign_tsv(tmp_path)
    assert result.skipped_relations == {"EVENT_OPEN": 1}
    assert result.skipped_edge_count == 1


def test_import_rejects_unknown_entity_reference(tmp_path):
    _write_corpus(tmp_path)
    with (tmp_path / "edges.tsv").open("a", encoding="utf-8") as stream:
        stream.write("proc_1\tEVENT_READ\tmissing_file\t1767225695\n")
    with pytest.raises(ProvenanceImportError, match="unknown entity"):
        load_provenance_benign_tsv(tmp_path)
