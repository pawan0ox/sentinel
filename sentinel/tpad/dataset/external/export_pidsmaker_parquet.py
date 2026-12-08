"""Export PIDSMaker PROVENANCE_BENIGN Parquet tables to audit-parser TSV."""
from __future__ import annotations
import argparse
import csv
import json
from pathlib import Path


def _parquet_rows(table_dir: Path):
    try:
        import pyarrow.dataset as ds
    except ImportError as exc:
        raise SystemExit("pyarrow is required; install the external adapter requirements") from exc
    files = list(table_dir.glob("*.parquet"))
    if not files:
        raise FileNotFoundError(f"no Parquet files found in {table_dir}")
    return ds.dataset([str(path) for path in files], format="parquet").to_table().to_pylist()


def export_dataset(dataset_dir: Path, output_dir: Path) -> dict:
    manifest_path = dataset_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"missing PIDSMaker manifest: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    required = {"subject_node_table", "file_node_table", "netflow_node_table", "event_table"}
    if not required.issubset(set(manifest.get("tables", {}))):
        raise ValueError("dataset manifest is missing expected provenance tables")

    subjects = _parquet_rows(dataset_dir / "subject_node_table")
    files = _parquet_rows(dataset_dir / "file_node_table")
    sockets = _parquet_rows(dataset_dir / "netflow_node_table")
    events = _parquet_rows(dataset_dir / "event_table")
    output_dir.mkdir(parents=True, exist_ok=True)

    with (output_dir / "entities.tsv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("entity_id", "entity_type", "entity_text"))
        for row in subjects:
            label = " ".join(part for part in (row.get("path"), row.get("cmd")) if part)
            writer.writerow((row["node_uuid"], "PROC", label))
        for row in files:
            writer.writerow((row["node_uuid"], "FILE", row.get("path") or ""))
        for row in sockets:
            label = " ".join(str(row.get(key) or "") for key in (
                "src_addr", "src_port", "dst_addr", "dst_port"
            )).strip()
            writer.writerow((row["node_uuid"], "SOCK", label))

    with (output_dir / "edges.tsv").open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream, delimiter="\t", lineterminator="\n")
        writer.writerow(("src_id", "event_type", "dst_id", "timestamp"))
        for row in events:
            raw_timestamp = row.get("timestamp_rec")
            if raw_timestamp is None:
                raise ValueError("event_table row is missing timestamp_rec")
            writer.writerow((
                row["src_node"], row["operation"], row["dst_node"],
                format(int(raw_timestamp) / 1_000_000_000, ".9f"),
            ))

    return {
        "dataset": "PROVENANCE_BENIGN",
        "entities": len(subjects) + len(files) + len(sockets),
        "edges": len(events),
        "output": str(output_dir.resolve()),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset_dir", type=Path)
    parser.add_argument("output_dir", type=Path)
    args = parser.parse_args()
    print(json.dumps(export_dataset(args.dataset_dir, args.output_dir), indent=2))


if __name__ == "__main__":
    main()
