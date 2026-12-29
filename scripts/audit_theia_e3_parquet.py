#!/usr/bin/env python3
"""Read-only structural audit for the flattened THEIA E3 Parquet export.

This is a preflight auditor, not a training importer. It never labels events,
creates SecurityEvents, or writes into Sentinel's runtime/event store.
"""
from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

REQUIRED_COLUMNS = {
    "src_node",
    "src_index_id",
    "operation",
    "dst_node",
    "dst_index_id",
    "event_uuid",
    "timestamp_rec",
}


def _prefix(value: Any) -> str:
    """Return a bounded identifier-format bucket, never a raw opaque ID."""
    import re

    if not isinstance(value, str) or not value:
        return "<invalid>"
    if re.fullmatch(r"[0-9a-fA-F]{64}", value):
        return "64-char-hex"
    if re.fullmatch(r"[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}", value):
        return "uuid-like"
    if "_" in value:
        return "delimited:" + value.split("_", 1)[0][:40]
    return "unclassified"


def _iso_ns(value: int | None) -> str | None:
    if value is None:
        return None
    seconds, nanos = divmod(value, 1_000_000_000)
    dt = datetime.fromtimestamp(seconds, tz=timezone.utc)
    return dt.replace(microsecond=nanos // 1_000).isoformat()


def audit(source: Path, *, batch_size: int, check_unique_ids: bool) -> dict[str, Any]:
    try:
        import pyarrow.parquet as pq
    except ImportError as exc:
        raise RuntimeError(
            "pyarrow is required; install with: python -m pip install 'pyarrow>=18'"
        ) from exc

    if source.is_file():
        files = [source]
    else:
        parquet_files = sorted(source.rglob("*.parquet"))
        # The mirror contains several companion node/label tables. This
        # preflight validates the flattened edge event table only.
        event_tables = [path for path in parquet_files if path.name == "event_table.parquet"]
        files = event_tables if event_tables else parquet_files
    files = [path for path in files if path.is_file() and path.suffix.lower() == ".parquet"]
    if not files:
        raise ValueError(f"no Parquet files found under: {source}")

    report: dict[str, Any] = {
        "audit_type": "theia-e3-flattened-parquet-structural-preflight-v1",
        "source": str(source.resolve()),
        "files": [],
        "schema_compatible": True,
        "row_count": 0,
        "invalid_rows": 0,
        "missing_columns": {},
        "operations": {},
        "source_node_prefixes": {},
        "destination_node_prefixes": {},
        "timestamp_ns": {"min": None, "max": None},
        "timestamp_utc": {"min": None, "max": None},
        "event_uuid": {
            "checked_for_global_duplicates": bool(check_unique_ids),
            "missing_or_invalid": 0,
            "duplicate_count": None,
        },
        "endpoint_ids": {"missing_or_invalid": 0},
        "index_ids": {"missing_or_invalid": 0},
        "limitations": [
            "This audit does not establish benign/malicious labels.",
            "This flattened edge export does not by itself provide complete process, file, and socket node attributes.",
            "Node identifier formats are summarized into bounded buckets; they are not treated as verified entity types.",
            "No PID, PPID, UID, executable path, or process attribution is fabricated.",
            "Passing this audit does not prove that every THEIA operation maps losslessly to Sentinel SecurityEvent semantics.",
        ],
    }

    operations: Counter[str] = Counter()
    src_prefixes: Counter[str] = Counter()
    dst_prefixes: Counter[str] = Counter()
    duplicate_count = 0
    invalid_rows = 0
    min_ts: int | None = None
    max_ts: int | None = None
    uuid_missing = 0
    endpoint_invalid = 0
    index_invalid = 0
    total_rows = 0

    with tempfile.TemporaryDirectory(prefix="sentinel-theia-audit-") as tmp:
        db = None
        if check_unique_ids:
            db = sqlite3.connect(str(Path(tmp) / "event-ids.sqlite"))
            db.execute("PRAGMA journal_mode=OFF")
            db.execute("PRAGMA synchronous=OFF")
            db.execute("CREATE TABLE event_ids (value TEXT PRIMARY KEY)")

        for path in files:
            parquet = pq.ParquetFile(path)
            columns = set(parquet.schema_arrow.names)
            missing = sorted(REQUIRED_COLUMNS - columns)
            report["files"].append({
                "path": str(path),
                "rows": parquet.metadata.num_rows,
                "row_groups": parquet.metadata.num_row_groups,
                "columns": sorted(columns),
                "missing_required_columns": missing,
            })
            if missing:
                report["schema_compatible"] = False
                report["missing_columns"][str(path)] = missing
                continue

            for batch in parquet.iter_batches(
                batch_size=batch_size, columns=sorted(REQUIRED_COLUMNS)
            ):
                for row in batch.to_pylist():
                    total_rows += 1
                    row_bad = False
                    operation = row.get("operation")
                    if not isinstance(operation, str) or not operation.strip():
                        operation = "<missing>"
                        row_bad = True
                    operations[operation] += 1

                    src = row.get("src_node")
                    dst = row.get("dst_node")
                    if not isinstance(src, str) or not src or not isinstance(dst, str) or not dst:
                        endpoint_invalid += 1
                        row_bad = True
                    else:
                        src_prefixes[_prefix(src)] += 1
                        dst_prefixes[_prefix(dst)] += 1

                    for key in ("src_index_id", "dst_index_id"):
                        value = row.get(key)
                        if type(value) is not int or value < 0:
                            index_invalid += 1
                            row_bad = True

                    event_id = row.get("event_uuid")
                    if not isinstance(event_id, str) or not event_id.strip():
                        uuid_missing += 1
                        row_bad = True
                    elif db is not None:
                        try:
                            db.execute("INSERT INTO event_ids(value) VALUES (?)", (event_id,))
                        except sqlite3.IntegrityError:
                            duplicate_count += 1
                            row_bad = True

                    timestamp = row.get("timestamp_rec")
                    if type(timestamp) is not int or timestamp <= 0:
                        row_bad = True
                    else:
                        min_ts = timestamp if min_ts is None else min(min_ts, timestamp)
                        max_ts = timestamp if max_ts is None else max(max_ts, timestamp)

                    if row_bad:
                        invalid_rows += 1

        if db is not None:
            db.commit()
            db.close()

    report["row_count"] = total_rows
    report["invalid_rows"] = invalid_rows
    report["operations"] = dict(sorted(operations.items()))
    report["source_node_prefixes"] = dict(sorted(src_prefixes.items()))
    report["destination_node_prefixes"] = dict(sorted(dst_prefixes.items()))
    report["timestamp_ns"] = {"min": min_ts, "max": max_ts}
    report["timestamp_utc"] = {
        "min": _iso_ns(min_ts),
        "max": _iso_ns(max_ts),
    }
    report["event_uuid"]["missing_or_invalid"] = uuid_missing
    report["event_uuid"]["duplicate_count"] = duplicate_count if check_unique_ids else None
    report["endpoint_ids"]["missing_or_invalid"] = endpoint_invalid
    report["index_ids"]["missing_or_invalid"] = index_invalid
    report["structurally_valid"] = (
        report["schema_compatible"]
        and total_rows > 0
        and invalid_rows == 0
        and not uuid_missing
        and not endpoint_invalid
        and not index_invalid
        and (not check_unique_ids or duplicate_count == 0)
    )
    report["runtime_mapping_status"] = "NOT_AUDITED"
    report["training_eligibility"] = "NOT_ESTABLISHED"
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", required=True, type=Path,
                        help="Parquet file or directory containing flattened THEIA E3 edge tables")
    parser.add_argument("--batch-size", type=int, default=65536)
    parser.add_argument("--check-unique-event-ids", action="store_true",
                        help="Check global event_uuid uniqueness using a temporary on-disk SQLite index")
    parser.add_argument("--output", type=Path,
                        help="Optional JSON report path; source data is never modified")
    args = parser.parse_args()
    if args.batch_size < 1:
        parser.error("--batch-size must be >= 1")
    try:
        report = audit(args.source.expanduser().resolve(),
                       batch_size=args.batch_size,
                       check_unique_ids=args.check_unique_event_ids)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"THEIA E3 audit failed: {exc}", file=sys.stderr)
        return 2

    rendered = json.dumps(report, indent=2, sort_keys=True)
    if args.output:
        args.output.expanduser().resolve().write_text(rendered + "\n", encoding="utf-8")
    print(rendered)
    return 0 if report["structurally_valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
