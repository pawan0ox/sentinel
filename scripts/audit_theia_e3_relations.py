#!/usr/bin/env python3
"""Read-only full-table identity and REAPr label audit for THEIA E3.

Uses DuckDB to query Parquet in place. It does not rewrite source data,
create Sentinel SecurityEvents, merge labels into events, or infer
process attributes.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

FILES = {
    "events": "event_table.parquet",
    "process": "process_node_table.parquet",
    "file": "file_node_table.parquet",
    "netflow": "netflow_node_table.parquet",
    "node_labels": "reapr_node_labels.parquet",
    "edge_labels": "reapr_edge_labels.parquet",
}


def sql_path(path: Path) -> str:
    return "'" + str(path.resolve()).replace("'", "''") + "'"


def audit(
    root: Path,
    memory_limit: str = "4GB",
    threads: int = 4,
) -> dict[str, Any]:
    try:
        import duckdb
    except ImportError as exc:
        raise RuntimeError(
            "duckdb is required; install with: "
            "python -m pip install 'duckdb>=1.2'"
        ) from exc

    missing = [
        name for name in FILES.values()
        if not (root / name).is_file()
    ]
    if missing:
        raise FileNotFoundError(
            "Missing THEIA E3 tables: " + ", ".join(missing)
        )

    import re

    if not re.fullmatch(
        r"[1-9][0-9]*(?:KB|MB|GB|TB)",
        memory_limit,
        re.IGNORECASE,
    ):
        raise ValueError("memory-limit must look like 4GB or 2048MB")

    if threads < 1 or threads > 64:
        raise ValueError("threads must be between 1 and 64")

    con = duckdb.connect()
    con.execute(f"SET memory_limit = '{memory_limit}'")
    con.execute(f"SET threads = {threads}")

    p = {
        key: sql_path(root / name)
        for key, name in FILES.items()
    }

    con.execute(
        f"CREATE VIEW events AS "
        f"SELECT * FROM read_parquet({p['events']})"
    )
    con.execute(
        f"CREATE VIEW process_nodes AS "
        f"SELECT * FROM read_parquet({p['process']})"
    )
    con.execute(
        f"CREATE VIEW file_nodes AS "
        f"SELECT * FROM read_parquet({p['file']})"
    )
    con.execute(
        f"CREATE VIEW netflow_nodes AS "
        f"SELECT * FROM read_parquet({p['netflow']})"
    )
    con.execute(
        f"CREATE VIEW node_labels AS "
        f"SELECT * FROM read_parquet({p['node_labels']})"
    )
    con.execute(
        f"CREATE VIEW edge_labels AS "
        f"SELECT * FROM read_parquet({p['edge_labels']})"
    )

    con.execute("""
        CREATE VIEW entities AS
        SELECT 'process' AS entity_kind,
               node_uuid, hash_id, index_id
        FROM process_nodes

        UNION ALL

        SELECT 'file', node_uuid, hash_id, index_id
        FROM file_nodes

        UNION ALL

        SELECT 'netflow', node_uuid, hash_id, index_id
        FROM netflow_nodes
    """)

    con.execute("""
        CREATE VIEW endpoints AS
        SELECT
            'source' AS side,
            src_node AS hash_id,
            src_index_id AS index_id,
            operation
        FROM events

        UNION ALL

        SELECT
            'destination',
            dst_node,
            dst_index_id,
            operation
        FROM events
    """)

    def one(sql: str) -> Any:
        return con.execute(sql).fetchone()[0]

    def rows(sql: str) -> list[dict[str, Any]]:
        result = con.execute(sql)
        names = [x[0] for x in result.description]
        return [
            dict(zip(names, row))
            for row in result.fetchall()
        ]

    report: dict[str, Any] = {
        "audit_type": (
            "theia-e3-entity-and-reapr-relationship-audit-v2"
        ),
        "source": str(root.resolve()),
        "source_tables": {},
        "entity_identity": {},
        "event_endpoint_mapping": {},
        "reapr_node_labels": {},
        "reapr_edge_labels": {},
        "limitations": [
            "This is a structural identity/join audit, not a "
            "semantic validation of every operation.",
            "REAPr annotations are reported as REAPr labels and "
            "are not asserted to be original DARPA ground truth.",
            "No PID, PPID, UID, executable identity, or process "
            "attribution is inferred.",
            "A successful join does not make labelled records "
            "eligible for benign training.",
            "No source Parquet file is modified and no Sentinel "
            "runtime event is created.",
            "Exact duplicate annotation rows are reported but "
            "are not automatically considered conflicting.",
            "Conflicting annotations for the same attack-chain "
            "and edge UUID require review.",
        ],
    }

    for key, view in [
        ("events", "events"),
        ("process_nodes", "process_nodes"),
        ("file_nodes", "file_nodes"),
        ("netflow_nodes", "netflow_nodes"),
        ("reapr_node_labels", "node_labels"),
        ("reapr_edge_labels", "edge_labels"),
    ]:
        report["source_tables"][key] = {
            "rows": one(f"SELECT COUNT(*) FROM {view}")
        }

    report["entity_identity"] = {
        "rows_by_kind": rows("""
            SELECT entity_kind, COUNT(*) AS rows
            FROM entities
            GROUP BY 1
            ORDER BY 1
        """),

        "duplicate_hash_ids": one("""
            SELECT COUNT(*)
            FROM (
                SELECT hash_id
                FROM entities
                GROUP BY 1
                HAVING COUNT(*) > 1
            )
        """),

        "duplicate_index_ids": one("""
            SELECT COUNT(*)
            FROM (
                SELECT index_id
                FROM entities
                GROUP BY 1
                HAVING COUNT(*) > 1
            )
        """),

        "duplicate_node_uuids_case_insensitive": one("""
            SELECT COUNT(*)
            FROM (
                SELECT UPPER(node_uuid)
                FROM entities
                GROUP BY 1
                HAVING COUNT(*) > 1
            )
        """),

        "null_or_empty_identity_rows": one("""
            SELECT COUNT(*)
            FROM entities
            WHERE hash_id IS NULL
               OR hash_id = ''
               OR node_uuid IS NULL
               OR node_uuid = ''
               OR index_id IS NULL
        """),
    }

    report["event_endpoint_mapping"] = {
        "endpoint_rows": one("""
            SELECT COUNT(*) FROM endpoints
        """),

        "unmatched_hash_ids": one("""
            SELECT COUNT(*)
            FROM endpoints e
            LEFT JOIN entities n
                ON e.hash_id = n.hash_id
            WHERE n.hash_id IS NULL
        """),

        "ambiguous_hash_ids": one("""
            SELECT COUNT(*)
            FROM (
                SELECT
                    e.side,
                    e.hash_id,
                    e.index_id
                FROM endpoints e
                JOIN entities n
                    ON e.hash_id = n.hash_id
                GROUP BY
                    e.side,
                    e.hash_id,
                    e.index_id
                HAVING COUNT(DISTINCT n.entity_kind) > 1
            )
        """),

        "index_id_mismatches": one("""
            SELECT COUNT(*)
            FROM endpoints e
            WHERE NOT EXISTS (
                SELECT 1
                FROM entities n
                WHERE n.hash_id = e.hash_id
                  AND n.index_id = e.index_id
            )
        """),

        "entity_type_pairs": rows("""
            WITH src AS (
                SELECT
                    e.event_uuid,
                    n.entity_kind
                FROM events e
                LEFT JOIN entities n
                    ON e.src_node = n.hash_id
                   AND e.src_index_id = n.index_id
            ),
            dst AS (
                SELECT
                    e.event_uuid,
                    n.entity_kind
                FROM events e
                LEFT JOIN entities n
                    ON e.dst_node = n.hash_id
                   AND e.dst_index_id = n.index_id
            )
            SELECT
                COALESCE(src.entity_kind, '<unmatched>')
                    AS source_kind,
                COALESCE(dst.entity_kind, '<unmatched>')
                    AS destination_kind,
                COUNT(*) AS events
            FROM events e
            JOIN src USING(event_uuid)
            JOIN dst USING(event_uuid)
            GROUP BY 1, 2
            ORDER BY events DESC
        """),
    }

    report["reapr_node_labels"] = {
        "rows": one("""
            SELECT COUNT(*) FROM node_labels
        """),

        "label_distribution": rows("""
            SELECT
                attack_chain,
                label,
                COUNT(*) AS rows
            FROM node_labels
            GROUP BY 1, 2
            ORDER BY 1, 2
        """),

        "matched_entity_uuids_case_insensitive": one("""
            SELECT COUNT(*)
            FROM node_labels l
            WHERE EXISTS (
                SELECT 1
                FROM entities n
                WHERE UPPER(n.node_uuid) = UPPER(l.uuid)
            )
        """),

        "unmatched_entity_uuids_case_insensitive": one("""
            SELECT COUNT(*)
            FROM node_labels l
            WHERE NOT EXISTS (
                SELECT 1
                FROM entities n
                WHERE UPPER(n.node_uuid) = UPPER(l.uuid)
            )
        """),

        "ambiguous_entity_uuids_case_insensitive": one("""
            SELECT COUNT(*)
            FROM (
                SELECT UPPER(l.uuid) AS uuid
                FROM node_labels l
                JOIN entities n
                    ON UPPER(n.node_uuid) = UPPER(l.uuid)
                GROUP BY 1
                HAVING COUNT(DISTINCT n.entity_kind) > 1
            )
        """),
    }

    report["reapr_edge_labels"] = {
        "rows": one("""
            SELECT COUNT(*) FROM edge_labels
        """),

        "label_distribution": rows("""
            SELECT
                attack_chain,
                vertex_label,
                COUNT(*) AS rows
            FROM edge_labels
            GROUP BY 1, 2
            ORDER BY 1, 2
        """),

        "matched_event_uuids_case_insensitive": one("""
            SELECT COUNT(*)
            FROM edge_labels l
            WHERE EXISTS (
                SELECT 1
                FROM events e
                WHERE UPPER(e.event_uuid) = UPPER(l.edge_uuid)
            )
        """),

        "unmatched_event_uuids_case_insensitive": one("""
            SELECT COUNT(*)
            FROM edge_labels l
            WHERE NOT EXISTS (
                SELECT 1
                FROM events e
                WHERE UPPER(e.event_uuid) = UPPER(l.edge_uuid)
            )
        """),

        "matched_vertex_uuids_case_insensitive": one("""
            SELECT COUNT(*)
            FROM edge_labels l
            WHERE EXISTS (
                SELECT 1
                FROM entities n
                WHERE UPPER(n.node_uuid) = UPPER(l.vertex_uuid)
            )
        """),

        "unmatched_vertex_uuids_case_insensitive": one("""
            SELECT COUNT(*)
            FROM edge_labels l
            WHERE NOT EXISTS (
                SELECT 1
                FROM entities n
                WHERE UPPER(n.node_uuid) = UPPER(l.vertex_uuid)
            )
        """),

        "duplicate_chain_edge_pairs": one("""
            SELECT COUNT(*)
            FROM (
                SELECT
                    attack_chain,
                    UPPER(edge_uuid)
                FROM edge_labels
                GROUP BY 1, 2
                HAVING COUNT(*) > 1
            )
        """),

        "exact_duplicate_chain_edge_pairs": one("""
            SELECT COUNT(*)
            FROM (
                SELECT
                    attack_chain,
                    UPPER(edge_uuid)
                FROM edge_labels
                GROUP BY 1, 2
                HAVING COUNT(*) > 1
                   AND COUNT(vertex_uuid) = COUNT(*)
                   AND COUNT(vertex_label) = COUNT(*)
                   AND COUNT(DISTINCT UPPER(vertex_uuid)) = 1
                   AND COUNT(DISTINCT vertex_label) = 1
            )
        """),

        "conflicting_duplicate_chain_edge_pairs": one("""
            SELECT COUNT(*)
            FROM (
                SELECT
                    attack_chain,
                    UPPER(edge_uuid)
                FROM edge_labels
                GROUP BY 1, 2
                HAVING COUNT(*) > 1
                   AND (
                       COUNT(DISTINCT COALESCE(UPPER(vertex_uuid), '<NULL>')) > 1
                       OR COUNT(DISTINCT COALESCE(vertex_label, '<NULL>')) > 1
                   )
            )
        """),

        "incomplete_duplicate_chain_edge_pairs": one("""
            SELECT COUNT(*)
            FROM (
                SELECT
                    attack_chain,
                    UPPER(edge_uuid)
                FROM edge_labels
                GROUP BY 1, 2
                HAVING COUNT(*) > 1
                   AND (
                       COUNT(vertex_uuid) < COUNT(*)
                       OR COUNT(vertex_label) < COUNT(*)
                   )
            )
        """),

        "coverage_by_attack_chain": rows("""
            SELECT
                l.attack_chain,
                COUNT(*) AS label_rows,
                COUNT(*) FILTER (
                    WHERE EXISTS (
                        SELECT 1
                        FROM events e
                        WHERE UPPER(e.event_uuid) = UPPER(l.edge_uuid)
                    )
                ) AS matched_event_rows
            FROM edge_labels l
            GROUP BY 1
            ORDER BY 1
        """),

        "unmatched_by_attack_chain": rows("""
            SELECT
                l.attack_chain,
                COUNT(*) AS unmatched_rows
            FROM edge_labels l
            WHERE NOT EXISTS (
                SELECT 1
                FROM events e
                WHERE UPPER(e.event_uuid) = UPPER(l.edge_uuid)
            )
            GROUP BY 1
            ORDER BY 1
        """),

        "unmatched_examples": rows("""
            SELECT
                l.attack_chain,
                l.edge_uuid,
                l.vertex_uuid,
                l.vertex_label
            FROM edge_labels l
            WHERE NOT EXISTS (
                SELECT 1
                FROM events e
                WHERE UPPER(e.event_uuid) = UPPER(l.edge_uuid)
            )
            ORDER BY l.attack_chain, l.edge_uuid
            LIMIT 25
        """),

        "duplicate_chain_edge_examples": rows("""
            SELECT
                attack_chain,
                UPPER(edge_uuid) AS edge_uuid,
                COUNT(*) AS rows,
                COUNT(DISTINCT UPPER(vertex_uuid))
                    AS distinct_vertices,
                COUNT(DISTINCT vertex_label)
                    AS distinct_vertex_labels
            FROM edge_labels
            GROUP BY 1, 2
            HAVING COUNT(*) > 1
            ORDER BY rows DESC, attack_chain, edge_uuid
            LIMIT 25
        """),
    }

    # Fail closed:
    # PASS means entity identity, event endpoint mapping,
    # REAPr node/edge joins, and duplicate annotation
    # consistency checks are structurally unambiguous.
    #
    # Exact duplicate annotations are reported but do not
    # automatically fail the mapping.
    # Conflicting duplicate annotations require review.
    report["mapping_status"] = "PASS" if (
        report["entity_identity"]["duplicate_hash_ids"] == 0
        and report["entity_identity"]["duplicate_index_ids"] == 0
        and report["entity_identity"][
            "duplicate_node_uuids_case_insensitive"
        ] == 0
        and report["entity_identity"]["null_or_empty_identity_rows"] == 0

        and report["event_endpoint_mapping"]["unmatched_hash_ids"] == 0
        and report["event_endpoint_mapping"]["ambiguous_hash_ids"] == 0
        and report["event_endpoint_mapping"]["index_id_mismatches"] == 0

        and report["reapr_node_labels"][
            "unmatched_entity_uuids_case_insensitive"
        ] == 0
        and report["reapr_node_labels"][
            "ambiguous_entity_uuids_case_insensitive"
        ] == 0

        and report["reapr_edge_labels"][
            "unmatched_event_uuids_case_insensitive"
        ] == 0
        and report["reapr_edge_labels"][
            "unmatched_vertex_uuids_case_insensitive"
        ] == 0
        and report["reapr_edge_labels"][
            "conflicting_duplicate_chain_edge_pairs"
        ] == 0
        and report["reapr_edge_labels"][
            "incomplete_duplicate_chain_edge_pairs"
        ] == 0
    ) else "REQUIRES_REVIEW"

    report["training_eligibility"] = "NOT_ESTABLISHED"

    con.close()
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)

    parser.add_argument(
        "--source",
        required=True,
        type=Path,
        help="Directory containing all six pinned THEIA E3 Parquet tables",
    )
    parser.add_argument(
        "--memory-limit",
        default="4GB",
    )
    parser.add_argument(
        "--threads",
        type=int,
        default=4,
    )
    parser.add_argument(
        "--output",
        type=Path,
        help="JSON report path, preferably outside the Git checkout",
    )

    args = parser.parse_args()

    try:
        report = audit(
            args.source.expanduser().resolve(),
            args.memory_limit,
            args.threads,
        )
    except Exception as exc:
        print(
            f"THEIA E3 relationship audit failed: {exc}",
            file=sys.stderr,
        )
        return 2

    rendered = json.dumps(
        report,
        indent=2,
        sort_keys=True,
    )

    if args.output:
        output_path = args.output.expanduser().resolve()
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(
            rendered + "\n",
            encoding="utf-8",
        )

    print(rendered)

    return 0 if report["mapping_status"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
