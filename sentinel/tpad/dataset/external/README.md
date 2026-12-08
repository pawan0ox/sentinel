# External provenance data: PIDSMaker PROVENANCE_BENIGN

This integration reads PIDSMaker's original Parquet tables directly and converts supported events into Sentinel TPAD's existing temporal graph windows, feature vectors, and GraphSAGE model inputs. It does not modify the source dataset.

## Dataset facts verified against the downloaded corpus

The downloaded manifest identifies the database as `PROVENANCE_BENIGN`, exported from PostgreSQL. The inspected corpus contains:

- 243,610 event rows
- 10,185 subject rows, 18,935 file rows, and 9,563 network-flow rows (38,683 entities)
- All event source and destination references resolve to one of those entities
- Nine operation names and eleven observed operation/endpoint-kind combinations
- Event timestamps from 2026-03-16 18:51:41.210 UTC to 19:01:03.335 UTC (about 9 minutes 22 seconds)

The timestamps are Unix nanoseconds. The importer converts them to timezone-aware UTC datetimes at Python's microsecond precision; it does not shift or rewrite the event time range.

## Research limitations

- The upstream corpus has no ground-truth labels. The name `PROVENANCE_BENIGN` is not proof that every event is benign.
- PIDSMaker documents a set of scripted workload domains, including attack-like commands. Treat this as external, weakly labelled provenance material, not confirmed benign training data.
- The trace covers only about 9 minutes. It can contribute graph-pretraining examples, but cannot replace Sentinel's multi-day local capture plan or provide independent chronological day-level train/validation/test coverage.
- Keep it in a separate external-pretraining pool. Do not add it to reviewed local-session splits or use it as validation/test data.
- Preserve upstream event UUIDs, row IDs, endpoint IDs, operations, direction, and timestamps in the imported event/edge metadata.
- Unsupported operation/endpoint combinations are counted and skipped; they are not silently relabelled.
- The importer creates internal process identity keys from the numeric suffix of upstream `proc_N` identifiers. These are dataset-local surrogate identifiers, not host PIDs and must never be correlated with live Sentinel processes.

Upstream dataset: https://huggingface.co/datasets/pidsmaker/datasets
Dataset documentation: https://ubc-provenance.github.io/PIDSMaker/guide/datasets/
Project source: https://github.com/ubc-provenance/PIDSMaker

## Download the data

Keep the downloaded corpus outside the Git repository. The dataset files are third-party data and are not committed here.

The files used by the importer should be arranged as:

```text
PROVENANCE_BENIGN/
├── manifest.json
├── event_table/
│   └── part-*.parquet
├── subject_node_table/
│   └── part-*.parquet
├── file_node_table/
│   └── part-*.parquet
└── netflow_node_table/
    └── part-*.parquet
```

The PIDSMaker package's current Python version constraints may exclude Python 3.14. If it does not install in your environment, obtain the Parquet files directly from the Hugging Face dataset repository (as you already did) using Python's standard library; the importer itself does not depend on the PIDSMaker package.

Install the optional Parquet reader in the Sentinel virtual environment:

```bash
python -m pip install -r sentinel/tpad/dataset/external/requirements.txt
```

## Import into TPAD

Run from the repository root:

```python
from sentinel.tpad.dataset.external import load_provenance_benign_parquet

result = load_provenance_benign_parquet(
    "~/sentinel-data/external/PROVENANCE_BENIGN"
)

print("Entities:", result.entity_count)
print("Source events:", result.edge_count)
print("Imported events:", result.imported_edge_count)
print("Skipped events:", result.skipped_edge_count)
print("Skipped operations:", result.skipped_relations)
print("Windows:", result.session.window_count)
print("Time range:", result.timestamp_start, "to", result.timestamp_end)
```

The returned `result.session.model_inputs` are generated with Sentinel's existing `TemporalGraphBuilder`, `TemporalFeatureExtractor`, and `GraphInputBuilder`. This is an import/preparation step only; it does not train a model or mark the dataset as benign.

## Verified relation mapping

The mapping is conditioned on both operation and endpoint kinds. Upstream edge direction is preserved in the graph.

| Upstream operation | Observed endpoints | TPAD event / edge | Treatment |
|---|---|---|---|
| EVENT_READ | FILE → PROC | file.accessed / accessed | Imported; actor is destination process |
| EVENT_WRITE | PROC → FILE | file.modified / modified | Imported |
| EVENT_CLONE | PROC → PROC | process.created / spawned | Imported; child is actor and parent is retained as ppid |
| EVENT_EXECUTE | FILE → PROC | file.accessed / accessed | Imported; actor is destination process; original operation retained |
| EVENT_EXECUTE | PROC → PROC | — | Skipped; no faithful event mapping |
| EVENT_CONNECT | PROC → SOCK or FILE | network.connection / connected_to | Imported |
| EVENT_SENDMSG, EVENT_SENDTO | PROC → SOCK | network.connection / connected_to | Imported |
| EVENT_RECVMSG, EVENT_RECVFROM | SOCK → PROC | network.connection / connected_to | Imported; actor is destination process |
| Other combinations | — | — | Skipped and counted |

The mapping is deliberately conservative: an `EVENT_EXECUTE` process-to-process record is not falsely labelled as a process creation. Review `skipped_relations` on every import.

## Licensing and citation

Check the upstream dataset card and original source-release terms before redistributing the corpus. This repository contains only the adapter, tests, and instructions—not a copy of the third-party Parquet files.

Cite PIDSMaker, the dataset release, and its original provenance-capture sources in research reports.
