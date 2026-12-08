# External provenance data: PIDSMaker PROVENANCE_BENIGN

This integration imports the Linux audit-derived provenance corpus published by PIDSMaker/SPIDER into Sentinel TPAD's existing 60-second/10-second graph-window, feature-extraction, and GraphSAGE model-input pipeline.

## Research limitations

- The upstream corpus is generated from 21 scripted workload domains, including core utilities, compilers, package managers, web servers, databases, browsers **and attack-like commands**.
- It has no ground-truth labels. Do not call every record confirmed benign, and do not use it to claim detection accuracy, false-positive rates, or attack-detection performance.
- Keep it in a separate external-pretraining pool. Do not add it to the reviewed local-session preparation plan or use it as validation/test data.
- Preserve upstream timestamps and entity IDs. Never rewrite timestamps to match Sentinel's December 2026 captures.
- The adapter reports unsupported relations and preserves original relation and endpoint IDs in event metadata.

Upstream source: https://github.com/ubc-provenance/PIDSMaker/tree/spider/scripts/provenance_capture
Dataset documentation: https://ubc-provenance.github.io/PIDSMaker/guide/datasets/

## Acquire the source corpus

PIDSMaker distributes PROVENANCE_BENIGN as a small preprocessed dataset (about 2 MB) through its Hugging Face dataset repository. The documented acquisition command is:

    python3 -m pip install pidsmaker
    pidsmaker download PROVENANCE_BENIGN

PIDSMaker currently documents Python 3.11–3.13. Sentinel's existing environment uses Python 3.14, so use a separate Python 3.13 environment if PIDSMaker's dependencies do not support 3.14. Do not change Sentinel's environment just to obtain this dataset.

The downloader stores Parquet tables under the PIDSMaker datasets cache. The adapter in this directory consumes the upstream spider-branch audit-parser TSV export format:

- entities.tsv: entity_id, entity_type, entity_text
- edges.tsv: src_id, event_type, dst_id, Unix timestamp

The downloaded Parquet dataset is not itself these TSV files. Export it using its manifest and source table schema before invoking the adapter. The upstream spider branch also documents how these TSV exports are produced from auditd logs. Do not invent missing identifiers, process ancestry, or timestamps.

**Safety:** Do not run the upstream workload-generation scripts on your everyday Ubuntu VM. Their README explicitly warns that they modify system state and include attack-like commands. Use a disposable test VM only if reproducing the original collection.

## Import into TPAD

    from sentinel.tpad.dataset.external import load_provenance_benign_tsv
    from sentinel.tpad.dataset.sequence import build_sequence_samples

    result = load_provenance_benign_tsv("/path/to/provenance_data")
    print(result.entity_count, result.imported_edge_count)
    print(result.skipped_relations)

    # The returned LoadedSession already contains Sentinel model inputs.
    sequences = build_sequence_samples(result.session, stride_seconds=10.0)
    print(sequences.sample_count)

The returned model inputs are built using Sentinel's TemporalGraphBuilder, TemporalFeatureExtractor, and GraphInputBuilder. Use the resulting samples only in a separately tracked external-pretraining experiment. Do not merge them into local reviewed train/validation/test splits.

## Mapping policy

| Upstream relation | Sentinel representation | Notes |
|---|---|---|
| EVENT_READ | process → file: accessed | Direct mapping |
| EVENT_WRITE | process → file: modified | Generic write; not split into create/delete/rename |
| EVENT_CLONE | process → process: spawned | Direct mapping |
| EVENT_EXECUTE | process → executable file: accessed | Upstream file→process direction is reversed; original relation retained |
| EVENT_CONNECT, EVENT_SENDTO, EVENT_SENDMSG | process → network: connected_to | Original relation retained |
| EVENT_RECVFROM, EVENT_RECVMSG | network → process: connected_to | Direction retained |
| Other relations, including EVENT_OPEN | skipped and counted | No invented Sentinel relation |

The numeric process IDs are deterministic internal surrogates derived from upstream proc_N identifiers. They are not real host PIDs and must never be correlated with live Sentinel processes.

## Licensing and citation

The upstream dataset card says its preprocessed files are distributed under the terms of their original source releases. Check those terms before redistributing downloaded corpus files. This repository contains the adapter and instructions, not a mirrored copy of the third-party data.

Cite PIDSMaker and the original audit-capture source in any research report. See the upstream dataset documentation and spider-branch README for collection details and bibliography.
