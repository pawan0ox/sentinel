# THEIA E3: dataset decision and integration boundary

## Decision

THEIA E3 is a worthwhile **external evaluation / research dataset**, but it must
not be injected into Sentinel's live runtime collector or automatically treated
as benign training data.

The public PIDSMaker catalogue describes THEIA E3 as Linux provenance telemetry
with approximately 1.26 million nodes, 44.4 million events, two attack scenarios,
and about 0.71 GB of preprocessed Parquet data. This makes it more relevant to
Sentinel's Linux endpoint provenance graph than Windows-only telemetry, while
still being a historical benchmark rather than a substitute for live host data.

Sources:

- DARPA Transparent Computing E3 release and CDM schema:
  https://github.com/darpa-i2o/Transparent-Computing/blob/master/README-E3.md
- PIDSMaker dataset catalogue and supported dataset workflow:
  https://ubc-provenance.github.io/PIDSMaker/guide/datasets/
- PIDSMaker source project:
  https://github.com/ubc-provenance/PIDSMaker
- Flattened THEIA E3 Parquet mirror:
  https://huggingface.co/datasets/alafage/darpa_tc_e3_theia

The Hugging Face mirror declares CC0-1.0 for that mirror and says it packages
THEIA E3 with REAPr node and edge labels. That is not a reason to silently
conflate REAPr labels with original DARPA ground truth: any experiment using
those labels must name and cite REAPr explicitly. Confirm the source-specific
terms and provenance before redistributing raw data.

## Why it is not yet a runtime-ready training source

The flattened Parquet mirror exposes edge-oriented fields such as
`src_node`, `src_index_id`, `operation`, `dst_node`, `dst_index_id`,
`event_uuid`, and `timestamp_rec`. Those are useful for provenance graph
construction, but they do not by themselves prove that Sentinel can faithfully
recover all runtime fields: PID/PPID, UID, executable identity, process start
time, socket attributes, or collector-specific attribution.

Sentinel's runtime event contract is `SecurityEvent` in `sentinel/schema.py`.
Its Linux collectors emit `RawObservation` records which pass through
`sentinel/normalize.py`; the USEF then distributes those normalized events.
THEIA is an offline historical source. It should enter through a separate
read-only dataset adapter that emits the same canonical event contract or
directly builds audited provenance graph records—not through a fake live
collector and not by replaying benchmark rows into the production event bus.

## Required integration gates

1. Pin the exact THEIA E3 source/export and record its checksum, schema, source
   release, and any REAPr label version separately.
2. Audit the complete entity and event tables, not only the flattened edge
   mirror. Verify entity kinds, endpoint references, operation semantics,
   timestamp units/timezone, stable event IDs, and duplicate handling.
3. Map only lossless operations to Sentinel relations and event types. Keep
   unsupported relations in an explicit count/hold partition; never relabel
   them as a different operation.
4. Do not infer PID, PPID, UID, process name, or socket attribution from an
   opaque node ID unless the source schema proves the mapping. Preserve source
   IDs in metadata and namespace imported event IDs.
5. Keep attack labels in a separate evaluation-label channel. Never place
   attack-labelled events in the benign training partition.
6. Split chronologically by capture time, keep all overlapping windows from a
   time segment in one split, fit normalizers on train only, select thresholds
   on validation only, and evaluate once on held-out test.
7. Compare imported event/relation distributions with actual Sentinel runtime
   captures. Document unsupported runtime coverage: current inotify file
   events have no PID attribution, and procfs socket attribution may be partial.
8. Benchmark memory and load time before full import. The 44.4M-event scale is
   materially larger than the current two-day local development sample.

## What this commit adds

`scripts/audit_theia_e3_parquet.py` is a read-only structural preflight for the
flattened Parquet mirror. Opaque 64-character hexadecimal identifiers are
summarized as a bounded `64-char-hex` bucket rather than emitted as millions of
unique keys.

`scripts/audit_theia_e3_relations.py` is a separate full-table identity and
REAPr relationship audit. It uses DuckDB to query all six Parquet tables in
place, checks event endpoint `hash_id`/`index_id` joins, entity identity
collisions, and REAPr node/edge label joins. It reports join coverage without
merging labels or creating runtime events. It may take time and temporary disk
space on the 44.4M-row event table. It streams row batches, reports schema, operation and
node-ID-prefix distributions, checks endpoint/index/timestamp/event-ID shape,
and optionally checks global event UUID uniqueness with a temporary on-disk
SQLite index. It does not modify source data, infer entity types, import events,
or claim training eligibility.

Example:

```bash
source .venv/bin/activate
python -m pip install 'pyarrow>=18' 'duckdb>=1.2'
python scripts/audit_theia_e3_parquet.py \
  --source ~/sentinel-data/external/THEIA_E3 \
  --check-unique-event-ids \
  --output ~/sentinel-data/external/THEIA_E3-audit.json
```

Run this against the extracted Parquet directory. A successful structural audit is only the first gate; it does not certify runtime mapping or model
training readiness.

Run the complete entity/label relationship audit after the structural preflight:

```bash
python scripts/audit_theia_e3_relations.py \\
  --source ~/sentinel-data/external/THEIA_E3 \\
  --memory-limit 4GB --threads 4 \\
  --output ~/sentinel-data/external/THEIA_E3-relations-audit.json
```

The relationship audit is read-only. It can be resource-intensive because it
joins both endpoints for all events and checks REAPr annotations against the
event/entity UUIDs. Its `mapping_status` is a structural join result, not a
claim that all operation semantics or labels are valid.

## Recommendation for Sentinel

Continue using:

- live Sentinel runtime collectors for deployment telemetry and runtime
  distribution checks;
- the already reviewed PIDSMaker benign corpus only for the approved
  pretraining role documented in its sidecar workflow;
- THEIA E3 initially as a separate attack-labelled evaluation / graph-coverage
  candidate, after the source and label audit.

Do not merge THEIA into the current approved-benign corpus or local
train/validation/test splits. Do not change the runtime collectors merely to
make historical benchmark records look like live observations.
