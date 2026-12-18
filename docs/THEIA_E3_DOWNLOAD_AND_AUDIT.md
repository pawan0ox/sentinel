# THEIA E3: download and local preflight

This guide downloads the public flattened THEIA E3 mirror into a directory
outside the Git checkout. The raw dataset and generated audit reports must not
be committed to Sentinel.

## Source and pinned revision

Repository: https://huggingface.co/datasets/alafage/darpa_tc_e3_theia

Pinned mirror revision:
`690e8889c36429db1f62da22ec7ac06254d76e6a`

The mirror currently exposes these Parquet files:

- `event_table.parquet` — flattened event/edge table (about 536 MB)
- `file_node_table.parquet`
- `netflow_node_table.parquet`
- `process_node_table.parquet`
- `reapr_edge_labels.parquet`
- `reapr_node_labels.parquet`

The two REAPr label tables are kept separate from the event table. They are
not to be interpreted as original DARPA ground truth without documenting the
REAPr label provenance. The mirror's published license is CC0-1.0; verify
source and redistribution terms before republishing any raw data.

## Download on Ubuntu

Run from the Sentinel repository with its virtual environment active:

```bash
cd ~/sentinel
source .venv/bin/activate

python -m pip install --upgrade huggingface_hub
mkdir -p ~/sentinel-data/external/THEIA_E3

hf download alafage/darpa_tc_e3_theia \
  --repo-type dataset \
  --revision 690e8889c36429db1f62da22ec7ac06254d76e6a \
  --local-dir ~/sentinel-data/external/THEIA_E3
```

This downloads the pinned repository snapshot, including the event, node, and
REAPr label Parquet files. It does not place data inside the Git repository.

Check that the files arrived:

```bash
find ~/sentinel-data/external/THEIA_E3 -maxdepth 2 -type f -printf '%f (%s bytes)\\n'
du -sh ~/sentinel-data/external/THEIA_E3
```

## Run the structural preflight

Install the auditor dependency if needed, then run:

```bash
python -m pip install 'pyarrow>=18'
python scripts/audit_theia_e3_parquet.py \
  --source ~/sentinel-data/external/THEIA_E3 \
  --check-unique-event-ids \
  --output ~/sentinel-data/external/THEIA_E3-audit.json
```

When the source is a directory containing the mirror's companion tables, the
auditor selects `event_table.parquet` for the flattened-edge schema check.
It does not incorrectly require node-table files to have event-table columns.
If the directory does not contain `event_table.parquet`, it audits discovered
Parquet files and reports incompatible schemas.

Inspect the report:

```bash
python -m json.tool ~/sentinel-data/external/THEIA_E3-audit.json | less
```

## What this does not do

- It does not convert THEIA rows into Sentinel `SecurityEvent` records.
- It does not inject historical rows into runtime collectors, USEF, or storage.
- It does not infer PID, PPID, UID, executable identity, or socket attribution.
- It does not assign benign/malicious labels or approve training eligibility.
- It does not merge REAPr labels into original event records.

The next engineering step depends on the actual audit output and the schemas of
all node/label tables. Only after those are inspected should a separate,
offline adapter be designed. Keep THEIA attack-labelled evaluation separate
from the approved PIDSMaker benign training corpus and from live runtime data.
