# PIDSMaker external review workflow

This workflow creates a reproducible, separate human-review record for the
PROVENANCE_BENIGN external corpus. It does not alter source Parquet files,
local Sentinel session sidecars, or local train/validation/test partitions.

## What is committed

- scripts/pidsmaker/build_review_recommendation.py
  - Reads the four PIDSMaker Parquet tables.
  - Verifies event UUID uniqueness and endpoint references.
  - Reconstructs the process family rooted at proc_15471 (21_browser.sh).
  - Follows both EVENT_CLONE and PROC-to-PROC EVENT_EXECUTE ancestry.
  - Separates candidate events, held events, unsupported relations, and events
    outside this scenario.
  - Produces a recommendation only; it never approves events.
- scripts/pidsmaker/create_external_approval.py
  - Requires an explicit human confirmation flag.
  - Verifies candidate event UUIDs against the original Parquet event table.
  - Checks that review partitions are disjoint and account for every source event.
  - Writes a separate approvals.json and review-record.json.

The source corpus and generated review artifacts are not committed. Keep the
Parquet data outside the Git repository.

## Requirements

Run from the Sentinel virtual environment. Install the external Parquet reader
if it is not already installed:

~~~bash
python -m pip install -r sentinel/tpad/dataset/external/requirements.txt
~~~

## Step 1 — Build the recommendation

~~~bash
python scripts/pidsmaker/build_review_recommendation.py \
  --source ~/sentinel-data/external/PROVENANCE_BENIGN \
  --output ~/sentinel-data/external/pidsmaker-review-recommendation.json
~~~

The default scenario root is proc_15471, whose command is 21_browser.sh.
The default attribution-review holds are proc_28630 and proc_28845. If
those identifiers differ in another export, inspect the process records and
supply the appropriate --hold-process proc_N arguments. The default holds
are intentionally conservative.

The recommendation is not an approval. Review its counts and evidence before
proceeding.

## Step 2 — Create the external approval sidecar

Only run this after the reviewer has personally confirmed that the identified
21_browser.sh workload and its expected browser, screenshot, download,
DNS/TLS, and synthetic-profile actions were intentional and benign.

~~~bash
python scripts/pidsmaker/create_external_approval.py \
  --source ~/sentinel-data/external/PROVENANCE_BENIGN \
  --recommendation ~/sentinel-data/external/pidsmaker-review-recommendation.json \
  --reviewer "YOUR_REVIEWER_ID" \
  --confirm-browser-workload-benign
~~~

The output is written outside the source dataset:

~~~text
~/sentinel-data/external/PROVENANCE_BENIGN-review/21_browser.sh/
├── approvals.json
└── review-record.json
~~~

The approval tool refuses to run without the explicit confirmation flag,
validates source UUIDs, refuses overlapping review partitions, and does not
overwrite existing review files unless --force is supplied.

## Important integration boundary

This workflow produces an external approval sidecar. The legacy load_provenance_benign_parquet() path remains an unfiltered
exploratory importer and does not establish benign status. For approved
pretraining, use load_approved_provenance_benign_parquet(source_dir,
approval_file). This path validates the sidecar schema, reviewer and timestamp,
source event count, exact source SHA-256 (manifest plus all four Parquet tables),
UUID uniqueness and membership, and the companion review-record.json partition
lists. The approved UUIDs must be exactly the candidate partition after held,
unsupported, and outside-scenario UUIDs are excluded. It then constructs TPAD graphs, windows,
features, and model inputs using only approved event UUIDs. An approved UUID
with an unsupported relation is rejected rather than silently skipped.

Example:

~~~python
from sentinel.tpad.dataset.external import load_approved_provenance_benign_parquet

result = load_approved_provenance_benign_parquet(
    "~/sentinel-data/external/PROVENANCE_BENIGN",
    "~/sentinel-data/external/PROVENANCE_BENIGN-review/21_browser.sh/approvals.json",
)
assert result.approval_applied
print(result.approved_event_count, result.session.window_count)
~~~

The original corpus and generated approval artifacts remain outside Git.
Keep this external pretraining material separate from reviewed local sessions.
Do not use it as local validation/test data. The PIDSMaker corpus has no
upstream ground-truth labels, and events outside this scenario remain
unreviewed—not malicious by default.
