# TPAD dataset preparation (Stage 4.5)

This command creates a **read-only preparation plan**. It does not copy,
rewrite, relabel, approve, or train on raw event data.

## Human review records

Create a separate review directory, for example:

```bash
mkdir -p ~/sentinel-data/tpad-reviews
```

For each session you have manually reviewed as benign, create
`<session-directory-name>.json` in that directory. Example:

```json
{
  "session": "20261205T195305Z-01eb8e67",
  "decision": "approved_benign",
  "reviewer": "your-reviewer-id",
  "reviewed_at": "2026-12-06T12:00:00Z",
  "notes": "Reviewed the collection scope, activity log, and manifest; routine benign activity only."
}
```

Do not approve low-, medium-, or high-suspicion evaluation sessions. A
generator label is not a human verdict. The session name must exactly match
its directory name. Reviews are kept outside the raw dataset tree.

## Run the preparation report

From the repository root with the project environment active:

```bash
source .venv/bin/activate
python3 -m sentinel.tpad.dataset.prepare \
  ~/sentinel-data/tpad \
  --reviews ~/sentinel-data/tpad-reviews \
  --output ~/sentinel-data/tpad-preparation.json
```

Use `--json` to print the full report to stdout.

## Eligibility and splitting rules

- A session requires an explicit external `approved_benign` review, reviewer,
  timezone-aware review timestamp, and non-empty notes.
- Only `risk_category=acceptable` and
  `training_partition=benign_candidate_pending_review` sessions can qualify.
- Recorder quality, event integrity, recorder loss, USEF loss, fanout, and
  subscriber errors are checked. Missing loss counters fail closed.
- Evaluation-only, unreviewed, malformed, or lossy sessions are excluded.
- At least three distinct UTC days among approved sessions are required.
- Entire UTC days are assigned chronologically to train/validation/test. This
  keeps overlapping 60-second windows (10-second stride) on one side of a
  split boundary. No random window split is used.
- Synthetic-ingress rows are explicitly flagged for exclusion by the eventual
  model loader. Raw event files are not rewritten by this stage.

With the current collection set, expect the report to say that training is not
ready: all existing captures are from one UTC day and are still unreviewed.
Collect and review acceptable benign activity on additional UTC days before
model training or calibration.
