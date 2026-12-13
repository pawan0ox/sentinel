# TPAD dataset review policy

This policy creates a separate review layer. It does not edit raw JSONL events,
manifests, or collection labels.

## Quarantine

Events with `process_name == "(sd-close)"` and an event type beginning with
`process.` are placed in
`quarantined_excluded_from_benign_pool`. For the reviewed December 7 session,
the exact event IDs are listed in the generated review sidecar. The three
60-second epoch-aligned windows overlapping the observed burst, and adjacent
sequence pairs containing either affected window, are excluded from the
benign-candidate pool.

## First benign-candidate rule

An event is only a `benign_candidate_pending_review` when all of the following
hold:

1. Its session has an explicit collection label.
2. The label says `risk_category=acceptable` and
   `training_partition=benign_candidate_pending_review`.
3. `training_eligible=false` and `review_status=unreviewed`.
4. Synthetic ingress is disabled.
5. Every declared scenario run completed without an error.
6. The event is a file event under the dedicated generator workspace.
7. Its filename contains the exact collection run ID.
8. Its timestamp falls within the collection run's recorded start/end interval.

This is a review candidate, not an approved benign label. Process and network
events require independent PID/timestamp correlation against retained generator
logs before they can qualify under a future rule.

## Hold categories

- Network events with missing PID or unresolved attribution are held for
  attribution review, not discarded.
- All other events without sufficient event-level provenance remain in manual
  review.
- No automatic benign approval is permitted.

## Reproducibility and safety

The review decision is linked to the original `event_id`. Raw sessions remain
immutable. Quarantine and candidate decisions are reversible sidecar metadata.


## Orchestration integration and explicit approvals

The dataset orchestrator consumes the generated decision sidecar plus a separate
human-maintained `approvals.json`. Generated `*-decisions.jsonl` files remain
immutable and are hash-checked against `review-summary.json`.

Example approval document:

```json
{
  "schema_version": 1,
  "sessions": {
    "SESSION_DIRECTORY_NAME": {
      "reviewer": "reviewer identifier",
      "reviewed_at": "2026-12-09T12:00:00+00:00",
      "approved_benign_event_ids": [
        "exact-event-id-after-human-review"
      ]
    }
  }
}
```

Only explicitly listed event IDs are treated as human-approved. Candidate,
manual-review, and attribution-hold decisions are never promoted automatically.
Quarantined event IDs cannot be approved. A 60-second window is eligible only
when every event in its half-open `[start, end)` interval is explicitly approved.
A window overlapping a verified quarantine interval is always excluded.

When windows are removed, sequence samples are built only within contiguous
runs of retained windows. The sequence builder therefore cannot bridge a
removed window and accidentally create a false next-window target.

Call `build_training_dataset(plan, review_sidecar_dir=...)` with the directory
containing the generated sidecar and `approvals.json`. The directory is
mandatory (it may also be supplied as `plan["review_sidecar_dir"]`). Missing
approvals do not imply approval: event-containing windows remain excluded.
The orchestrator accepts either an explicit `approved_benign` session-level
decision or `accepted_for_event_review`. The latter only permits the session
to proceed to event-level review; it does not approve any event as benign.
Every event in an eligible window must still have a separate explicit human
approval in `approvals.json`.

Production plans require non-empty train, validation, and test UTC-day splits.
The optional `development_two_day` mode permits exactly two UTC days assigned
to train and validation, with no test split. Development datasets are
experimental only and must never be used to report final test metrics.

The integration is read-only with respect to source sessions and generated
decision files. Human approval records are separate review metadata.
