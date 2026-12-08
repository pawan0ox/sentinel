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
