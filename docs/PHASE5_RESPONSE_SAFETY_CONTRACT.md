# Phase 5 response safety contract

The Phase 5 profile records a recommendation. A separate authorized request can reserve and run a simulator. There is no Phase 5 path from either of these to an operating-system enforcement executor. Neither a successful simulation nor an audited LOG establishes containment. When the profile is enabled, the incident API also rejects manual transitions to `contained`. Legacy configurations retain their previous behaviour.

| Recorded state | Meaning |
| --- | --- |
| Recommended, pending approval | A recent policy decision offers simulation. The database need not have a workflow row yet. |
| Denied or expired | A requirement failed. An existing denial without a reservation can be replaced by a later request. |
| Attempting, authorization recorded | SQLite durably reserved this incident's sole attempt. Whether the simulator ran is unresolved. |
| Simulated | The simulator returned the expected success result and the outcome was persisted. |
| Failed | The requested mock simulation failed. The attempt remains reserved. |
| Unconfirmed | Completion failed to persist or was interrupted. The outcome remains unknown. |
| Already processed | A request encountered the same incident's reserved or completed attempt. It has no second side effect. |

The default simulator is deterministic and has no external side effects. A successful return says nothing about process state. Every workflow has `containment_executed=false` and `containment_confirmed=false`. The `simulator_invoked` field can be null when an interruption makes invocation unverified. Outcome and reservation are separate transactions. If reservation cannot be committed, the simulator does not run. If completion cannot be committed, the reservation prevents replay. Restart converts attempting rows to unconfirmed. The tool never resolves or marks incidents contained because of an audit record.

Run one Sentinel runtime per local SQLite database. Multiple requests are serialized in the runtime and the database uses a write transaction to reserve one attempt per incident. SQLite can arbitrate duplicate reservations across connections. Simultaneous runtimes sharing a database are outside the startup and recovery contract.

The local workflow journal defaults to 4,096 distinct incident rows and six reservations per rolling minute, including reservations that are later rejected. It fails closed at capacity rather than evicting durable deduplication records. Missing resources, invalid status and rate limits are visible to callers. New evidence-policy decision history keeps the newest 10,000 unreferenced decisions and any decision referenced by the journal. The existing SQLite incident, event-retention and legacy decision contracts remain in force. SQLite is the durable record, so deleting the database also removes the historical guarantees. The audit journal keeps the latest unreserved denial per incident, not a forensic log of every attempted request.

Target verification uses read-only, descriptor-bound procfs inspection and repeats after the reservation. It compares PID and starttime, process name, real UID and effective UID. It also rejects PID 1, configured protected PIDs, Sentinel and its ancestor processes, root-owned targets, other users' targets, uninspectable or exited processes and any configured name-allowlist failure. Procfs remains a snapshot. PID starttime has finite resolution and an identity can still change after the check. The simulator never acts on the operating system, including during such a race. A future real response needs a separately authorized, reviewed design and independent outcome verification.
