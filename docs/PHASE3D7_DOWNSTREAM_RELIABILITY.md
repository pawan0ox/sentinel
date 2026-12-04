# Phase 3D.7 downstream reliability and delivery contract

## Pipeline and ownership

```mermaid
flowchart LR
    C[CN_PROC and procfs collectors] --> Q[Observation queue and identity claim]
    Q --> N[Normalization]
    N --> F[USEF bounded priority buffer]
    F --> G[Context and graph]
    F --> B[SQLite event admission]
    G --> D[Detection]
    D --> I[Scoring and incidents]
    I --> W[SQLite incident transaction]
    I --> P[Policy in audit mode during validation]
    B --> W
```

The runtime processes collector returns in collector order. The CN_PROC collector removes pending observations from a bounded queue and then claims facts. Its existing delivered counter counts collector handoff. Registry claims prevent duplicate lifecycle observations across collectors. A runtime-managed claim holds a sequence-specific abandonment callback. Normalization failures, intentionally untranslatable observations, publication errors and USEF rejection or eviction before fan-out release the claim. Exact PID/starttime and sequence checks protect newer claims, and release invalidates PID matching evidence from that claim while retaining the observed lifecycle order fence. A subsequently observed equivalent fact can be accepted. A source that had already suppressed a duplicate may have advanced its cursor by the time a queued event is evicted. This path has no replay outbox.

The USEF buffer counts admission drops and evictions, then categorizes completed dispatches as complete, partial, failed or unrouted. A subscriber result means its handler returned. The storage handler admits events to its buffer. The commit is measured independently. The runtime wires the stages in causal order, with Context first, storage event admission second, and Detection dependent on successful Context handling for the same event. Independent subscribers continue even if Context fails. Rule and incident listener failures have separate counters because those stages isolate their own callbacks. Failed fan-out is not replayed since successful handlers may already have acted. Retries that are safe at the SQLite event batch boundary reuse the original event IDs and retain the bounded batch after rollback. A failed incident write is visible and can be persisted again using the same incident/detection IDs. It is not automatically replayed through scoring or policy. Delivery is process-local and there is no crash-durable outbox or exactly-once guarantee.

| Boundary | Failure or risk | Owner and behavior |
|---|---|---|
| Kernel/connector | Real loss, silent loss, lost lifetime | Collector records indications and provenance. Event history remains incomplete after reconciliation. |
| Enqueue | Queue full or listener handling failure | Connector records overflow and health diagnostics. No claim for an unqueued observation. |
| Drain and claim | Reconciliation exception before drain, invalid session, duplicate, claim failure | Reconciliation runs before queue removal. The drain reports stale, duplicate and failed claims independently. |
| Translation and admission | Validation/translator failure, missing translator, publish rejection or eviction | Runtime counts and releases a managed claim before fan-out. Other observations continue. |
| Context | PID-only lifecycle, exact older holder or exception | Unknown lifecycle stays in evidence. Only matching exact EXIT changes an exact node. Failed Context blocks dependent detection for that event. |
| Detection | Rule or listener failure | Isolated and counted. Successful independent subscribers continue. |
| Incident and policy | Partial listener side effects | Counters expose uncertainty. Replaying arbitrary listeners could duplicate incident or response work. |
| SQLite | Buffer saturation, commit failure, partial incident SQL | Bounded event batch and event ID uniqueness. Rollback preserves the batch. Incident rows, links and detection rows share one transaction. |
| Shutdown | Slow collector, blocked subscriber, failed flush or pending work | Caller waits with a deadline. The owning worker finishes asynchronously and reports pending work and failures. A new worker cannot overlap a live old one. |

## Process identity and uncertainty

Process lifecycle identity uses PID and observed starttime. Kernel timestamp, observation timestamp, collector, continuity generation, attribution, metadata availability and parent identity remain in the normalized event or its metadata. Existing serialized events load without the new keys. An exact EXIT addresses its own graph key, including when it arrives before its matching image. PID reuse marks the previous key superseded without adding a fabricated EXIT. A delayed exact event does not replace the current key with an older starttime. Ambiguous PID-only lifecycle remains queryable as an observation and cannot overwrite or terminate an exact graph node. Historical graph identity can remain stale when notifications were missed and no exact evidence supersedes it. Reconciliation still reports current state in diagnostics without inventing lifecycle output.

The graph uses a recorded parent starttime when available and excludes a holder that began after the child. A numeric parent link without starttime remains conditional ancestry. A rekey requires a compatible parent age and a current placeholder. Identity-aware rules and incident attribution resolve graph keys bound to the triggering observations. A newer holder of a former parent PID cannot make an incident inherit the prior parent's ancestry. An incident may contain evidence from several related exact process identities. The runtime keeps the previously associated identity for non-lifecycle events in its bounded event window. Network and file attribution with only a numeric PID still inherits the originating collector's limits.

## Shutdown and tests

The runtime signals its loop, lets the owning thread finish the active pass, stops collectors, drains eligible remaining connector observations, dispatches up to the configured fabric bound, flushes SQLite and closes the writer thread's connection. A blocked handler cannot be killed safely in-process. The deadline bounds the caller's wait, and incomplete shutdown remains observable. A process crash can still lose in-memory work. Store the database on a local filesystem for native experiments.

The deterministic tests exercise translation failure in both source orders, simultaneous registry claims, expired callbacks, pressure and partial fan-out, SQLite rollback and idempotent persistence retry, PID ambiguity and delayed ordering, graph dependency failures, SEN-003 event identity/score/independent SQLite readback, and shutdown during a blocked poll. These are local correctness controls. The upgraded native harness independently records child identities, connector notifications, raw and normalized facts, graph edges, rule results and SQLite readback for service-child and test-binary scenarios. Its native result is pending. Production ingestion remains synchronous, and production collector instrumentation defaults remain off.
