# Phase 4 detection architecture

Phase 3 accepted commit `47020e0db92677eac4e42250c471d92d58ce6868` is owner-reported. The verified pre-change snapshot independently preserves its detector and runtime files. Phase 4 keeps collectors, normalized event schema, USEF, scoring, persistence and policy interfaces. The runtime selects the new contextual profile only when `detection.behaviour.enabled` is true. The default profile still runs SEN-001–007.

## Baseline audit

- `SecurityEvent` normalizes process, privilege, file, network and device receipts. PID/starttime and some parent/continuity facts exist on process observations. Network inode ownership can supply a PID. Native file and USB inputs lack independently linked actor or mount identity. Kernel process timestamps can coexist with the UTC observation timestamp.
- `ContextEngine` maintains the graph, the 50,000-event retention cap, an event lookup, process PID/starttime keys and ancestry. A legacy graph lookup may associate a non-process event by the current PID. Graph edges have separate observed, inferred and temporal grades.
- Phase 3 already performs correlations. SEN-001 looks for a USB, shell and outbound sequence. SEN-002 combines writable execution, privilege and sensitive-file activity. SEN-003 uses service ancestry. Other rules cover mass file changes, outbound shells, writable executables and unexpected elevation. The comparative baseline runs all seven actual rules.
- Detection emits linked evidence and deduplicates within a cooldown. Threat scoring assigns configured evidence weights. Incident correlation uses exact graph identities and bounded time windows, persists results in SQLite and retains incident explanations and timelines. USEF runs Context before dependent detection and keeps storage as an independent subscriber.
- `SentinelRuntime.ingest()` provides normalized replay. The dashboard already displays incident timeline, graph, evidence, confidence, rule links, score and collector status. Phase 4 extends the incident detail using the existing API JSON payload.

## Contextual pilot

```mermaid
flowchart LR
    A[Collectors] --> B[Normalization and USEF]
    B --> C[Context Engine and bounded graph]
    B --> D[Detection Engine]
    C --> D
    D --> E[Opt-in bounded receipt index]
    E --> F[Contextual hypotheses and evidence]
    F --> G[Existing scorer and incident engine]
    G --> H[SQLite, API and dashboard]
```

The receipt index sits beside the existing graph at the detection stage. It takes identity and object evidence from admitted event records. The graphical view shows observed relationships; the index avoids mutable current-node labels and legacy PID fallback when proving a detection. The following are hypotheses for analyst review.

| Rule | Hypothesis and required evidence | Corroboration, lookalikes and error risks |
|---|---|---|
| SEN-101 | Removable-device execution. An attachment token verified by the producer appears on a later exact executable under the configured removable path, with no intervening recorded detach. | Nearby USB insertion, a similar device or a legacy device ID is insufficient. Legitimate media tools can match. Current sysfs discovery does not supply the linkage. Explanation names the shared device receipt and the uncertainty about who initiated the activity. |
| SEN-103 | A writable shell or interpreter starts under an exact known service parent. Requires a preceding service image and the child's independently observed parent identity. | A typical shell installed at a system path, unrelated child or reused parent PID fails the relationship. Legitimate wired service maintenance can match. Parent exec before runtime observation and lost short child lifetimes reduce coverage. Explanation ties the child to the specific earlier service. |
| SEN-104 | An exact writable executable precedes same-identity writes to two different sensitive paths. | Duplicate notifications and a second write to the same path are insufficient. Two authorized changes can match. Inotify does not attribute writes to exact actors. Explanation names the count and evidence IDs; content and authorization are unknown. |
| SEN-105 | A writable shell or interpreter precedes a fresh exact-attributed outbound connection from the same process image. | Inbound, baseline, unresolved or PID-only activity is insufficient. A legitimate writable test client can match. The current socket collector's PID is not enough even when an inode is available. The explanation omits destination reputation and payload claims. |
| SEN-106 | A prior file creation and a later exact writable executable share independently verified file identity and the same path. | A coincident write or reused path is insufficient. Legitimate builds may match. No process is blamed for the initial write without attribution. The current file collector does not issue a verified file token. |
| SEN-107 | An executable from writable storage precedes a known non-root-to-root change on the same identity. Known privileged tools retain the existing classifier exemption. | UID drops, missing old credentials and PID-only evidence fail the hypothesis. Authorized custom helpers can match. Current privilege receipts may lack a common continuity generation, reducing live coverage. Mechanism and authorization remain uncertain. |

Verified object tokens in the fixture input model an independent producer that has bound the token to an object lifetime, including an attachment epoch for USB. They are labels within the controlled evaluation. The pilot never manufactures them from path, VID/PID, socket inode, proximity or a current process lookup. It compares the stored receipts only. The contextual profile replaces the legacy rule set when deliberately enabled. It has narrower coverage, including no broad unattributed mass-file alert.

The dashboard renders a Behaviour evidence expander per contextual detection, showing the identity, evidence strength, continuity, receipt sequence and missing context. Existing incident views retain their score and affected evidence. Serialized evidence uses existing data records and no new mutation endpoints. The profile is audit-only. [Contract](PHASE4_CONTEXT_AND_SCORING_CONTRACT.md) · [Methodology](PHASE4_EXPERIMENTAL_METHODOLOGY.md)
