# Phase 5 evidence-aware audit policy

## Baseline audit

Phase 4 uses the existing ordered first-match policy. Each rule can constrain score band, detection rule IDs and process name. The default policy selects BLOCK for critical, ALERT for high-risk or suspicious, and LOG otherwise. A repeated action for an incident is suppressed. An ALLOW, LOG or ALERT decision can record `executed: true` to indicate that policy bookkeeping completed. The meaning differs from a BLOCK whose operating-system action actually ran. The default is audit. A separately configured legacy enforce profile implements guarded pidfd SIGSTOP. Its code, defaults and native obligations are preserved.

The Phase 4 incident engine already stores score components, contextual evidence, attribution and transitions in SQLite. The policy only sees the rule inputs above and did not have contextual approval, per-request expiry, verified recommendation provenance, a simulation journal or an authorization role. The existing API protects manual incident transitions with `SENTINEL_API_TOKEN`. The dashboard already shows severity, score, decisions and supporting evidence.

## Pipeline

```text
Collectors → Event normalization → USEF → Context and detection → Scored incident
                                                       ↓
                   retained events + current health → audit recommendation → SQLite
                                                                               ↓
             confirmed incident + operator approval + current evidence → simulation journal
                                                                               ↓
                                                                  read-only dashboard detail
```

Phase 5 extends the existing runtime listeners and database with one opt-in policy and a simulation workflow. Collectors, USEF, scoring, detection, event normalization and the default configurations retain their existing behaviour. The Phase 4 contextual configuration remains audit-only. `config/phase5-lab.yaml` explicitly selects both contextual detection and the evidence-aware policy.

| Recommendation | Conditions | Audit decision |
| --- | --- | --- |
| Observe | Incident risk below 25 | LOG |
| Analyst review | Risk at least 25 with a simulation restriction, or risk below 50 | ALERT |
| Recommend simulation | Risk at least 50 and all evidence gates satisfied | ALERT |

Simulation requires two distinct qualifying contextual rule IDs and at least three distinct occurrences. Occurrence equality uses event kind, occurrence timestamp, PID and subject. Duplicate receipts never meet the independent occurrence count by themselves. Each contributing detection needs observed evidence, confidence of at least 0.8, ordered stages agreeing with retained observations and stage timestamps in the last 60 seconds. All stages need healthy source observations from the current continuity generation. Phase 5 accepts the exact incident process or a direct independently supported parent relationship from a process observation and a child creation record. Missing or contradictory supporting evidence prevents simulation even if other detections qualified. The collector health check rejects any accumulated source error and rejects absent connector continuity. These checks are intentionally conservative until the collector exposes a stronger per-source freshness contract.

Decisions expose the selected tier, thresholds, supporting event IDs and rules, target identity where supported, restrictions and additional requirements. Incident severity remains visible but high severity alone grants no authority. Confidence is rule evidence quality, not a calibrated probability. The runtime does not use elapsed proximity to attribute a file, socket or device to a process. Existing incident history contributes through the confirmed incident state and recorded contextual detections. No broad exemptions are applied to tool or administrator names.

## Native attribution assessment

| Source or activity | Current policy use | Constraint on simulation |
| --- | --- | --- |
| Exact process lifecycle with a known continuity generation | Audit, review, qualifying evidence | Can contribute with current health and independent corroboration |
| File changes without a verified process identity | Audit or review through available detections | Live inotify observations cannot independently establish a process target |
| Socket FD/inode association | Audit or review where supported | FD association alone is weaker than PID plus independently established starttime |
| USB enumeration | Audit and visibility | Does not establish a mount, file or process relationship |
| Credential transitions | Audit and review according to available provenance | Require a verified actor and a correctly linked, current receipt to qualify |

Future work should prioritize verified network process identity, file operation attribution, USB device/mount/process linkage, independently attributable credential transitions and representative benign endpoint workloads. Phase 5 fixtures model independently attributed file and socket observations that the current live collectors cannot promise.
