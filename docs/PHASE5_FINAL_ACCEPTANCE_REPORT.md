# Phase 5 final acceptance

**Accepted on 2026-12-03 within the declared policy, simulation and native audit integration scope.** Independent review reproduced all 11 mandatory native gates in `phase5-audit-20261203T070912Z-nP4FcS`. The accepted profile is opt-in and audit-only. The authorization workflow was verified with mocks and controlled tests. The native integration evaluated an audit recommendation on real process observations. Real operating-system containment remains outside this phase's acceptance.

## Candidate and native provenance

The 194-entry candidate manifest is `scripts/native_validation/phase5_policy_candidate_20261203.sha256`. Its SHA-256 is `ebf51c1062d9056ab9278e33d76812ef4d13eafa2851f1c9455012b87dc663b3`. The source share log and the destination logs before and after the run account for all 194 entries. The transfer list includes the manifest and its seal, for 196 paths. The source-before and source-after evidence identifies the same candidate. The native archive is 52,692 bytes and its checksum matches the owner's export inventory.

```text
7af1ee6e4a52013bcba183192dd52781189987057145dbd1050ccaaeb1e5d56d  phase5-audit-20261203T070912Z-nP4FcS.tar.gz
```

The archive records native Kali Linux `6.16.8+kali-amd64`, Python 3.14.7, four CPUs, approximately 5.9 GiB RAM, UID 1000, ext4 and zero monotonic and boottime namespace offsets. Runner, log capture and post-run source verification all returned zero. The reviewed archive preserves the source verification logs rather than duplicating the entire source tree.

## Independent native gates

| Gate | Status | Evidence |
| --- | --- | --- |
| `native_ordinary_user` | Pass | Environment log matches the harness record of native Kali and UID 1000. |
| `candidate_before` | Pass | Source-share and destination inventories and manifest seal agree. |
| `candidate_after` | Pass | Final destination inventory, manifest digest and exit record agree. |
| `cn_proc_self_test` | Pass | The subscribed connector reported a self-test child with matching FORK and EXIT in the native namespace. |
| `owned_workload` | Pass | Test-owned service returned zero and its recorded service and shell executions appear within the workload interval. |
| `owned_exact_sen_103` | Pass | Exact PID/starttime parent link and both supporting observations agree with the persisted detection. |
| `sqlite_integrity` | Pass | Independent read-only `PRAGMA integrity_check` returned `ok`, with no foreign-key violations and an empty WAL. |
| `explainable_safe_recommendation` | Pass | Score and corroboration checks reproduce the stored `observe` recommendation and both restrictions. |
| `zero_host_actions_or_reservations` | Pass | The only persisted policy action is an audit LOG. The workflow table is empty. |
| `clean_shutdown` | Pass | Connector joined, shutdown was persisted, and collector, fabric and storage pending counts were zero. |
| `no_harness_errors` | Pass | Structured runner output and archived log both report an empty error list. |

## SQLite and policy findings

The persisted incident `58ef0c7a84904594` is anchored to the exact child `process:57005:667002`. Detection `88517c579d9f4873990a506375d9e759` records SEN-103. Its links `647d7bdc1a5748c89a16100df8305f13` and `d57d705d422b4944960d1880da7bcda1` resolve to service and shell creations from CN_PROC. The child's parent PID and starttime match `56988:666802`, the observed service. Both events have continuity generation 0. The supporting process paths match the test-owned workload without requiring any inference from nearby unrelated activity.

The detection's rule severity is high and its observed-evidence confidence is 1.0. Confidence describes the supporting evidence, not the probability of malicious behaviour. Only one rule and two distinct occurrences support this incident. Its risk score is 20.0, band normal, below the review threshold of 25 and simulation threshold of 50. Decision `de6ecb94757b4d4795a5e3f6767cf674` therefore records `observe`, action `LOG`, outcome `logged` and mode `audit`. The restrictions are `below_simulation_score` and `independent_corroboration_required`. The LOG's `executed=true` records completed logging. There was no containment action or response reservation in the persisted run. The smoke did not make a simulation request or record an operating-system syscall trace.

## Telemetry and shutdown

SQLite source and event totals agree with the final runtime counters. There were 98 connector observations, 209 procfs polling observations and two USB baseline observations. The file and network collectors each produced zero observations. This experiment did not generate test-owned file or network workloads. It does not establish performance or attribution for those sources, or validate physical USB activity.

In 43 loops the runtime normalized, admitted, dispatched, completed fan-out for and persisted all 309 events. SQLite recorded one incident, one detection, two incident-event links, one policy decision and zero workflows. There were no reported runtime, translation, rule, subscriber, collector or storage errors. Collector, fabric and storage queues were empty after shutdown. The collector initially reported three queued observations at listener stop, and its final queue accounting records all 98 observations delivered. The two final status snapshots only differ in the closed socket diagnostic's freshness.

The connector reported zero ENOBUFS, socket failures, truncation or queue-overflow indications, zero queue drops and zero advisory sequence discontinuities across 142 observed sequence records. The final socket drop field was unavailable after disconnect. A zero at preflight is a point-in-time reading. Exact lost-notification count remains unknown. Of 49 creation observations, 44 reported complete metadata, three partial and two unavailable. The exit observations have the same counts. This run cannot establish loss-free capture or universal metadata completeness.

## Separate development and research evidence

The full WSL2 run finished with 904 of 905 tests passing in 173.34 seconds, zero failures, an expected native CN_PROC namespace skip and the existing Starlette warning. The targeted suite passed 105 tests, including 41 Phase 5 tests. Four dashboard render checks and the production build passed. In the tested authorization and lifecycle cases, there were zero unauthorized mock invocations, duplicate simulated side effects or false real-containment claims. The local credential scheme separates analyst and simulation capabilities, with no independent per-person identity or proof of two distinct humans.

The comparison used 48 development and 240 held-out cases across ten held-out templates. The real Phase 4 baseline led to 125 correct and 115 incorrect recommendations (52.08%). Phase 5 led to 205 correct and 35 incorrect (85.42%). Unnecessary strongest-tier recommendations fell from 91/216 to 24/216. Missed justified strongest recommendations fell from 13/24 to 0/24. Unnecessary reviews remained 11/48. All 24 remaining unnecessary strongest-tier recommendations involved approved maintenance whose prior authorization was absent from the evidence.

The hypothesis is **partially supported within the controlled experimental scope**. For Phase 4 versus Phase 5, median decision latency rose from 3.83 to 24.64 µs and median CPU per 240 cases from 1.24 to 5.93 ms. Median throughput fell from 197,940 to 40,683 decisions per second. Peak worker RSS medians were 41,896 and 41,316 KiB. These are short in-memory measurements over five workers per profile. Collection, API and persistence cost are outside this timing comparison, and the RSS figures include the interpreter and fixtures. Phase 4 lacks an equivalent approval workflow, so there is no comparative authorization error rate. [Controlled evaluation](PHASE5_POLICY_EVALUATION_REPORT.md)

## Boundaries and transfer

Phase 3 and Phase 4 retain their accepted scopes and evidence. The seven closure document revisions are accounted for in a verified backup so the original Phase 5 candidate can still be reconstructed from the current source plus those copies. The historical manifest remains unchanged. The compact evidence contains independent reproduction commands, verified facts and hashes. The original archive and the SQLite database remain with the owner. [Evidence package](../benchmark-results/phase5-final-acceptance-20261203/README.md) · [Release review](PHASE5_FINAL_RELEASE_REVIEW.md)

Phase 6 planning can proceed from this baseline. Before implementation, agree on a scope and evidence protocol, privacy controls, representative benign workloads, stronger file/socket/device attribution and individually accountable operator authorization. Any real response proposal requires separate approval and a reviewed target-binding, failure-recovery and independent outcome-verification design.
