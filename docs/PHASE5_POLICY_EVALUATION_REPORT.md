# Phase 5 controlled policy evaluation

The original Phase 4 policy recommended the authored disposition for 125 of 240 held-out incidents. Phase 5 did so for 205. Unnecessary simulated containment recommendations or legacy audit BLOCK decisions fell from 91 to 24. The 24 remaining strong recommendations were approved maintenance cases with corroborated evidence. The evidence carried by those cases did not establish that an operator had approved the underlying activity. **The research hypothesis is partially supported within the controlled scope.**

## Inputs and measures

Both policies received the same incidents, risk scores and contextual receipts. The baseline used the pre-change PolicyEngine byte-for-byte, with an inert responder standing in for audit BLOCK. The original candidate manifest and all baseline Python source entries were checked before evaluation. Phase 5 used the real evaluator and the opt-in thresholds. The approval and simulation stages were tested separately. The original Phase 4 detector accuracy results are independent of this policy trial.

The development set used four templates and 48 variants at seed 61000. Development agreement was 33/48 for Phase 4 and 48/48 for Phase 5. The held-out set used ten other templates and 240 variants at seed 51942. The variant inputs and labels were hashed before the held-out run. Labels describe expected policy recommendations independently of predictions. They do not label malware. The cases represent maintenance with strong signals, ordinary interactive work, reused PID evidence, independently corroborated high risk, stale evidence, high severity with a low risk score, weak file/socket attribution, missing receipts, changed epochs and repeated receipts.

| Held-out metric | Denominator | Phase 4 audit | Phase 5 audit |
| --- | ---: | ---: | ---: |
| Correct recommendation | 240 | 125 (52.1%) | 205 (85.4%) |
| Incorrect recommendation | 240 | 115 | 35 |
| Unnecessary strongest recommendation | 216 cases that warranted review or observation | 91 | 24 |
| Missed justified strongest recommendation | 24 cases that warranted simulation | 13 | 0 |
| Unnecessary review | 48 cases that warranted observation | 11 | 11 |

Rows are authored dispositions. Columns are recommendations in the order observe, review and simulation. Legacy audit BLOCK maps to the strongest comparison tier.

| Expected disposition | Phase 4 observe / review / simulation | Phase 5 observe / review / simulation |
| --- | ---: | ---: |
| Observe | 37 / 11 / 0 | 37 / 11 / 0 |
| Review | 0 / 77 / 91 | 0 / 144 / 24 |
| Simulate | 0 / 13 / 11 | 0 / 0 / 24 |

Phase 5 was more selective about escalation when identity, attribution or continuity was missing. It still recommended analyst review for 11 legitimate interactive-work cases and simulation for 24 legitimate maintenance cases. Manual confirmation and a separate operator request remain necessary. The study applies the actual Phase 4 band policy and the new Phase 5 score thresholds together with its evidence gates. It does not isolate the marginal effect of any one gate.

## Policy costs and safety results

Across five independent worker processes per profile on WSL2 Linux 6.6.87.2 / Python 3.14.4, recommendations agreed across every repetition. Medians are across worker summaries. Latency covers each policy evaluation call. Throughput also includes per-scenario preparation of the in-memory evidence view and recording the prediction.

| Measurement | Phase 4 | Phase 5 |
| --- | ---: | ---: |
| Median decision | 3.83 µs | 24.64 µs |
| Median of individual-worker p95 | 7.78 µs | 35.30 µs |
| CPU per 240 incidents | 1.240 ms | 5.930 ms |
| Throughput | 197,940/s | 40,683/s |
| Peak worker RSS | 41,896 KiB | 41,316 KiB |

Measurements exclude SQLite, collector cost, the API, startup, dataset parsing and approval. Peak RSS includes the interpreter and loaded fixtures. The small RSS difference cannot be attributed to policy memory usage. These are short controlled measurements, with no claim of production capacity or statistically significant differences.

Lifecycle tests used named expected outcomes for expired, unverified, stale, conflicting, duplicate, rate-limited, unauthorized, interrupted and failed requests. The tested protected, changed and uninspectable PID cases produced no mock invocations. The authorized case produced one invocation and a persisted simulated outcome. Concurrent and restarted requests produced no duplicate side effects. No Phase 5 test exercised live containment. The earlier policy did not expose the new approval workflow, so a comparative authorization error rate for the original policy is unavailable. These are targeted invariants, not estimates of deployment safety.

Machine-readable data, configuration fingerprints and measured repetitions are in the [evidence package](../benchmark-results/phase5-policy-20261203/README.md). Reproduction uses the archived Phase 4 source snapshot and [frozen methodology](PHASE5_EXPERIMENTAL_METHODOLOGY.md).
