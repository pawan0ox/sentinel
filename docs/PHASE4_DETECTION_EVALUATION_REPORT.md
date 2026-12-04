# Phase 4 detection evaluation

**The research hypothesis is partially supported in controlled replay.** The contextual profile substantially reduced false positives and improved scenario-level F1 on the held-out templates, with lower recall and longer logical detection delay. The result supports corroboration where dependable evidence is available. It leaves live detection accuracy unestablished.

## Held-out results

The set contains 210 scenarios: 102 suspicious, 78 benign and 30 ambiguous across six families. Each fresh worker consumed the same 483 receipts per repetition. A scenario was positive if any detection was emitted. Multiple alerts do not inflate true positives. The 72 development scenarios are separate. The held-out JSON SHA-256 is `c59ff96745dd4de0013214e59c33ea032b3c52bc7305d910fd2e73091731fab7`.

| Metric | Phase 3 baseline | Phase 4 contextual |
|---|---:|---:|
| True positives | 92 | 78 |
| True negatives | 4 | 78 |
| False positives | 74 | 0 |
| False negatives | 10 | 24 |
| Precision | 55.42% | 100.00% |
| Recall | 90.20% | 76.47% |
| F1 | 68.66% | 86.67% |
| False-positive rate | 94.87% | 0.00% |
| False-negative rate | 9.80% | 23.53% |
| Ambiguous emitted / withheld | 27 / 3 | 0 / 30 |
| Incidents beyond one per scenario | 27 | 0 |

All 78 fully evidenced suspicious scenarios matched under the contextual profile, including 30 reordered deliveries. The 24 false negatives all omitted a required observation. The legacy baseline emitted on 22 of those 24 incomplete cases and missed 8 complete cases, chiefly in the USB family. New USB alerts use a verified device token. The legacy rule needs later network activity. The contextual profile withheld every benign wrong-identity and maintenance example. It intentionally gives up legacy alerts that trigger on isolated writable execution, weak associations, or context without independent attribution.

The any-detection endpoint includes low-severity findings. A descriptive post hoc sensitivity check at the existing incident score band of 25 yielded TP/FP/TN/FN of **41/31/47/61** for Phase 3 and **52/0/78/50** for Phase 4. This check is separate from the predeclared classification rule. It is not a scoring ablation. The treatments use different rule sets and graph attribution policies. The study cannot isolate the cause of every improved result.

## Resource and latency measurements

Five fresh WSL2 workers per profile. Values are medians with observed ranges where shown.

| Metric | Phase 3 baseline | Phase 4 contextual |
|---|---:|---:|
| Total CPU in replay | 26.61 ms [25.74–30.51] | 20.20 ms [19.57–21.88] |
| Total wall replay | 26.62 ms | 20.20 ms |
| Throughput | 18,146 receipts/s | 23,907 receipts/s |
| Peak process RSS | 39,216 KiB [38,896–39,384] | 39,288 KiB [39,256–39,380] |
| Event handling p50 / p95 wall | 0.0464 / 0.1017 ms | 0.0209 / 0.0842 ms |
| Receipt-to-alert logical delay p50 / p95 | 2.76 / 16.61 s | 9.12 / 20.62 s |
| Maximum graph nodes / retained events / indexed facts in a scenario | 5 / 4 / unavailable | 4 / 4 / 3 |

Both profiles met the local p95 and RSS guard values. These tiny scenarios reset context between cases and contain no disk or API cost in the comparison. CPU and throughput indicate the cost of these two profiles as exercised, with different alert volume and different rule sets. They support neither an inherent speed advantage nor a fleet capacity estimate. Count limits and saturation were tested separately with an over-capacity synthetic burst. No timing claims use Kali or WSL timings carried over from Phase 3.

## Reproducibility and limitations

The frozen inputs, two sets of full comparisons and checksummed configuration and source records are in the [evidence package](../benchmark-results/phase4-context-20261203/README.md). The candidate was replayed again after correcting the evidence wording, exact-exit boundary handling and timeline fallback. On the same frozen fixtures the semantic outputs, rules, IDs and scores matched the first pass. The rerun did not change labels or threshold policy. No statistical significance test was planned or performed.

Templates intentionally exercise cases where one isolated signal has benign and suspicious interpretations. The rate of such cases in deployed telemetry is unknown. Phase 3's 74 false positives in this set do not estimate its false-positive rate in the field. Generation seeds vary inputs within scenario families and do not create independent real-world populations. The contextual pilot needs provenance some live collectors cannot currently emit. Physical USB linkage, fully attributed native file and network correlation, six-hour stability and production-scale detection accuracy are unverified. Native Phase 4 integration remains an owner-operated gate.

[Methodology](PHASE4_EXPERIMENTAL_METHODOLOGY.md) · [Context and scoring contract](PHASE4_CONTEXT_AND_SCORING_CONTRACT.md) · [Native integration](PHASE4_NATIVE_INTEGRATION_RUNBOOK.md)
