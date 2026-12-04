# Phase 7 detection and policy evaluation

The frozen Phase 7 holdouts share code for constructing modeled activity with earlier fixtures but use new seeds, receipt combinations, dispositions and transformations. There are 144 detector scenarios, of which 108 have binary ground truth, and 80 paired policy cases. The two detector profiles each receive 486 receipts representing 456 unique row IDs. All 456 persisted for each. The controlled gate verified admission, exact contextual anchor compatibility, evidence references, SQLite integrity, audit mode and zero pending shutdown. Independent API reads checked one persisted incident in each alerted scenario. Their counts were 131 legacy and 54 contextual. Replay decisions and counts reproduced in two passes.

## Detector outcomes

A positive is any detection in the labelled scenario. Ground truth is the authored activity; incomplete, unobserved precursor cases can therefore produce a miss. The 36 ambiguous cases are outside the binary confusion matrices. Duplicate detection means the same rule and the same deduplicated receipt-ID signature. Excess alerts are the number beyond one per scenario, irrespective of signature.

| Metric | Legacy profile | Contextual profile |
| --- | ---: | ---: |
| True positives / false negatives | 48 / 6 | 36 / 18 |
| True negatives / false positives | 3 / 51 | 36 / 18 |
| Precision | 48.48% | 66.67% |
| Recall | 88.89% | 66.67% |
| F1 | 62.75% | 66.67% |
| False-positive rate | 94.44% | 33.33% |
| False-negative rate | 11.11% | 33.33% |
| Ambiguous scenarios flagged | 32/36 | 0/36 |
| Detections / incidents | 197 / 149 | 54 / 54 |
| Exact duplicate alerts / excess alerts | 0 / 66 | 0 / 0 |

H3 is supported in these constructed scenarios. FPR dropped by 61.11 percentage points and recall dropped by 22.22 points. The corpus deliberately concentrates near-miss and ambiguous signals, and includes approved maintenance whose observable behaviour can resemble a labelled positive. Neither rate is a real-world prevalence or production accuracy estimate. A detection is evidence of a rule match, with no intent inference.

Per-scenario median receipt-ingest batch wall time was 0.559 ms and 0.481 ms in the two legacy passes, and 0.213 ms and 0.200 ms in the contextual passes. Timing wraps the batch ingestion, dispatch and persistence calls. Scenarios with more alerts can perform more downstream work. The two passes support outcome reproducibility; they cannot establish a timing advantage or an arrival-to-detection latency distribution. Logical evidence window, activity timestamp and receipt time have different meanings.

## Recommendation outcomes

The recommendation experiment supplies both variants with the same incident snapshots, score bands, receipts, evidence clock and sensor-health conditions. Legacy audit BLOCK represents the strongest recommendation. A simulated recommendation has no authorization. The controlled replay uses an inert responder and exercises no live or simulated execution.

| Metric | Legacy band policy | Evidence-aware policy |
| --- | ---: | ---: |
| Correct dispositions | 35/80 (43.75%) | 72/80 (90.00%) |
| Unjustified strongest recommendation | 45/72 (62.50%) | 8/72 (11.11%) |
| Missed justified strongest recommendation | 0/8 | 0/8 |

H4 is supported for this constructed snapshot comparison. The eight evidence-policy escalations occurred in the attested-maintenance cases. The observables supported strong evidence, but the assumed authorization is part of the label and unavailable to either policy. Separately, the focused tests exercise credential-bound approval, revocation, expired/weak evidence, duplicate suppression and simulated-response safety. This approval evidence is not a recommendation outcome. [Frozen fixtures and row-level results](../benchmark-results/phase7-development-20261203/README.md)
