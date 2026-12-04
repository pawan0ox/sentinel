# Phase 7 final acceptance review

**Phase 7 is accepted within its declared scope.** Independent review reproduced the native validity and measured engineering results from the sealed public export. The owner subsequently verified all 651 entries in the private inventory on Kali and reopened 51 databases read-only. The exported receipt passed independent verification against the original candidate, private inventory digest and sealed public summary. This closes the final mandatory gate without repeating either campaign.

## Native evidence and gates

The publication copy contains exactly the three reviewed export files. The original export is unchanged. Both JSON files matched `SHA256SUMS`; the candidate seal identifies the unchanged 244-entry manifest. The public WSL and native summaries each carry the same 52 measured source hashes, independently compared to the historical candidate and working source. Kali reported Linux `6.16.8+kali-amd64`, Python 3.14.7, four available CPUs and ext4. The observed 60 native run IDs, profiles, intensities, blocks and seeds matched the schedule in order. Every row completed, each workload matched its block control, and all 50 monitored timed rows passed the exported SQLite and shutdown checks. The workload-only comparison had ten rows and does not contain Sentinel readback counters.

| Mandatory protocol requirement | Review finding | Evidence boundary |
| --- | --- | --- |
| Preserve Phase 1–6, freeze and original source seals | Verified | Historical inventories, archive digests and original manifest verified. Closure resolves changed documentation through the backup. |
| Native environment, CN_PROC preflight and matrix eligibility | Pass | The verified Kali receipt confirms ordinary-user operation and successful CN_PROC preflight. All 42 connector-enabled timed/segment rows report namespace compatibility. All 60 expected trials pass independent inventory checks. |
| Owned workload, timeouts, resource bounds, audit and no responses | Pass from projection | Observed workload counts and checksums agree with the frozen plan. Published duration, RSS, SQLite size, descriptor and available sustained-memory samples pass limits. All monitored rows report audit, zero reservations and zero recorded executed `BLOCK` decisions. The private resource admission trace and individual process records remain in Kali. |
| Valid lifecycle denominators, SQLite, restart and shutdown | Pass from projection and verified Kali receipt | Exact capture counters reconcile by event kind and source. Readback summaries record intact SQLite, retained counts and zero pending collector, fabric and storage work. The receipt confirms that all 51 retained databases passed a second on-host readback. WSL review did not open native databases. |
| Deterministic controlled detection and policy, simulated authorization and fault controls | Pass | The frozen controlled outcomes replay identically apart from stopwatch fields. The native projection retains targeted control exit 0 and 25 passing injected fault cases, plus the fault result digest. Existing focused WSL coverage verifies simulation safeguards. Underlying native control logs remain private. |
| Inspect private raw inventory and reviewed public inventory | **Pass** | Kali verified all 651 private entries against inventory SHA-256 `a49f3be262b4aafef0d0827f48bb933ec510537b0995421f04a0dbb2e9440cd5`. Independent review verified the public inventory and the receipt, SHA-256 `ff3e7a95ea4e64e36b822163ec2d1c26b52a1d41d491e3667bc28b12854e5779`. |
| Reproducible minimized evidence and regression | Verified | Independent analysis, checksum inventory and figures published. Development WSL collected 922 tests, passed 921 and skipped one CN_PROC namespace test. The focused suite passed 75. Closure added no runtime or test changes and did not repeat the complete regression. |

The reviewed custody checker reads the native exit records, verifies the candidate files and three source logs, and opens the retained databases in immutable read-only mode for `quick_check` and count reconciliation. It confirmed both exits were zero. The independent WSL review checked the receipt’s exact schema, checksum and links to the candidate and public summary. Raw inventory members, source logs and databases remain in Kali. [Machine-readable recomputation](../benchmark-results/phase7-final-acceptance-20261203/recomputed.json) · [Kali custody receipt](../benchmark-results/phase7-final-acceptance-20261203/native-custody/receipt.json)

## Native lifecycle capture

Each cell contains five independently launched trials. Values are exact creation and exit counts against eligible owned PID/starttime identities. The two event counts happened to agree in all cells.

| Intensity and requested dwell | Eligible per mode | Polling creation / exit | Event-only creation / exit | Hybrid creation / exit | Polling unobserved creation / exit |
| --- | ---: | ---: | ---: | ---: | ---: |
| Moderate short | 80 | 2 / 2 (2.50% each) | 80 / 80 (100% each) | 80 / 80 (100% each) | 78 / 78 |
| Elevated short | 160 | 3 / 3 (1.88% each) | 160 / 160 (100% each) | 160 / 160 (100% each) | 157 / 157 |
| Moderate long | 40 | 40 / 40 (100% each) | 40 / 40 (100% each) | 40 / 40 (100% each) | 0 / 0 |
| Elevated long | 60 | 60 / 60 (100% each) | 60 / 60 (100% each) | 60 / 60 (100% each) | 0 / 0 |

Pooled short-lifetime improvements for both connector profiles were 97.50 and 98.125 percentage points. H2’s **median matched-block** improvements were **100.0** and **96.875** points for each profile, exceeding the frozen 10-point threshold at both intensities. The exit results had the same gains. There were no reported extra exact owned receipts or uncredited PID matches in the timed profiles. This check recomputes counters and denominators from the export. Raw identity rows were unavailable. Actual native launch-to-reap spans were about 12–183 ms short and 409–616 ms long, including interpreter and scheduling. The exact results apply to the owned children and do not establish complete kernel delivery. [Lifecycle figure](../benchmark-results/phase7-final-acceptance-20261203/figures/native-lifecycle.svg)

## Operational costs

The native block was 60 trials on four-CPU Kali. WSL had 80 trials in a distinct environment with four polling-only profiles and four intensities. The native managed profile normalized median active rates of **69.32** and **80.75 receipts/s** at moderate/elevated intensity and returned median per-trial medians of **2.89** and **2.91 ms** for authenticated localhost API requests. WSL’s corresponding rates were 17.09 and 17.95 receipts/s and 5.24 and 6.46 ms. Profile functionality and environment differ, so these are separate observations.

Native managed median paired wall difference versus workload alone was **−23.65 ms (−2.13%)** at moderate and **−8.60 ms (−0.57%)** at elevated intensity. The exploratory five-block bootstrap ranges were −36.69 to +17.02 and −105.10 to +184.40 ms. The maximum sampled managed RSS was **66.82 MiB**. The managed profile added median matched worker CPU of **9.88 ms** and **22.94 ms** over its API-free contextual hybrid profile. Both numerical bounds passed. Neither native median wall difference was positive. The original classifier’s `partially_supported` fallback is preserved. The frozen prose does not explicitly classify this combination of two satisfied bounds and no positive median. It gives no basis for full support, a threshold breach, zero cost or a speedup claim. **H5 is supported on WSL and only the bounded-cost component is supported by native measurement.** [Full resource table](PHASE7_PERFORMANCE_EVALUATION.md#native-kali-closure) · [Native resources figure](../benchmark-results/phase7-final-acceptance-20261203/figures/native-resources.svg)

## Sustained audit and recovery

Kali completed two segments of **600.12 and 600.07 seconds**, each with 120 moderate rounds and 2,880 owned children. The first database accumulated **16,111** events. The second started with **16,111** and ended with **32,369**. Both shut down in about 0.21 seconds after the timed workload and drain. Sampled worker RSS rose from about 65–66 MiB to 117 MiB within each restarted segment. SQLite and sidecar sampled peaks were 20.02 and 36.55 MiB. Descriptors were in the range 18–23. Sampled connector peaks were 48 and 86, fabric peaks 46 and 47, and storage pending zero. These counters all closed at zero after shutdown. No runtime, storage or managed API error was reported. The 25 separately injected fault cases passed the recorded checks. Live connector rows reported zero socket drops and loss indications alongside zero advisory sequence discontinuities. No live disruptive recovery interval was observed or measured. Rising memory and storage across workloads warrant keeping the 20-minute result scoped even though it met its frozen guards. [Stability report](PHASE7_STABILITY_AND_RECOVERY.md#native-kali-closure) · [Sustained figure](../benchmark-results/phase7-final-acceptance-20261203/figures/native-sustained.svg)

## Final scientific outcomes

| Hypothesis | Result |
| --- | --- |
| H1 · Collection efficiency | Supported for the archived shared-collection workload. Incremental USEF CPU effect over already shared direct processing was small and changed direction. |
| H2 · Lifecycle capture | Supported for both event-only and hybrid on the owned native short-lifetime trials. |
| H3 · Contextual detection | Supported in the constructed test. False positives 51 → 18, false negatives 6 → 18, precision 48.48% → 66.67%, recall 88.89% → 66.67%, F1 62.75% → 66.67%, FPR 94.44% → 33.33%, FNR 11.11% → 33.33%. Ambiguous flagged 32/36 → 0/36, excluded from binary denominators. |
| H4 · Policy recommendations | Supported in the constructed test. Correct 35/80 → 72/80, unjustified strongest 45/72 → 8/72, missed justified strongest 0/8 in either approach. All eight remaining errors were attested-maintenance cases whose authorization was unavailable as policy evidence. |
| H5 · Operational overhead | WSL supported. Native partially supported in the original classifier, with both bounds met and positive median wall overhead unestablished. |
| H6 · Stability and recovery | Supported within the completed native duration and controlled-fault scope. |

The scenarios are constructed and clustered by template. Five matched blocks are only five independent timing units per intensity. The bootstrap intervals are descriptive. General detection accuracy, complete kernel capture, verified live file/socket/USB origin, production stability and containment effectiveness remain outside the evidence. [Phases 1–7 evidence matrix](PHASE1_TO_7_RESEARCH_EVIDENCE.md) · [Statistical analysis](PHASE7_STATISTICAL_ANALYSIS.md) · [Research limitations](PHASE7_RESEARCH_LIMITATIONS.md)
