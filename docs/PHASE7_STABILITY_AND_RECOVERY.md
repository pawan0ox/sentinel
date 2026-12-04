# Phase 7 stability and recovery

## Integrated workload and persistence

All 80 WSL2 timed runs completed, including 60 runs with Sentinel enabled. The 60 monitored trial databases stored 3,283 records. Each accepted publication reached complete fan-out in these runs, with zero reported fabric drops, runtime loop errors and pending collector, fabric or storage work after clean shutdown. The benign workload produced no detections, response reservations or recorded executed `BLOCK` decisions. A second read-only SQLite review reopened each monitored database and the shared sustained database and confirmed `quick_check` and the final row counts. These accounting checks concern submitted records and cannot establish complete observation of underlying activity.

| WSL polling profile | Short created / exited | Long created / exited |
| --- | ---: | ---: |
| Legacy | 12 / 270 each | 110 / 110 each |
| Contextual | 17 / 270 each | 110 / 110 each |
| Managed contextual | 15 / 270 each | 110 / 110 each |

Only exact PID/starttime matches counted. No extra exact creation/exit receipts and no noncredit PID matches were found in the monitored rows. The 258, 253 and 255 uncredited short creations and exits respectively remain unobserved. Actual launch-to-reap windows across monitored trials were approximately 14–31 ms short and 410–425 ms long. This timing includes interpreter startup and scheduling. The scheduled poll period was 250 ms. Small between-profile differences are susceptible to phase alignment and do not demonstrate that detection changes affect collection. Native loss categories and socket counters were unavailable here because the connector was disabled. H2 remains inconclusive until the matched native comparison.

## Bounded restart and fault controls

| Metric | First segment | Restarted segment |
| --- | ---: | ---: |
| Active duration | 60.18 s | 60.38 s |
| Moderate rounds completed | 12 | 12 |
| Stored events before → after | 0 → 310 | 310 → 608 |
| Peak sampled worker RSS | 63.54 MiB | 63.20 MiB |
| Peak sampled open descriptors | 20 | 21 |
| Peak SQLite plus sidecar size | 3,019,776 bytes | 4,150,400 bytes |
| Authenticated HTTP requests / errors | 20 / 0 | 20 / 0 |
| Pending collector, fabric, storage after shutdown | 0 / 0 / 0 | 0 / 0 / 0 |

Both segments used the same audit database and cleanly stopped before restart or exit. In-flight queue samples and final counters remained bounded, with zero sampled fabric and storage pending. The observed RSS moved within roughly 62–64 MiB. Write-ahead sidecar size changed across the restart, so the table is a peak measure. No conclusion about steady state or long-term retention follows from two minutes.

The accepted injection harness independently completed all **25 phase-7-selected synthetic cases** with zero failures. The exercised scope includes queue pressure, controlled loss, current-state verification and safeguarded continuity transitions. Injected drops remain injected by design. The campaign never changed host-wide configuration or deliberately stressed the machine above the guard. H6 is partially supported for this bounded WSL and synthetic scope. Full support requires the planned two 600-second native segments and independent review, with the optional longer soak separately labelled. [Sustained figure](../benchmark-results/phase7-development-20261203/figures/sustained-storage-rss.svg) · [Independent readback](../benchmark-results/phase7-development-20261203/sqlite-independent.json)

## Native Kali closure

| Native managed hybrid metric | Segment 1 | Segment 2 after restart |
| --- | ---: | ---: |
| Active seconds | 600.118 | 600.070 |
| Moderate rounds / exact owned children with creation and exit | 120 / 2,880 | 120 / 2,880 |
| Initial → final stored events | 0 → 16,111 | 16,111 → 32,369 |
| Worker CPU / workload CPU | 33.63 / 30.26 s | 33.97 / 29.75 s |
| Sampled RSS range | 65.14–116.78 MiB | 66.28–117.34 MiB |
| Sampled peak SQLite + sidecars | 20,992,992 bytes | 38,323,504 bytes |
| Sampled open descriptors | 18–23 | 18–23 |
| Sampled peak connector / fabric / storage pending | 48 / 46 / 0 | 86 / 47 / 0 |
| Managed API requests / errors | 164 / 0 | 160 / 0 |
| Shutdown seconds | 0.216 | 0.211 |
| Final pending collector / fabric / storage | 0 / 0 / 0 | 0 / 0 / 0 |

Both segments recorded intact SQLite, complete publication-to-fan-out accounting and no reported runtime errors, workflows or executed `BLOCK` decisions. The RSS trend rose during each segment and reset at restart. The run cannot determine whether memory would plateau. No live connector loss indication or restart data loss was recorded. The 25 synthetic cases passed the native runner's separately reported injected-fault control. Exact lost-notification counts, live recovery timing and a longer soak remain unavailable. [Native time series](../benchmark-results/phase7-final-acceptance-20261203/figures/native-sustained.svg) · [Evidence scope and custody](PHASE7_FINAL_ACCEPTANCE_REPORT.md#native-evidence-and-gates)
