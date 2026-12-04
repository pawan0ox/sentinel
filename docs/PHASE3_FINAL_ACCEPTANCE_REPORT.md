# Sentinel Phase 3 final acceptance report

**Decision, 2026-12-02. Phase 3 passes within the declared native experimental scope.** The independently regenerated aggregate returned 0 and reproduced all 14 acceptance checks, all 39 valid native workload rows and both passing controlled campaigns. The accepted candidate is the 147-entry Phase 3D.8 resource-recovery candidate. The final four-CPU campaign established real kernel transport loss, same-identity current-state recovery, and the kernel-to-SQLite path for two controlled rules. Sentinel remains a research prototype.

## Scope and architecture

Phase 3 evaluates lifecycle capture and identity, metadata, transport continuity, downstream delivery, persistence, stability and instrumentation under the predeclared N1–N10 plan. Linux observations enter through native CN_PROC or periodic procfs snapshots; hybrid collection combines them with bounded shared `(pid, starttime)` deduplication. Normalization preserves evidence quality and continuity. USEF dispatches to Context at stage 10, SQLite event admission at stage 19, and detection at stage 20. Detection and scoring feed incident correlation and audit policy. Persistent evidence is available through FastAPI and the dashboard. Transport boundaries downgrade historical continuity and permit bounded verification of current process state.

See the [final experiment plan](PHASE3D8_FINAL_EXPERIMENT_PLAN.md), [architecture](../ARCHITECTURE.md), [downstream contract](PHASE3D7_DOWNSTREAM_RELIABILITY.md) and [team handover](SENTINEL_TEAM_HANDOVER.md).

## Candidate and evidence provenance

| Item | Verified record |
|---|---|
| Native candidate | `scripts/native_validation/phase3d8_resource_recovery_candidate_manifest.sha256`, 147 entries, SHA-256 `10605d2bfe2bdf2d0dbd9d4f9c2ca9ffc97436490b14ca7895a3174cd3c159ea` |
| Native session | `/home/kali/sentinel-validation/phase3-final-resource-20261202T125827Z-77F9ji` |
| Plan-only invocation | `phase3d8-20261202T125937Z-lyo9hkea` |
| Full invocation | `phase3d8-20261202T125957Z-czt3dpdm` |
| Export | `/mnt/d/skills/Sentinel_evidence/phase3-final-resource-20261202T125827Z-77F9ji/final-native-evidence.tar.gz`, 2,616,484 bytes, SHA-256 `2a2ad2898c45e1a023cec46e377c8ec3948887dd4c287bb86cdd168d749c2415` |
| Internal inventories | 540 full-invocation files, one plan-only file, 143 Kali backup files, one collector result digest and one candidate manifest digest. Every checked inventory entry matched. |
| Transfer | 148 unique entries including the manifest, 143 backed up and five previously absent. The source and destination logs record all 148 successes. Native source checks verified the same 147 entries before and after execution. |
| Accepted report | Schema `phase3d8-native-acceptance-v3`, campaign `campaign_recorded`, status `pass`, native verified and attempted both true. |

All 147 candidate file checks passed before closure edits. Extraction yielded 803 unique archive entries. Each invocation and backup inventory covered the full file set in its directory other than the inventory itself. The runner exit record and terminal JSON both report 0. The owner reported log capture exit 0. The export has a complete terminal log and no separate capture-exit record, so that auxiliary exit code is owner-reported. Independent aggregation returned 0. The only JSON difference was the absolute path pointing to the collector result in the extraction directory. Integrity checks found no alteration in the preserved evidence.

Kali Rolling ran kernel `6.16.8+kali-amd64`, Python 3.14.7, four online CPUs and 5.87 GiB RAM, with zero swap used at preflight. A non-root user ran from local ext4. The native PID namespace and CN_PROC fork/exit self-test passed. Time namespace offsets were zero and the sampled boottime minus monotonic difference was 848 ns. The source share was mounted read-write. Recorded dependencies were pytest 8.4.2, pydantic 2.13.5, PyYAML 6.0.3, fastapi 0.118.0, uvicorn 0.32.0, httpx 0.28.1 and `/usr/bin/cc`.

## Regression and matrix

| Gate | Collected | Passed | Failed | Skipped | Time | Exit |
|---|---:|---:|---:|---:|---|---:|
| Final WSL2 | 800 | 799 | 0 | 1 | 172.62 s | 0 |
| Final native Kali | 800 | 799 | 0 | 1 | 313.22 s command, 312.38 s pytest | 0 |

The WSL2 skip was the CN_PROC PID namespace mismatch. WSL2 emitted one existing Starlette TestClient `httpx` deprecation warning. Native JUnit skipped `test_f5_legacy_equivalence_with_original_evaluator` because the original harness backup was absent. The two skips concern different requirements.

| Family | Pass basis | Valid native rows | Recorded workload subjects |
|---|---|---:|---:|
| N1 Environment | Native connector preflight, clocks, source, dependencies and matrix | — | — |
| N2 Regression | Fresh full native suite | — | — |
| N3 Sequential lifecycle | Polling, events and hybrid, seven lifetimes, five outer invocations | 5 | 315 |
| N4 Concurrent lifecycle | Events and hybrid, 5 ms at bursts of 10, 50 and 100 | 5 | 1,600 |
| N5 Metadata | Matched availability and correctness from lifecycle records | Shared with N3/N4 | — |
| N6 Transport and reconciliation | Three buffer requests at five invocations each, actual transport loss with live-anchor verification | 15 | 1,005 |
| N7 Reuse controls and ordering | Deterministic controls passed. Native PID reuse was unobserved. | Shared with N6 and controls | — |
| N8 Pipeline and persistence | SEN-006 and SEN-003 through runtime and SQLite, plus downstream controls | 3 | 24 |
| N9 Stability and shutdown | 90-second audit-mode hybrid churn | 1 | 360 |
| N10 Instrumentation | Five outer runs per effective configuration | 10 | 420 |
| **Total** | **39 native and two controlled rows, all command exits 0** | **39** | **3,724** |

The plan used seed `20261202` and estimated 3,748 workload creations. The archived N8 evidence records eight evaluated rule subjects per row. The plan budgets 16 per N8 row, while the harness also uses service parents and setup processes. The 3,724 figure counts the archived scored or sampled children and excludes additional helpers. N5 and N7 reuse underlying records. The plan-only and executed workload definitions, order, seeds, limits and timeout budgets match.

## Resource recovery on native Kali

The first gate rejected one-minute loads of 22.40, 17.44, 13.57, 10.57 and 8.22, then admitted at **6.40**. The four-CPU threshold remained **8**. Available memory across those samples was 5,088,376–5,100,872 KiB, above the 524,288 KiB minimum. The journal recorded **75.00 s requested wait and 75.0806 s charged recovery**, below 180 s per episode and 300 s total, with the 100-child cap unchanged. The first launch was 75.1009 s after the campaign clock started. The 40 remaining gates admitted on their first sample. Every launch followed its matching healthy sample and fell within the 3,600-second deadline. This verifies the fix for immediate row skipping. The earlier VM freeze remains unexplained.

## Lifecycle capture and metadata

Receipts are attributed using the checked evaluator, recorded child lifetimes and independent PID/starttime ground truth. Raw CN_PROC tuples carry PID and time. Their attribution uses harness receipt time and does not supply exact starttime. Exact observation attribution requires matching ground-truth starttime. Conditional attribution uses compatible PID and receipt windows. Kernel evidence is inapplicable to polling-only rows.

| Family and mode | Generated | Kernel fork / exec / exit coverage | Attributed creation / exit | Exact creation / exit | Conditional-only creation / exit | Missing creation / exit |
|---|---:|---|---|---|---|---|
| N3 polling | 105 | — | 50 / 50 | 50 / 50 | 0 / 0 | 55 / 55 |
| N3 events | 105 | 105 / 105 / 105 | 105 / 105 | 105 / 105 | 0 / 0 | 0 / 0 |
| N3 hybrid | 105 | 105 / 105 / 105 | 105 / 105 | 105 / 105 | 0 / 0 | 0 / 0 |
| N4 events | 800 | 800 / 800 / 800 | 800 / 800 | 188 / 188 | 612 / 612 | 0 / 0 |
| N4 hybrid | 800 | 800 / 800 / 800 | 800 / 800 | 138 / 138 | 662 / 662 | 0 / 0 |
| N6 hybrid | 1,005 | 805 / 794 / 892 | 1,005 / 1,005 | 1,005 / 1,005 | 0 / 0 | 0 / 0 |
| N10 events | 210 | 210 / 210 / 210 | 210 / 210 | 210 / 210 | 0 / 0 | 0 / 0 |
| N10 hybrid | 210 | 210 / 210 / 210 | 210 / 210 | 210 / 210 | 0 / 0 | 0 / 0 |

No duplicate attributed creations or exits were observed in these cells. In N3 polling captured zero of 15 at each of 1, 5 and 10 ms, 6/15 at 50 ms, 14/15 at 100 ms and 15/15 at 500 ms and 2 s. Events and hybrid captured 15/15 at every tested lifetime. In N4 exact creations at bursts 10/50/100 were 43/50, 53/250 and 92/500 for events, and 48/50, 24/250 and 66/500 for hybrid. All burst counts represent controlled workloads and the exact percentages varied with burst size and mode.

The benchmark's full-metadata predicate checks name, executable, parent PID and starttime against ground truth. For N3, full metadata was 50/105 in polling, 105/105 in events and 104/105 in hybrid. In N4, events had a correct executable for 134 of 134 eligible creations, out of 800, and hybrid had 89 of 89. The same counts satisfied the full-metadata predicate. For N4 events, 612 observations lacked a starttime despite recorded ground truth, and hybrid lacked 662. The concurrent name and parent checks were correct in 148/148 and 99/99 eligible cases respectively. Empty command-line values are ambiguous, with 16 and 12 such N4 values. `rgid` and `egid` were absent from the serialized observation schema used here. Those fields could not be scored. A process can exit before enrichment retrieves its executable, name or command line. No known PID/starttime contradiction was attributed in these evaluated modes. [Per-lifetime, burst and field counts](../benchmark-results/phase3-final-acceptance-20261202/quantitative-summary.json)

## Actual transport loss and reconciliation

| Native row | Requested / effective buffer (B) | ENOBUFS indications | Same-identity verifications | Distinct live anchors | Advisory discontinuities | Socket drop counter delta |
|---:|---:|---:|---:|---:|---:|---:|
| 5 | 4,096 / 8,192 | 3 | 6 | 3 | 12 | 122 |
| 11 | 4,096 / 8,192 | 4 | 12 | 3 | 11 | 69 |
| 19 | 4,096 / 8,192 | 4 | 7 | 3 | 14 | 111 |
| 23 | 4,096 / 8,192 | 4 | 6 | 3 | 15 | 111 |
| 31 | 4,096 / 8,192 | 3 | 6 | 3 | 11 | 111 |
| Five rows | 65,536 / 131,072 | 0 | 0 | 0 | 0 | 0 |
| Five rows | 262,144 / 425,984 | 0 | 0 | 0 | 0 | 0 |

The 18 ENOBUFS indications are transport evidence. The 63 per-CPU discontinuities and socket counter increase of 524 describe separate diagnostic signals. They do not enumerate missing lifecycle notifications. The larger buffers had no observed loss in their tested runs.

For each of 37 successful verification events across 15 live anchors, the trace recorded a non-zombie procfs read with matching PID and starttime. Independent spawn and reap times enclosed the indicated boundary and verification. The marker and verification shared an epoch. The latest matching ENOBUFS-to-verification latency was 3.319 ms minimum, 16.505 ms median, 129.542 ms p90, 131.861 ms p95 and 131.891 ms maximum, using nearest rank. Multiple checks of the same anchor and multiple checks within the same run are dependent.

The anchors' creation observations came from the event collector. Reconciliation used its own bounded procfs verification and did not require a poller re-emission of the anchors. Separately, the independent polling collector supplied exact creation observations for 117 long and 93 short workload children without an attributable recorded kernel EXEC in the five loss rows. This shows complementary evidence in those runs. The collector cannot reconstruct wholly unobserved lifetimes or historical continuity. It cannot infer which individual notification each transport counter represents.

## Downstream, instrumentation and stability

- **Controlled collector.** All 50 scenarios passed. The cross-check found no invalid rows, no fabricated lifecycle observations and no wrong exact-identity attributions in the evaluated inputs. It matched 50 scenario files and 36 ground-truth sidecars. It tallied 320 exact observations and 22 deliberate queue drops under injected pressure. These were controlled outcomes.
- **Controlled downstream.** 17/17 tests passed, with zero skips. They covered identity claim expiry and retry, PID/parent reuse, delayed and out-of-order lifecycle facts, ordering, partial fan-out, retryable SQLite transactions, stable IDs and bounded stop behavior. Failed Context blocks dependent detection while allowing independent storage delivery. A partial fan-out does not authorize replay of completed subscribers.
- **Native N8.** Rows 12, 13 and 32 each verified four SEN-006 and four SEN-003 subjects through kernel, collector, normalized USEF record, exact graph node and parent edge, detection, incident and SQLite readback. Independently reopening the three SQLite databases confirmed 24 detections and 24 persisted incidents with score 20 each in these controlled cases. No response action executed. All three runs ended with zero pending work.
- **N10 instrumentation.** Recomputed five outer CPU samples per configuration from the raw resource rows. The medians were **0.385560 s off** and **0.409453 s on**, a descriptive difference of **+6.20%**. The sampled ranges were 0.367294–0.604630 s off and 0.347320–0.598128 s on. The ranges overlap and the sample is small. No significance or production performance claim follows.
- **N9 stability.** Row 27 generated 360 children in 45 bursts of eight, two seconds apart. The 45 samples covered 90.002 s. Harness CPU accumulated 8.205 s and sampled RSS peaked at 58,400 KiB. Queue high-water was 24 and sampled registry entries peaked at 2,188. Tracks were zero at the sampling instants. The run recorded 2,385 complete USEF fan-outs, zero partial or failed fan-outs and no queue drops. SQLite wrote 2,188 events and filtered 197 under its storage settings. Collector, fabric and storage pending counts ended at zero, with no shutdown timeout. This measured one bounded churn run.

## Research history and limitations

| Phase | Evidence and result |
|---|---|
| 1 and 2 | Phase 1 evaluated shared event construction and fan-out. Phase 2 added live collection and paired WSL2 methodology. Their benchmark results apply to their declared configurations. [Phase 1](USEF_PERFORMANCE_EVALUATION.md) · [Phase 2](USEF_COLLECTION_PERFORMANCE_EVALUATION.md) |
| 3A–3C | Fixed procfs snapshot/lifecycle handling and zombie transitions. Feasibility probes identified the WSL2 PID mismatch. CN_PROC and hybrid fallback followed. [Feasibility](PHASE3B_PROCESS_TELEMETRY_FEASIBILITY.md) · [Integration](PHASE3C_PROCESS_EVENTS_IMPLEMENTATION.md) |
| 3D.1–3D.4 | Audited live versus synthetic coverage, established the native baseline harness, bounded PID/starttime deduplication, and scored exact/conditional attribution and comparable metadata. [Audit](PHASE3D_NATIVE_TEST_COVERAGE_AUDIT.md) · [Metadata evidence](PHASE3D4_NATIVE_VALIDATION_REPORT.md) |
| 3D.5 | Compared native concurrency and instrumentation with split state/queue locks and shutdown safeguards. The team retained the design. [Native comparison](PHASE3D5_FINAL_REPORT.md) |
| 3D.6 | Added transport and delivery epochs, classified loss and bounded reconciliation. The original acceptance failed with 15 invalid loss artifacts. Reprocessing validated available historical evidence. Final N6 supplies the previously missing independently matched recovery on the integrated candidate. [Historical analysis](PHASE3D6_NATIVE_EVIDENCE_ANALYSIS.md) |
| 3D.7 | Added managed claims, bounded failure accounting, independent subscriber delivery and SQLite failure handling. Final N8 supplies live downstream evidence for two rules. [Delivery contract](PHASE3D7_DOWNSTREAM_RELIABILITY.md) |
| 3D.8 and corrective batches | The integrated campaign first stopped at regression gates. Fixed-cycle and paced-concurrency regression corrections passed native N2 on v2. The two-CPU v2 attempt then blocked all workloads on load. The successor added bounded recovery and completed the four-CPU campaign. [Regression correction](PHASE3D8_REGRESSION_RELIABILITY.md) · [Resource correction](PHASE3D8_RESOURCE_RECOVERY.md) |

Native PID reuse was **unobserved** and a six-hour soak was **not run**. Historical lifecycle reconstruction remains **unsupported**. CN_PROC requires platform support, subscription and a compatible PID namespace. Polling and metadata enrichment can miss short-lived processes or fields. PID-only evidence remains conditional. USEF supports bounded partial delivery and explicit failure accounting. In-memory graph and pending work lack crash recovery, while SQLite records committed evidence. Shutdown bounds the caller's wait and can report an outstanding or active worker. The final workload exercised one controlled native VM, two native detection scenarios, prescribed resource bounds and audit policy. Fleet behavior and production readiness remain unestablished. Preserve and compare earlier two-CPU and WSL2 results separately from the four-CPU run.

## Reproduce the review and transition

Request the original archive and its `SHA256SUMS` from the owner using the exact export ID above. The repository package contains the full independent acceptance report compressed, a field-level summary, offline recomputation, invocation checksums and commands. Verify the archive before extraction, compare the new aggregate and run the quantitative cross-check. [Evidence package and commands](../benchmark-results/phase3-final-acceptance-20261202/README.md)

The 147-entry manifest remains the historical native-tested candidate. Seven documentation files changed after acceptance. For a byte-exact source check, use the closure documentation backup for those seven paths and the current tree for all the other manifest paths. The manifest, native production sources and validation sources remained byte-for-byte unchanged. The release review records the two provenance layers and gives the owner an explicit staging allowlist. [Release review](PHASE3_FINAL_RELEASE_REVIEW.md)

The owner reviews the actual change set and transfers research evidence custody. Phase 4 can begin after team approval of its scope and acceptance fixtures. Start with labeled context-aware rule scenarios and evidence-quality contracts using the existing graph, rule engine, scorer and audit policy. No Phase 4 implementation is part of this closure. [Handover and Phase 4 proposal](SENTINEL_TEAM_HANDOVER.md)
