# Phase 3D.6 native evidence analysis

Kali Rolling on kernel `6.16.8+kali-amd64`, Python 3.14.7, two vCPUs and 4.79 GiB guest RAM passed environment and CN_PROC preflight. The native suite passed 719 tests and skipped the test that requires a historical harness backup. The 33 native commands all returned zero. The original acceptance remained **FAIL**, with 18 valid runs, 15 invalid E3 runs, and runner exit 2.

## Evidence lineage and correction

The archive SHA-256 is `f89b2d5eff6b3984494c1490b3f853ea504cb94512cf5cf3f651b3c4683f809b`. The exact candidate manifest SHA-256 is `129b6354cafbbf9cf74164400ef15a14a6382832e83c8017b424417b21e6c2c9`. The verified 116-file snapshot `Phase3D6_NativeTested_20261202T071732860197Z` includes the 106 manifest entries, the manifest, the seven benchmark scripts the owner compared, and two additional benchmark helpers. Its inventory SHA-256 is `a6d876afc625d47b86a1158c0438d6a3ebce23ff48e4f3c263fada491ace1e1b`. The extracted source evidence and v2 aggregate are in `Sentinel_evidence/phase3d6-independent-analysis-20261202T071738478319Z`.

The harness methodology is 3d4f.3 with output schema 4. The runner correctly resolved each invocation under its planned directory. Lifetime and concurrent commands write a list of lifecycle summaries, raw runs and diagnostics. The E3 loss command writes its summaries by lifetime under `loss_result.json`, raw child/observation records in a single object, and a single diagnostics object. The original aggregator demanded `summary.json` and read only list-shaped diagnostics. E3's lifecycle evidence is recoverable. Its historical raw kernel stream, CPU, RSS and per-stage recovery timing were never saved and remain unavailable.

V2 verifies per-command artifacts, invocation identity, native environment, workload configuration and timestamps, harness source hashes and runner status. It recomputes lifecycle and metadata against the 7,785 workload child records and compares the saved summaries. It also independently reads and verifies checksums for all 19 synthetic campaigns covering 127 scenarios. All 33 native invocations are evidence-valid under this evaluator. This is a new evidence result. The original acceptance file is preserved. Disagreement, malformed records, unsupported layouts and missing mandatory evidence remain visible.

## E3 measurements

Each row generated 32 short-lived and 32 one-second children. The requested socket buffers were 4,096, 65,536 and 262,144 bytes. The latter was capped by the kernel at an effective 425,984 bytes. Repetitions below are one-based.

| Requested bytes | Effective bytes | Repetition | ENOBUFS | Short creations missed | Long creations missed | Reconciliation inspections |
|---:|---:|---:|---:|---:|---:|---:|
| 4096 | 8192 | 1 | 6 | 18 | 0 | 18 |
| 4096 | 8192 | 2 | 4 | 21 | 0 | 15 |
| 4096 | 8192 | 3 | 6 | 10 | 0 | 12 |
| 4096 | 8192 | 4 | 7 | 15 | 0 | 12 |
| 4096 | 8192 | 5 | 7 | 14 | 0 | 14 |
| 65536 | 131072 | 1 | 0 | 0 | 0 | 0 |
| 65536 | 131072 | 2 | 0 | 0 | 0 | 0 |
| 65536 | 131072 | 3 | 0 | 0 | 0 | 0 |
| 65536 | 131072 | 4 | 0 | 0 | 0 | 0 |
| 65536 | 131072 | 5 | 0 | 0 | 0 | 0 |
| 262144 | 425984 | 1 | 0 | 0 | 0 | 0 |
| 262144 | 425984 | 2 | 0 | 0 | 0 | 0 |
| 262144 | 425984 | 3 | 0 | 0 | 0 | 0 |
| 262144 | 425984 | 4 | 0 | 0 | 0 | 0 |
| 262144 | 425984 | 5 | 0 | 0 | 0 | 0 |

All five smallest-buffer runs degraded and returned to RUNNING. They recorded 30 ENOBUFS indications, 78 missed short-lived creations, zero missed long-lived creations, and zero userspace queue drops. The 71 aggregate inspections across the five runs include 10 verified-present and 61 retired-absent observations. These are collector-wide counts. The archived data do not map inspected tracks to exact workload identities or measure recovery duration. The two larger-buffer cells provide valid negative observations. Advisory sequence discontinuities and socket diagnostics are retained per run in the aggregate. ENOBUFS does not quantify exact lost notifications. No run proves restoration of historical continuity.

An E7 run recorded an additional ENOBUFS and completed one reconciliation boundary with zero inspections. E7 established bounded short churn only. E8 used one outer invocation per instrumentation configuration and five internal repetitions. Native PID reuse was unobserved. Exact and conditional attribution, metadata availability, duplicate and missing lifecycle counts, and unsupported measurements are itemized in the versioned aggregate.

## Architecture and transition

| Proposal | Decision | Evidence |
|---|---|---|
| Dedicated ingestion worker | DEFER PENDING EVIDENCE | Controlled pressure proves loss at the smallest receive buffer. One short E7 run also indicated pressure. Neither attributes blocked receive time to enrichment or measures the metadata cost of deferral. |
| Additional production queues | RETAIN CURRENT DESIGN | No userspace drops in E3. Extra queues create ordering, ownership and shutdown costs. |
| Asynchronous metadata enrichment | DEFER PENDING EVIDENCE | Reduced blocking may help reception. Native short-lived metadata expires rapidly and deferral could reduce coverage. |
| Increased production queue capacity | RETAIN CURRENT DESIGN | E3 loss occurred at the socket. There is no production queue sizing result. |
| Further lock decomposition | RETAIN CURRENT DESIGN | Phase 3D.5's split layout keeps delivery and diagnostic reads responsive during enrichment. Its native ranges overlap and do not justify further decomposition. |
| Procfs enrichment optimization | DEFER PENDING EVIDENCE | Phase 3D.5 identified variables worth measuring. Phase 3D.6 instrumentation was normally off and does not establish avoidable procfs work or an end-to-end gain. |

Phase 3D.6 transitions provisionally. The E3 compatibility defect is resolved. The archive does not establish identity-specific native reconciliation after an actual kernel gap, long-run stability or an independent outer instrumentation comparison. Repeat no original cell merely to recreate a missing summary filename. Use targeted N6, N9 and N10 work in the final candidate, label it as that candidate, and retain the original as its own source lineage. If an exact-original supplement is required, copy the verified source snapshot to a separate writable Kali checkout and run only the selected workload there. Do not change global receive buffers or PID limits. Native PID reuse and six-hour soak remain optional limitations.
