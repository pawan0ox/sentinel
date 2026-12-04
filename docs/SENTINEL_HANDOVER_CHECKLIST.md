# Sentinel handover checklist

| Milestone | Status |
|---|---|
| Phase 1–2 | Complete. Shared USEF and collection-inclusive comparisons retained. |
| Phase 3A–3C | Complete. Procfs lifecycle, feasibility, native CN_PROC and hybrid collection. |
| Phase 3D.1–3D.5 | Complete. Native audit and baseline, identity, metadata, concurrency and instrumentation. |
| Phase 3D.6 | Accepted under the final plan. Actual ENOBUFS and independently matched live-anchor recovery observed. Historical continuity remains unsupported. |
| Phase 3D.7 | Accepted under the final plan. Controlled identity, partial delivery and persistence, plus the native SEN-003 and SEN-006 path. |
| Phase 3D.8 | Accepted. Final WSL2 and native N2, all 39 native workloads, both controlled campaigns and independent review passed. |
| Release and custody | Ready for owner review. Commit and raw archive custody are owner actions. |
| Optional evidence | Native PID reuse unobserved. Six-hour soak unrun. Fleet and production deployment unvalidated. |
| Phase 4 | Accepted in the controlled research and native integration scope. The owner retains custody of the successful and failed native archives. |
| Phase 5 | Accepted for audit and simulation. All 11 native integration gates passed independent review. |
| Phase 6 | Accepted for the managed local workspace, simulated authorization and native audit integration. |
| Phase 7 | Accepted in its declared evaluation scope. Public evidence reproduced and the on-Kali private inventory receipt verified. |

## Mandatory onboarding

- [ ] Read the [team handover](SENTINEL_TEAM_HANDOVER.md), [acceptance report](PHASE3_FINAL_ACCEPTANCE_REPORT.md) and [architecture](../ARCHITECTURE.md).
- [ ] Review the [delivery contract](PHASE3D7_DOWNSTREAM_RELIABILITY.md), especially identity, ordering, partial fan-out, retry and shutdown.
- [ ] Set up the Linux Python environment, run the focused WSL2 tests and an audit-mode demo. Keep WSL and native evidence separate.
- [ ] Identify the evidence owner and how to request the raw archive. Verify the compact package and preserve the original manifest. [Evidence package](../benchmark-results/phase3-final-acceptance-20261202/README.md)
- [ ] Owner reviews actual status and the allowlist before staging. [Release review](PHASE3_FINAL_RELEASE_REVIEW.md)
- [ ] Read the [Phase 4 acceptance report](PHASE4_FINAL_ACCEPTANCE_REPORT.md) and run the [fixture dashboard demonstration](PHASE4_DEVELOPMENT_CHECKPOINT.md#dashboard-demonstrations).
- [ ] Owner reviews the [Phase 4 release paths](PHASE4_FINAL_RELEASE_REVIEW.md) and hands over evidence custody.
- [ ] Read the [Phase 5 acceptance report](PHASE5_FINAL_ACCEPTANCE_REPORT.md) and run the [audit dashboard demonstration](PHASE5_DEVELOPMENT_CHECKPOINT.md#dashboard-demonstration).
- [ ] Owner reviews the [Phase 5 release paths](PHASE5_FINAL_RELEASE_REVIEW.md), the public evidence and private archive custody.
- [ ] Read the [managed deployment guide](PHASE6_DEPLOYMENT_GUIDE.md), [privacy contract](PHASE6_PRIVACY_AND_DATA_HANDLING.md) and [final acceptance](PHASE6_FINAL_ACCEPTANCE_REPORT.md).
- [ ] Owner verifies the [Phase 6 release paths](PHASE6_FINAL_RELEASE_REVIEW.md) and preserves private database and credential custody.
- [ ] Review [Phase 7 results](PHASE7_FINAL_ACCEPTANCE_REPORT.md) and verify the [exact publication scope and custody receipt](PHASE7_FINAL_RELEASE_REVIEW.md) as part of the Phase 8 handoff.

## Optional deeper reading

- [Phase 1 USEF evaluation](USEF_PERFORMANCE_EVALUATION.md) and [Phase 2 collection evaluation](USEF_COLLECTION_PERFORMANCE_EVALUATION.md).
- [Phase 3D.5 concurrency comparison](PHASE3D5_FINAL_REPORT.md) and [Phase 3D.6 identity and continuity](PHASE3D6_RECONCILIATION_AND_IDENTITY_CONTRACT.md).
- [Regression correction](PHASE3D8_REGRESSION_RELIABILITY.md) and [resource recovery](PHASE3D8_RESOURCE_RECOVERY.md).
