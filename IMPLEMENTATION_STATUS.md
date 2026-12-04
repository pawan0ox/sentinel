# Implementation Status

Phase 7 adds evaluation tooling for integrated workloads, exact owned-process readback, resource sampling, and controlled detection and policy comparisons. The runtime and collectors retain the accepted Phase 6 implementation. The owner completed the six-profile native matrix and 20-minute sustained audit. Independent review reproduced the public results and verified the Kali custody receipt. Phase 7 is accepted within that scope. [Phase 7 review](docs/PHASE7_FINAL_ACCEPTANCE_REPORT.md)

Phase 6 is accepted in its managed local scope. The workspace supports credential-bound local operators,
bounded investigation, private storage, redacted telemetry and audit-only deployment. The WSL and automated
browser checks passed. Independent review verified the Kali archive, including native authenticated telemetry,
persistence and shutdown. [Phase 6 acceptance](docs/PHASE6_FINAL_ACCEPTANCE_REPORT.md)

Phase 5 is accepted in its declared scope. The opt-in profile provides evidence-aware recommendations and
simulation authorization. Independent review confirmed all 11 native audit gates. Authorization and simulator
behaviour were verified separately in controlled tests. The default and legacy enforcement paths retain
their prior behaviour. [Phase 5 acceptance](docs/PHASE5_FINAL_ACCEPTANCE_REPORT.md)

Phase 4 is accepted within its controlled evaluation and native integration scope. The opt-in audit profile
requires corroborating identity or object evidence across bounded windows. Native verification established exact
SEN-103 service ancestry, fresh owned loopback collection, SQLite persistence and clean shutdown. Complete live
file, USB and network identity linkage remains outside the demonstrated scope. [Phase 4 acceptance](docs/PHASE4_FINAL_ACCEPTANCE_REPORT.md)

_Last updated: 2026-11-03, after the independent audit ([docs/AUDIT_2026-11-03.md](docs/AUDIT_2026-11-03.md)).
Tests: 110/110 passing on WSL2 Ubuntu 26.04 / Python 3.14.4 (87 before the audit)._

Overall: **Milestone 1 (foundation) complete and audited.** Every component of the v0.1 flow exists, is wired
together, and is tested, including against the real kernel. The audit found and fixed 12 bugs: 4 high, 4 medium,
4 low/UI.
Telemetry fidelity is limited by unprivileged polling on WSL2. This was measured, as described below.
Requirement-level traceability is in [docs/ARCHITECTURE_MAPPING.md](docs/ARCHITECTURE_MAPPING.md). The per-rule
analysis is in [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md).

## ✅ Implemented and working

| Component | Notes |
|-----------|-------|
| Event schema | Validated, immutable, UTC, priority defaults |
| Event Translation Layer | 12 observation kinds → 15 event types; failures counted; privilege direction (elevation / drop / lateral) |
| USEF | Filters, stages, causal (publish-order) batches, per-priority queues with O(1) load shedding, error isolation, quarantine, accounting invariant |
| Process event collector (Phase 3C) | CN_PROC fork/exec/exit with immediate `/proc` enrichment, shared `(pid, starttime)` de-duplication with the poller, loss → DEGRADED + poller reconciliation. **Disabled by default.** Unit/integration-tested; in WSL2 the namespace self-test correctly reports UNAVAILABLE (connector PIDs are from another PID namespace). At Phase 3C, native Linux operation had not yet been verified. Phase 3D.5 subsequently validated the process event collector under controlled native Kali workloads. Full production-runtime end-to-end validation remains a separate objective. Controlled WSL2 experiment (own children): kernel capture 100% at all lifetimes; enrichment 99.5% at ~1 ms, 100% ≥ 5 ms; polling captured 0–24% of ≤100 ms processes. *Phase 3D.5 (2026-11-30):* revised split state/queue locks and lifecycle hardening. Native Kali comparison complete (12/12 valid runs, 19,200 processes, 0 duplicates, 0 reported loss); no native latency or throughput improvement was established. Detailed instrumentation is off by default (`docs/PHASE3D5_FINAL_REPORT.md`) |
| Process collector | procfs diff keyed by (pid, starttime), PID-reuse safe, exec-transition detection. **Phase 3A (2026-11-24):** zombies no longer produce false exec transitions (measured 200 → 0 in a 200-zombie real-process check); unreadable/malformed `/proc` entries are carried forward instead of fabricating exit+exec; vanished vs permission-denied vs malformed reads classified; parent attribution rejects parents that started after the child |
| Privilege telemetry | Credential change, elevated child, setuid exec, with direction |
| Network collector | TCP/UDP v4/v6, listen/connect, direction, remote scope, PID via fd inode |
| Context Engine + Graph | Process / user / file / network / USB nodes; observed-only edges; no linking to exited PIDs; correlation with basis |
| Detection Engine | 7 rules incl. both original example rules; ordering-independent; linear SEN-004; dedup with evidence updates |
| Threat scoring | Plan weights and bands, per-indicator dedup, cap, bounded repeats, decay, confidence weighting, evidence |
| Incident Engine | Identity-key and lineage correlation, timeline, validated lifecycle, analyst-only confirmation, **restart recovery** |
| Policy Engine | ALLOW / LOG / ALERT / BLOCK, change-only decisions, all persisted, restored on restart |
| Response | Audit mode by default; enforce mode: pidfd + (pid, starttime) identity, guards, reversible SIGSTOP |
| SQLite storage | Events, incidents, links, detections, decisions, runtime state |
| FastAPI backend | 10 endpoints, token-gated mutations; verified live with curl |
| CLI + lab simulation | `run`, `api`, `simulate`, `demo`, `status` |

## 🟡 Partially working

| Component | Limitation |
|-----------|-----------|
| Process collector | Polling. **Measured: 0 of 40 sub-millisecond processes observed** |
| Network collector | Polling. **Measured: 0 of 10 sub-poll connections observed**; other users' sockets unattributed without root |
| File collector | No PID/UID attribution (inotify), so process→file links are temporal only |
| USB/System collector | Unit-tested only; **unavailable on WSL2**, so SEN-001 cannot be demonstrated live |
| SEN-002 live trigger | Needs a real privilege elevation by an untrusted binary; verified in unit and pipeline tests only |
| Restart recovery | Incidents and policy state restored; the Context Graph is not persisted (lineage merging resumes only for re-observed processes) |
| Score decay | Relative to the incident's latest evidence, not wall-clock time |
| BLOCK | Suspends only the anchor process, not its descendants |
| Context-aware policy | Band, rule IDs and process name; no per-device or per-user allow-lists |
| Plugin Manager | Extension points only; no discovery, loading or isolation |
| Dashboard | Rendered and exercised in headless Chrome (2026-11-03 readiness audit: 26 checks, desktop + 390 px, transition form, error states; `scripts/verify_dashboard.mjs`). Not checked: Firefox/Safari, real touch devices, accessibility. Graph shown as an edge table, not drawn. Cosmetic: no favicon (404) |
| Efficiency evaluation | **Comparative experiment implemented and run (2026-11-16)**: [docs/USEF_PERFORMANCE_EVALUATION.md](docs/USEF_PERFORMANCE_EVALUATION.md). Event-processing layer only: USEF used 1.6–3.3× less CPU than independent pipelines at 4–16 consumers (streaming), 1.5–4.5× at 2–16 (batch 100); **slower with 1 consumer** (0.57× / 0.87×); no difference at 2 (streaming); no measurable memory difference. 300/300 runs valid, 0 delivery errors. Collection cost and multi-process agents not modelled. **Collection-inclusive Phase 2 (2026-11-24)**: [docs/USEF_COLLECTION_PERFORMANCE_EVALUATION.md](docs/USEF_COLLECTION_PERFORMANCE_EVALUATION.md): independent collectors used 1.57× / 2.57× / 4.11× / 6.92× the monitor CPU of USEF at k = 2 / 4 / 8 / 16 (all CIs exclude 1); indistinguishable at k = 1; USEF vs direct fan-out: no measurable CPU difference at any k, +0.1 ms processing p95. 156/156 runs, independently verified |

## ⬜ Not yet implemented (planned)
- eBPF collectors; netlink proc connector / uevent; fanotify attribution.
- Memory-access and historical-behaviour scoring factors.
- KILL / QUARANTINE / ISOLATE; pre-execution blocking (LSM).
- Services nodes in the graph; plugin loading; Context Graph persistence.
- Evaluation experiments E2–E4, and the whole-system (collection-inclusive, multi-process) version of E1.
- Long-term vision: Cloud, AI, SDK, OS.

## Known bugs / risks
- The four-CPU Kali run passed N1–N10 for the Phase 3D.8 resource-recovery candidate. Independent review verified all 39 native workload rows, both controlled campaigns, real ENOBUFS, identity-correlated reconciliation and the controlled kernel-to-SQLite scenarios. Earlier stopped campaigns remain historical evidence. [Final acceptance report](docs/PHASE3_FINAL_ACCEPTANCE_REPORT.md)
- CN_PROC can be unavailable when the OS-reported PIDs do not match the visible namespace, as in the evaluated WSL2 environment. Native acceptance verified short lifetimes in the tested cells. Some concurrent lifecycle observations were conditional, executable fields could be unavailable, and polling missed short lifetimes.
- ProcessCollector (after Phase 3A): if a PID is reused *while* its entry is unreadable, the old identity is carried forward until the entry becomes readable (then exit + new process are reported); processes that start and exit between polls are still missed (polling limitation, not addressed in Phase 3A).
- Name-based classification (`comm`) is evadable (per-rule evasion list in DETECTION_RULES.md).
- SEN-002's temporal path depends on the polling order of the process and file collectors (fixed, but implicit).

- Phase 3D.6 Batch 1 (2026-11-30): loss classification, advisory sequence tracking, socket/queue pressure diagnostics (WSL2 verified; native pending). See docs/PHASE3D6_LOSS_AND_RECOVERY_ARCHITECTURE.md.
- Phase 3D.6 Batch 2 (2026-11-30): corrective diagnostic gate, loss epochs, bounded stale-track reconciliation, PID-reuse registry boundary. WSL2-validated, native pending. See docs/PHASE3D6_RECONCILIATION_AND_IDENTITY_CONTRACT.md.
- Phase 3D.6 final audit (2026-11-30): queued observation boundary provenance, truncated-prefix provenance, reconnect resubscription boundary, bounded fail-closed PID indices, deterministic fault harness, and native runner/preflight/aggregator prepared. Final synthetic campaign passed its declared checks; Linux/WSL full regression and Kali native verification remain pending. See docs/PHASE3D6_FAULT_INJECTION_AND_STRESS_REPORT.md and docs/PHASE3D6_NATIVE_RUNBOOK.md.
- Phase 3D.6 native evidence was independently recomputed. The original acceptance failed. The corrected evaluator validated all 33 invocations. Exact recovery timing and affected workload identity correlation remain supplementary goals. See [the evidence analysis](docs/PHASE3D6_NATIVE_EVIDENCE_ANALYSIS.md).
- Phase 3D.7 adds bounded failure accounting, identity-safe graph handling and SQLite rollback behavior. See [the delivery contract](docs/PHASE3D7_DOWNSTREAM_RELIABILITY.md).
- Phase 3D.8 passed native verification and independent evidence review. Native PID reuse was unobserved, the six-hour soak was unrun, and historical reconstruction remains unsupported. [Team handover](docs/SENTINEL_TEAM_HANDOVER.md)
