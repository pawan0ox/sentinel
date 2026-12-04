# Implementation Roadmap (three-month minor project)

The roadmap keeps the original central ideas — USEF, Shared Security Context Engine, Context Graph,
context-aware incidents — and sequences work so that each milestone is demonstrable and testable.

## Current phase boundary

Phases 3–6 are accepted in their documented scopes. Phase 6 adds a verified local workspace, operator
accountability and bounded investigation. The [Phase 6 acceptance report](PHASE6_FINAL_ACCEPTANCE_REPORT.md)
records the Kali integration and its limits. Phase 7 evaluates integrated overhead, telemetry attribution,
controlled detection and policy quality, and restart stability. The [Phase 7 checkpoint](PHASE7_DEVELOPMENT_CHECKPOINT.md)
separates the WSL measurements from the completed native matrix. The [final review](PHASE7_FINAL_ACCEPTANCE_REPORT.md)
reproduced the native measurements and verified the owner's on-Kali custody receipt. Phase 7 is accepted within its
declared scope. Phase 8 is ready for handoff. The milestones below preserve the original roadmap.

## Milestone 1 — Foundation (weeks 1–4) — **done in session 1 (2026-11-03)**

Phases 0–7 of the brief at baseline depth:

- [x] Environment audit, repo, tooling, conventions
- [x] Event schema + Translation Layer
- [x] USEF (filters, stages, causal delivery, priority buffer, error isolation)
- [x] Process / File / Network / USB collectors (procfs, inotify, sysfs)
- [x] Context Engine + Context Graph with evidence-labelled edges
- [x] Detection Engine with 7 rules (both original example rules included)
- [x] Threat scoring (dedup, cap, repeat bound, decay, confidence)
- [x] Incident Engine + lifecycle + SQLite persistence
- [x] Policy Engine (ALLOW/LOG/ALERT/BLOCK, audit-mode default) + guarded responder
- [x] FastAPI backend + React dashboard
- [x] Controlled lab simulation (`sentinel demo`)

## Milestone 2 — Telemetry fidelity (weeks 5–8)

Priority order:

1. *(Status 2026-11-30: the netlink proc connector collector is implemented and natively evaluated through Phase 3D.5,
   see `PHASE3D5_FINAL_REPORT.md`. Next: Phase 3D.6, event loss, stale tracks and reconciliation reliability, now in
   planning. eBPF is deferred.)*
   **Process exec via eBPF or netlink proc connector** (needs root) to remove the polling gap for
   short-lived processes. Emit the same `proc.exec` observation kind so nothing above the collector changes.
2. **File attribution via fanotify** (CAP_SYS_ADMIN) or eBPF `security_file_open`: gives PID/UID on file
   events, upgrading `Process → modifies → File` from temporal to observed.
3. **USB via netlink uevents** on native Linux (or usbipd-win on WSL2) for live SEN-001 demonstrations.
4. Network: eBPF `tcp_connect` / `inet_sock_set_state` to catch short connections.
5. ~~Restart recovery: reload open incidents~~. Done in the audit. Remaining: persist or rebuild the Context Graph.
6. Suspend the whole anchor lineage (not only the anchor) behind an explicit policy flag.

## Milestone 3 — Evaluation (weeks 9–10)

Needed to answer the research hypothesis (R-02) honestly:

- **E1 Duplication experiment**: N consumers on one USEF stream vs N independent collectors each polling
  procfs/inotify. Metrics: CPU time, syscalls, memory, events/s. (`scripts/bench_fabric.py` is the seed.)
- **E2 Correlation quality**: scripted scenarios (lab + replayed recordings) with ground truth;
  measure incidents per scenario (fragmentation), correct merges vs false merges, time-to-incident.
- **E3 Overhead**: runtime CPU/memory at idle and under a file-churn/process-churn workload.
- **E4 False positives**: run on a normal developer workload for hours; count incidents per band.

## Milestone 4 — Hardening and presentation (weeks 11–12)

- Plugin loading from a directory with an explicit `Plugin` interface (subscribe + rules) — R-38.
- Policy: per-device allow-lists, rule-scoped actions, dry-run reports.
- Dashboard: graph visualisation of the Context Graph, filters, export of incident reports.
- Packaging: systemd unit for native Linux; documentation and final report.

## Deferred (long-term vision, not in this project)

Sentinel Cloud, SentinelOS, SDK/Marketplace, Sentinel AI, KILL/QUARANTINE/ISOLATE responses.

- Phase 3D.6 Batch 1 (2026-11-30): loss classification, advisory sequence tracking, socket/queue pressure diagnostics (WSL2 verified; native pending). See docs/PHASE3D6_LOSS_AND_RECOVERY_ARCHITECTURE.md.
- Phase 3D.6 Batch 2 (2026-11-30): corrective diagnostic gate, loss epochs, bounded stale-track reconciliation, PID-reuse registry boundary. WSL2-validated, native pending. See docs/PHASE3D6_RECONCILIATION_AND_IDENTITY_CONTRACT.md.

## Phase 3D.6 final handoff (2026-11-30)

* Phase 3D.6G deterministic synthetic fault injection, provenance races, reconciliation resource probes through 10,000 tracks, and synthetic Batch 2/final performance comparison are documented in `PHASE3D6_FAULT_INJECTION_AND_STRESS_REPORT.md`. The declared synthetic checks passed; Linux full regression was unavailable because no WSL distro is installed. Native verification remains pending.
* Phase 3D.6H orchestration, preflight, aggregation, source integrity, bounded workloads, and exact Kali transfer/evidence instructions are prepared in `PHASE3D6_NATIVE_RUNBOOK.md`. The next owner checkpoint is a native Kali session.
* At the 2026-11-30 checkpoint, Phase 3D.7 was planned to cover delivery, normalized identity, partial fan-out and stable persistence.
* Phase 3D.8 was planned as a native end-to-end campaign with independent ground truth, bounded resources, and retained failed runs. The closure below supersedes these checkpoint statuses.

## Phase 3 final development checkpoint

* The evidence correction and architecture decision are in [the 3D.6 native analysis](PHASE3D6_NATIVE_EVIDENCE_ANALYSIS.md). The archived failed acceptance remains preserved.
* Phase 3D.7 downstream development uses [the delivery contract](PHASE3D7_DOWNSTREAM_RELIABILITY.md).
* The owner runs the [final native matrix](PHASE3D8_FINAL_EXPERIMENT_PLAN.md) using the [consolidated runbook](PHASE3D8_NATIVE_RUNBOOK.md). The [handover](SENTINEL_TEAM_HANDOVER.md) covers limitations and future development.

## Phase 3D.8 corrective regression gate

Two completed Kali attempts stopped at N2. The [reliability report](PHASE3D8_REGRESSION_RELIABILITY.md) preserves both
failures and records the fixed-cycle benchmark and S4 probe changes. The v2 candidate passed N1 and N2 in Kali with two CPUs.
The [resource recovery report](PHASE3D8_RESOURCE_RECOVERY.md) explains why the workload block remained unexecuted and how the next four-CPU campaign treats transient pressure.
The later four-CPU campaign completed and passed independent review. See the [acceptance report](PHASE3_FINAL_ACCEPTANCE_REPORT.md) for historical comparability and residual limitations.

## Phase 4 accepted contextual detection pilot

The audit-only contextual profile, fixture comparison, corrective native smoke and independent evidence
review are complete. The owner reviews the exact release allowlist and retains custody of both native archives.
[Phase 4 acceptance](PHASE4_FINAL_ACCEPTANCE_REPORT.md) · [Release review](PHASE4_FINAL_RELEASE_REVIEW.md)

## Phase 5 accepted audit and simulation

The opt-in policy, bounded simulated authorization workflow and native audit integration are accepted in
their declared scopes. Capture realistic evidence from consenting audit pilots before expanding that scope.
Predeclare benign and ambiguous cases, privacy safeguards and how to measure file, network and removable-media
attribution coverage. Long-run retention, score calibration, operator identity and any real intervention
require separate acceptance. [Phase 5 acceptance](PHASE5_FINAL_ACCEPTANCE_REPORT.md)
