# Sentinel team handover

For Phase 7, use the [native evidence review](PHASE7_FINAL_ACCEPTANCE_REPORT.md),
[Phase 1–7 results matrix](PHASE1_TO_7_RESEARCH_EVIDENCE.md) and [release review](PHASE7_FINAL_RELEASE_REVIEW.md).
The owner retains the private Kali session. The verified on-host inventory receipt completes Phase 7 acceptance and the evidence handoff to Phase 8.

For Phase 6, start with the [final acceptance report](PHASE6_FINAL_ACCEPTANCE_REPORT.md),
[local deployment guide](PHASE6_DEPLOYMENT_GUIDE.md) and [API security model](PHASE6_API_SECURITY_MODEL.md).
Use the managed launcher for consenting local pilots. The owner retains the private native database and registry.
Use the [acceptance matrix](../benchmark-results/phase6-final-acceptance-20261203/ACCEPTANCE_MATRIX.md) when comparing
the manual Kali browser observations and automated WSL coverage.

For Phase 5, start with the [final acceptance report](PHASE5_FINAL_ACCEPTANCE_REPORT.md),
[policy architecture](PHASE5_POLICY_ARCHITECTURE.md) and [response safety contract](PHASE5_RESPONSE_SAFETY_CONTRACT.md).
The profile is opt-in and audit-only, with 11 verified native audit gates. Its WSL-tested simulations have
no host effects. Phase 3 and Phase 4 retain their original acceptance scopes.

## Purpose and scope

Sentinel is a Linux endpoint security research prototype. Independent monitoring pipelines can repeat the same collection and parsing work and make decisions without shared process context. Sentinel normalizes observations once, routes them through a Unified Security Event Fabric (USEF), and builds a labelled Context Graph for rules and investigation. The research measures where shared collection saves work and what telemetry guarantees can be supported under bounded test conditions.

Phase 3 passed its declared native acceptance scope on four-CPU Kali. The current handover includes the tested source identity, delivery guarantees, evidence limitations and an owner-reviewed release inventory. [Acceptance report](PHASE3_FINAL_ACCEPTANCE_REPORT.md) · [Release review](PHASE3_FINAL_RELEASE_REVIEW.md)

Native Linux is the target for CN_PROC delivery and identity validation. WSL2 supports development, procfs and inotify testing, and synthetic controls. The connector can see kernel PIDs outside the WSL2 distribution's visible PID namespace. Sentinel can fall back to procfs polling, which misses short lifetimes. Current scope includes process, file, socket and USB collectors, seven built-in rules, scoring, incidents, audit policy, SQLite, FastAPI, and a React/Vite dashboard. Production deployment, unsupervised response and fleet-scale performance remain outside the measured scope.

## Architecture

```mermaid
flowchart LR
    K[Linux kernel] --> C[CN_PROC, procfs, inotify, sysfs]
    C --> O[RawObservation and process identity registry]
    O --> N[Normalization and SecurityEvent]
    N --> U[USEF stages and bounded priority buffer]
    U --> G[Shared Context Engine and Context Graph]
    U --> Q[SQLite event admission]
    G --> D[Detection rules]
    D --> I[Incident correlation and scoring]
    I --> S[SQLite event and incident evidence]
    Q --> S
    I --> P[Policy]
    P --> R[Guarded responder]
    P --> S
    S --> A[FastAPI]
    G --> A
    A --> V[React dashboard]
```

| Component | Responsibilities and files |
|---|---|
| Telemetry | `sentinel/collectors/process_events.py` handles CN_PROC, bounded observations, loss epochs and stale-track verification. `process.py` takes identity-bound procfs snapshots and supplies hybrid fallback. `process_identity.py` shares bounded deduplication. File, socket and USB sources use their own probes. |
| Translation | `sentinel/normalize.py` produces the `SecurityEvent` in `sentinel/schema.py` and preserves identity provenance and uncertainty. |
| USEF and runtime | `sentinel/fabric.py` handles subscription filters, priority admission, ordered stages and error isolation. `sentinel/runtime.py` owns collection, stage wiring, persistence and shutdown. |
| Context | `sentinel/context/engine.py` maintains process identity and recent evidence. `graph.py` stores labelled nodes and edges. |
| Detection and scoring | `sentinel/detection/engine.py` runs and isolates eligible rules in `rules.py`. `sentinel/scoring.py` combines bounded evidence contributions with configured recency and confidence. Scores are heuristic. |
| Incidents and policy | `sentinel/incidents.py` correlates evidence and tracks the incident lifecycle. `policy.py` chooses ALLOW, LOG, ALERT or BLOCK. Default audit mode records a would-block result. `response.py` guards live BLOCK with pidfd and exact identity checks. |
| Persistence and interface | `sentinel/storage.py` buffers and transactions events and stores incident evidence, decisions and state. `sentinel/api/app.py` exposes reads and token-protected mutation. `dashboard/` consumes the API. |

## Development history

| Phase | Outcome and evidence |
|---|---|
| 1 | [USEF comparative benchmarks](USEF_PERFORMANCE_EVALUATION.md) isolated event construction and fan-out. The report records 300 valid declared runs and five-repetition comparisons. |
| 2 | [Collection-inclusive evaluation](USEF_COLLECTION_PERFORMANCE_EVALUATION.md) added paired/calibrated WSL2 workloads. Independent collectors used 1.57× the shared USEF monitor CPU at two consumers and 6.92× at sixteen. Shared direct and USEF CPU were comparable in the tested cells. Memory was coarse. All 150 relevant polling runs missed the shortest processes. |
| 3A | Procfs reliability distinguishes disappearance and unreadable entries, holds known state through transient failures, and anchors identities to starttime. Dedicated tests cover zombies, reuse, parent exclusion and malformed data. |
| 3B | [Feasibility audit](PHASE3B_PROCESS_TELEMETRY_FEASIBILITY.md) received notifications for 5,000 short workloads in a WSL2 probe. Global kernel PIDs did not identify local procfs entries. The team selected hybrid CN_PROC plus polling. |
| 3C | [Event-driven implementation](PHASE3C_PROCESS_EVENTS_IMPLEMENTATION.md) added connector decode, self-test, bounded queues, lifecycle acceptance and hybrid fallback. The event collector is opt-in. |
| 3D.1 | [Native coverage audit](PHASE3D_NATIVE_TEST_COVERAGE_AUDIT.md) distinguished live namespace testing from fake transports. |
| 3D.2 | The baseline harness gained preflight, lifetimes, bursts, loss and downstream commands. The historical report in this tree is a template. Use raw native artifacts and reported results with explicit provenance. |
| 3D.3 | A shared identity registry and PID reuse safeguards established exact matching with bounded conditional suppression. Tests document silent-loss ambiguity. |
| 3D.4 | [Metadata methodology](PHASE3D4_NATIVE_VALIDATION_REPORT.md) added descriptor-bound context checks. Raw scoring distinguishes exact identity, conditional evidence, missing metadata and incorrect metadata. |
| 3D.5 | [Kali concurrency comparison](PHASE3D5_FINAL_REPORT.md) kept separate state and queue locks for responsiveness. Several measured timing ranges overlap. Production instrumentation defaults off. |
| 3D.6 | [Native evidence analysis](PHASE3D6_NATIVE_EVIDENCE_ANALYSIS.md) preserved the original failed acceptance and independently evaluated 33 native invocations and 19 controlled campaigns. Final N6 later demonstrated live-anchor verification on the integrated candidate. |
| 3D.7 | [Downstream contract](PHASE3D7_DOWNSTREAM_RELIABILITY.md) protects exact graph nodes, releases unstarted claims, counts partial fan-out and SQLite failures, and bounds the caller's shutdown wait. Final N8 verified the kernel-to-SQLite path for SEN-003 and SEN-006. |
| 3D.8 | The earlier two-CPU v2 candidate passed N2, but resource admission blocked every workload. The successor recovered after 75.08 seconds and passed all 39 native rows and both controls on four CPUs. [Final plan](PHASE3D8_FINAL_EXPERIMENT_PLAN.md) · [Acceptance](PHASE3_FINAL_ACCEPTANCE_REPORT.md) |

Regression checkpoints grew from 249 tests after Phase 2 to 286 after Phase 3A, 340 after Phase 3C, 609 passing after Phase 3D.5, and 719 passing after the timestamp-audited 3D.6 candidate. The [development checkpoint](PHASE3D8_DEVELOPMENT_CHECKPOINT.md) records the final WSL2 run and hashes. The historic native Kali and WSL2 skips concerned different capabilities. The
[regression reliability report](PHASE3D8_REGRESSION_RELIABILITY.md) identifies the previous and corrective sources, native attempts and
repeat campaigns. The [resource recovery report](PHASE3D8_RESOURCE_RECOVERY.md) records the passing v2 native regression and the earlier resource gate. Final WSL2 and Kali each passed 799 of 800 tests with their distinct documented skips. Keep the prior timing and final native results labeled by source and environment.

## Repository map and development

`sentinel/` contains production Python. `tests/` and `tests/data/` contain deterministic, real-kernel and fixed fixtures. `scripts/` holds performance tools. `scripts/native_validation/` holds harnesses, callers, offline evaluators and manifests. `benchmark-results/` retains experimental evidence. `config/` has default and lab settings. `reference/` contains the concept. `docs/` holds methodology, runbooks and evidence lineage.

Use Python 3.11 or newer in a Linux virtual environment. From the repository root inside WSL2:

```bash
python3 -m venv "$HOME/.venvs/sentinel"
"$HOME/.venvs/sentinel/bin/python" -m pip install -r requirements-dev.txt
bash scripts/wsl-test.sh -q -rs tests/test_phase3d7_delivery.py tests/test_phase3d8_native_contracts.py
bash scripts/wsl-test.sh -q -rs
"$HOME/.venvs/sentinel/bin/python" -m sentinel --config config/lab.yaml demo
"$HOME/.venvs/sentinel/bin/python" -m sentinel --config config/lab.yaml run
```

The API is available locally at `http://127.0.0.1:8765/`. Set `SENTINEL_API_TOKEN` in the environment if incident mutation is needed. Simulate harmless lab activity from another terminal with `"$HOME/.venvs/sentinel/bin/python" -m sentinel simulate`. Build the dashboard from `dashboard/` with `npm install` and `npm run build`. Check benchmark options with `python scripts/bench_comparative.py --help`, `python scripts/bench_collection.py --help`, or `python scripts/bench_collection_paired.py --help` from the verified Python environment. Record seeds and use unique result directories. The native runbook covers Kali transfer, dependencies, regression, experiment execution and evidence export.

`config/sentinel.yaml` is the baseline configuration. `config/lab.yaml` serves the local demonstration. Use audit mode for tests. Run the native connector self-test only on compatible Linux. Preserve candidate/closure inventory boundaries, compare manifests before experiments, and collect raw inputs and outputs in unique locations. [Development procedures](../DEVELOPMENT.md) · [Testing](../TESTING.md)

## Invariants and limitations

- Use PID and starttime as process identity. A PID-only match is a bounded suppression heuristic. Preserve continuity and timestamp evidence across queue boundaries.
- Reconciliation verifies current state. An observed EXIT, superseded identity and current absence have different meanings. Represent uncertainty and avoid fabricating historical lifecycle or metadata.
- Keep queues, registry, storage pending state and test workloads bounded. Preserve subscriber isolation and causal Context ordering. Keep production timing instrumentation off by default.
- Distinguish removal, normalization, admission, subscriber handling and commit. Release the matching registry ownership when no fan-out began. Retain identified partial fan-out. Retry safe SQLite operations with the same IDs.
- Keep all validation audit-only. Explicit identity and allow-list checks guard separate live response.
- Preserve historical artifacts, manifests and original failures with their configuration. Keep unsupported measurements and unobserved conditions explicit.

The earlier E3 lacks a raw kernel stream and identity-level recovery timing. Native PID reuse is optional and may remain unobserved. A 90-second test cannot establish six-hour stability. Polling and procfs enrichment can miss short lifetimes or fields. Conditional parent links and non-lifecycle attribution still inherit PID evidence limits. The graph is in memory and is not reconstructed on restart. In-process delivery has no durable outbox. Partial fan-out and failed incident writes can require investigation or targeted persistence retry. Python cannot safely stop a blocked callback. The owner retains the original native-tested source snapshot.

## Reading order and evidence custody

1. Read the [handover checklist](SENTINEL_HANDOVER_CHECKLIST.md), [acceptance report](PHASE3_FINAL_ACCEPTANCE_REPORT.md) and [architecture](../ARCHITECTURE.md).
2. Read the [delivery contract](PHASE3D7_DOWNSTREAM_RELIABILITY.md), then trace `SecurityEvent`, `ContextEngine`, the rule interface, scoring and incident persistence. Run the focused WSL2 checks above and the audit demo.
3. Retrieve `phase3-final-resource-20261202T125827Z-77F9ji` from the owner when inspecting native claims. Verify the archive and replay aggregation from the [evidence package](../benchmark-results/phase3-final-acceptance-20261202/README.md).

For deeper research, use the Phase 1/2 methodology, the [reconciliation and identity contract](PHASE3D6_RECONCILIATION_AND_IDENTITY_CONTRACT.md), historical results and the native runbook. Earlier failed or incomplete campaigns remain research records.

## Phase 4 acceptance

Phase 4 is accepted within its controlled research and native integration scope. The contextual profile remains opt-in and audit-only. The corrective native smoke proved one exact SEN-103 service and shell relationship, two persisted owned loopback receipts and clean shutdown. The original failed smoke remains in the evidence record. [Phase 4 acceptance](PHASE4_FINAL_ACCEPTANCE_REPORT.md) · [Fixture and live dashboard commands](PHASE4_DEVELOPMENT_CHECKPOINT.md#dashboard-demonstrations)

The Phase 4 proposal below records the development baseline and its acceptance design. Keep the existing collector, identity registry, USEF stage ordering, graph, rule contract, scorer and SQLite event/incident relationships while planning work beyond that scope.

## Proposed Phase 4

| Work package | Dependency | Proposed acceptance evidence |
|---|---|---|
| A. Baseline and labels | Onboarding and agreed scope | Versioned event fixtures and independent expected detections for positive, negative, ambiguous, delayed, reordered and PID-reuse cases. Record current rule outputs and false positives. |
| B. Bounded context-aware rules | A | New rule decisions trace to evidence IDs. Conditional identity remains conditional. Test ancestry, evidence windows, insufficient context and bounded memory/work. |
| C. Scoring and incident explanation | A and B | Deterministic score contributions, stable incident and evidence IDs across supported retries, and a persisted timeline checked via independent SQLite readback. Compare any calibration on fixed labeled cases. |
| D. Integration and evaluation | B and C | Focused and full regressions, audit-only controls and a predeclared native plan when kernel-dependent behavior changes. Record seeded benchmark data, latency and resource bounds and limitations. |

Defer additional ingestion or enrichment workers, queue growth, graph persistence, kernel collection replacements, fleet deployment and automated response until measurements or a separately approved scope justify them.

## Continuation prompt for a coding agent

Work in the existing Sentinel repository at `/mnt/d/skills/Sentinel` under WSL2. Read this handover, the delivery contract, final plan and runbook. Keep synchronous CN_PROC plus polling, bounded queues, split collector locks, default-off instrumentation, exact graph identity and explicit uncertainty. Release pre-fan-out claims on failure. Account for partial delivery without replaying independent stages. Retry durable operations only where the same IDs make the retry safe.

The owner operates Kali, VirtualBox, Git and release. Do not invoke Git, launch Kali, alter global kernel settings or overwrite historical evidence. Before material edits, create and verify a timestamped scoped backup under `/mnt/d/skills/Sentinel_backups`. Keep candidate manifests distinct from the original native-tested state and evidence. Run `bash scripts/wsl-test.sh -q -rs` directly in WSL2. Keep WSL2, controlled and native results distinct.

Use the Phase 3, Phase 4 and Phase 5 acceptance reports and compact evidence as baselines. Native PID reuse and a six-hour soak remain unverified. Read the bounded delivery and continuity contracts before extending rules. For further pilot work, use consented audit evidence, representative benign and ambiguous cases, agreed privacy safeguards and predeclared attribution requirements. Keep architecture, deployment and any real-response work subject to separate review.
