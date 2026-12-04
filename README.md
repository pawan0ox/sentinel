# Sentinel — a context-aware, event-driven Linux endpoint security runtime

Sentinel is a research prototype (v0.1). It watches Linux operating-system activity, normalizes it into
one event format, and distributes it through a **Unified Security Event Fabric (USEF)**. A **Shared Security
Context Engine** then builds a **Context Graph** of processes, users, files, network endpoints and USB devices.
Rule-based detections are scored and correlated into **incidents** with an evidence timeline, and a
**policy engine** records an auditable ALLOW / LOG / ALERT / BLOCK decision for each one.

The idea comes from the documents in `reference/`: collect events once, standardize them, build shared
context, and let every security module work from the same stream. These ideas are not claimed as
industry-first. The project builds and evaluates one implementation of them.

> Phase 3 passed the declared native Kali acceptance plan on 2026-12-02. The result covers controlled
> telemetry, identity, recovery and downstream processing on one native host. See the
> [acceptance report](docs/PHASE3_FINAL_ACCEPTANCE_REPORT.md) and [team handover](docs/SENTINEL_TEAM_HANDOVER.md).

Phase 4 passed the corrective native smoke and independent evidence review. Its opt-in audit profile
adds contextual hypotheses and behavioural evidence in incident detail. The accepted native scope
covers exact SEN-103 service ancestry and owned loopback collection. See the [acceptance report](docs/PHASE4_FINAL_ACCEPTANCE_REPORT.md)
and [dashboard demonstrations](docs/PHASE4_DEVELOPMENT_CHECKPOINT.md#dashboard-demonstrations).

Phase 5 is accepted for evidence-aware audit recommendations, simulated response authorization and
native audit integration. All 11 Kali audit gates passed independent review. The profile is opt-in and the
new workflow has no operating-system executor. See the [acceptance report](docs/PHASE5_FINAL_ACCEPTANCE_REPORT.md)
and [synthetic and live dashboard demonstrations](docs/PHASE5_DEVELOPMENT_CHECKPOINT.md#dashboard-demonstration).

Phase 6 adds a managed, loopback-only analyst workspace with exact process investigation, credential-bound
review and a reproducible local installer. Use the [deployment guide](docs/PHASE6_DEPLOYMENT_GUIDE.md) for the
protected path and the [operator guide](docs/PHASE6_OPERATOR_GUIDE.md) for synthetic and live audit demonstrations.
Independent review verified the owner-operated Kali smoke. Phase 6 is accepted for local investigation,
simulated authorization and native audit integration. [Phase 6 acceptance](docs/PHASE6_FINAL_ACCEPTANCE_REPORT.md)

Phase 7 measured integrated workloads on WSL and Kali, including an owned-process timing matrix and a
20-minute native audit restart. Independent review reproduced the public results and verified the Kali custody
receipt. Phase 7 is accepted within its declared scope. [Phase 7 review](docs/PHASE7_FINAL_ACCEPTANCE_REPORT.md) ·
[Research evidence across Phases 1–7](docs/PHASE1_TO_7_RESEARCH_EVIDENCE.md)

```
Linux ─► Collectors ─► Translation ─► USEF ─┬─► Context Engine (graph)  [stage 10, causal order]
 procfs   process        RawObservation      ├─► Detection Engine (rules) [stage 20, causal] ─► Incident Engine ─► Policy ─► Response
 inotify  file            → SecurityEvent    └─► Storage (SQLite)        [stage 19, causal]        (scoring)        (audit)
 sysfs    network, usb                                                                         │
                                                         FastAPI  ◄──── SQLite ◄───────────────┘ ──► React dashboard
```

## Quick start in WSL2 Ubuntu

```bash
cd /mnt/d/skills/Sentinel
python3 -m venv "$HOME/.venvs/sentinel"
"$HOME/.venvs/sentinel/bin/python" -m pip install -r requirements-dev.txt
bash scripts/wsl-test.sh -q -rs
"$HOME/.venvs/sentinel/bin/python" -m sentinel --config config/lab.yaml demo
```

Build the dashboard with `(cd dashboard && npm install && npm run build)` if you need its UI. Run
`"$HOME/.venvs/sentinel/bin/python" -m sentinel --config config/lab.yaml run` to start the local API and runtime,
then run `"$HOME/.venvs/sentinel/bin/python" -m sentinel simulate` from a second terminal for lab activity.
`SENTINEL_API_TOKEN` enables incident lifecycle changes from the dashboard. If it is not set, the API is read-only.

## Repository layout

| Path | Contents |
|------|----------|
| `sentinel/schema.py` | Common event schema (`SecurityEvent`) |
| `sentinel/collectors/` | Process, file, network, USB/system collectors (observation only) |
| `sentinel/normalize.py` | Event Translation Layer |
| `sentinel/fabric.py` | Unified Security Event Fabric |
| `sentinel/context/` | Shared Security Context Engine + Context Graph |
| `sentinel/detection/` | Rule interface, classifier, 7 built-in rules, engine |
| `sentinel/scoring.py` | Threat scoring |
| `sentinel/incidents.py` | Incident engine and lifecycle |
| `sentinel/policy.py`, `response.py` | Policy decisions and guarded response |
| `sentinel/storage.py` | SQLite persistence |
| `sentinel/runtime.py`, `cli.py`, `simulate.py` | Runtime wiring, CLI, lab scenarios |
| `sentinel/api/` | FastAPI backend |
| `dashboard/` | React (Vite) dashboard |
| `config/` | `sentinel.yaml` (default), `lab.yaml` (simulation) |
| `docs/` | Original requirements, architecture mapping, roadmap |
| `reference/` | Original Sentinel concept documents |

## Documentation

[ARCHITECTURE.md](ARCHITECTURE.md) · [DEVELOPMENT.md](DEVELOPMENT.md) · [TESTING.md](TESTING.md) ·
[THREAT_MODEL.md](THREAT_MODEL.md) · [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) · [CHANGELOG.md](CHANGELOG.md) ·
[docs/ORIGINAL_REQUIREMENTS.md](docs/ORIGINAL_REQUIREMENTS.md) · [docs/ARCHITECTURE_MAPPING.md](docs/ARCHITECTURE_MAPPING.md) ·
[docs/IMPLEMENTATION_ROADMAP.md](docs/IMPLEMENTATION_ROADMAP.md) ·
[docs/DEMO_GUIDE.md](docs/DEMO_GUIDE.md) (5–7 min walkthrough) ·
[docs/USEF_PERFORMANCE_EVALUATION.md](docs/USEF_PERFORMANCE_EVALUATION.md) (comparative USEF evaluation)

## Honest scope

- Sentinel collects **telemetry** and applies **heuristic rules**. It does not identify sophisticated malware.
- Score weights are **experimental configuration**, not validated probabilities.
- The evaluated WSL2 environment had a CN_PROC PID namespace mismatch. Procfs polling can miss short-lived processes and network connections. File events currently lack process attribution.
