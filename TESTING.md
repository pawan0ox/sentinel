# Testing

## Phase 7 integrated evaluation

Run `bash scripts/wsl-test.sh -q -rs tests/test_phase7_evaluation.py` for the workload and aggregation controls. Use `python -B -m scripts.phase7.campaign --mode wsl --plan-only` to inspect the frozen local matrix. The measured campaign requires an ordinary-user WSL2 session and a new output path on the Linux filesystem. Keep raw logs, process identities and databases private. Use `bash scripts/wsl-test.sh -q -rs` for the complete regression. [Phase 7 protocol](docs/PHASE7_EXPERIMENTAL_METHODOLOGY.md) · [Kali evaluation](docs/PHASE7_NATIVE_EVALUATION_RUNBOOK.md)

Closure reviewed the archived 921 passing WSL tests and one expected namespace skip and recomputed the 60 native projected trial rows. The owner verified the private artifacts and database readbacks on Kali. The exported receipt was checked independently. Neither campaign was repeated for custody closure. [Evidence reproduction](benchmark-results/phase7-final-acceptance-20261203/README.md)

## Phase 6 analyst workspace

Use `bash scripts/wsl-test.sh -q -rs tests/test_phase6_operator.py tests/test_api.py tests/test_phase5_policy.py tests/test_pipeline.py tests/test_context.py`
for managed access, event pagination, local file safety and prior policy compatibility.
After building an isolated source directory, run `node scripts/phase6/verify_browser.mjs PYTHON CHROME FRESH_OUTPUT`
with the isolated Python interpreter and a local Chromium executable. This runs loopback-only browser checks, a synthetic
replay and a brief real audit deployment. The [evaluation report](docs/PHASE6_EVALUATION_REPORT.md) records
the development gates. The [final acceptance report](docs/PHASE6_FINAL_ACCEPTANCE_REPORT.md) verifies the
separate Kali archive and distinguishes owner-run readback and manual browser observations from automated WSL checks.

## Phase 5 evidence-aware audit

Use `bash scripts/wsl-test.sh -q -rs tests/test_phase5_policy.py tests/test_policy.py tests/test_api.py tests/test_pipeline.py`
for policy, simulation authorization and audit persistence. From a Linux dashboard checkout with its
dependencies installed, run `node --test tests/behaviour.test.mjs tests/response-review.test.mjs` and
`npm run build`. The fixtures send no real response. Run the complete WSL suite independently of the
[owner-operated Kali audit smoke](docs/PHASE5_NATIVE_INTEGRATION_RUNBOOK.md).

## Phase 4 contextual detection

Run focused receipt, identity, SQLite and API checks with
`bash scripts/wsl-test.sh -q -rs tests/test_phase4_behaviour.py tests/test_api.py tests/test_pipeline.py`.
Use `bash scripts/wsl-test.sh -q -rs` for the complete WSL regression. From `dashboard/`, run
`node --test --test-isolation=none tests/behaviour.test.mjs` and `npm run build` with the dependencies for the active Node platform.
Fixture evaluation and the owner-operated native pilot have separate gates. [Methodology](docs/PHASE4_EXPERIMENTAL_METHODOLOGY.md) · [Kali smoke runbook](docs/PHASE4_NATIVE_INTEGRATION_RUNBOOK.md)

## Final Phase 3 development and native gates

Run `bash scripts/wsl-test.sh -q -rs` directly inside WSL2. The [development checkpoint](docs/PHASE3D8_DEVELOPMENT_CHECKPOINT.md)
records the final WSL2 result, source hashes and controlled fault checks. The PID namespace skip is specific to WSL2
and does not satisfy native CN_PROC verification. Follow the [Kali runbook](docs/PHASE3D8_NATIVE_RUNBOOK.md) for the
final native candidate. The older suite counts below describe historical checkpoints.

## Running

```powershell
wsl -d Ubuntu --cd /mnt/d/skills/Sentinel -- bash scripts/wsl-test.sh -q        # all tests
wsl -d Ubuntu --cd /mnt/d/skills/Sentinel -- bash scripts/wsl-test.sh -q -m "not linux"   # unit only
```
Tests marked `linux_only` run against the **real host kernel** (procfs, inotify, sockets, signals). They are
skipped on non-Linux hosts.

## Suite (latest run 2026-11-24, after Phase 3C: **340 passed, 1 skipped** = 286 previous + 54 passing in `test_process_events.py` (CN_PROC decoding incl. recorded WSL2 payloads and malformed input, namespace self-test compatible/mismatch/no-events/EPERM, runtime fallback to polling, fork/exec/exit semantics, partial enrichment, fork-only children, threads, duplicate/late/out-of-order kernel events, PID reuse, parent validation, cross-source de-duplication, registry bounds, ENOBUFS → DEGRADED → RUNNING, reconnect, listener resilience, shutdown, queue bound, diagnostics, configuration); the 1 skip is `test_live_end_to_end_short_lived_capture_native_only`, which runs only where the namespace self-test passes (NOT TESTED in WSL2). Previous: after Phase 3A: 286 passed = 249 previous + 37 in `test_process_collector_reliability.py` (ProcessCollector zombies, unreadable/permission-denied/disappearing/malformed `/proc` entries, PID reuse, parent identity, duplicate-free repeated polling, transient-failure recovery; 2 real-kernel zombie tests, stable over 5 repeats; the same file run against the pre-3A collector fails 20 of 37). Previous Phase 2 baseline: 249 passed; the per-file table below covers the 139 core + Phase 1 tests; the Phase 2 benchmark adds `test_bench_collection.py`, `test_bench_collection_paired.py` (58) and `test_bench_collection_paired_recovery.py` (28: incremental persistence, torn-write recovery, duplicate/plan/code-mismatch rejection, partial-block resume, crash during aggregation, status probe, detached execution, verifier compatibility))

| # | Area (brief §8) | File | Tests | Real-kernel tests |
|---|-----------------|------|------:|-------------------|
| 1 | Collector correctness | `test_collectors.py` | 14 | process child observed, inotify create/modify/rename, own-socket PID attribution |
| 2 | Event schema validation | `test_schema.py` | 9 | — |
| 3 | USEF delivery | `test_fabric.py` | 17 | — (threaded publish, cross-batch causality, accounting invariant, O(1) eviction) |
| 4 | Context correlation | `test_context.py` | 13 | — |
| 5 | Detection rules | `test_detection.py` | 21 | — |
| 6 | Threat scoring | `test_scoring.py` | 8 | — |
| 7 | Incident lifecycle | `test_incidents.py` | 10 | — |
| 8 | Policy decisions | `test_policy.py` | 8 | enforce-mode pidfd target verified with an intercepted signal, plus reused-PID refusal |
| 9 | API behaviour | `test_api.py` | 5 | — |
| — | Integration pipeline | `test_pipeline.py` | 5 | live lab simulation; restart recovery |
| — | Comparative benchmark infrastructure | `test_bench_comparative.py` | 29 | — (equivalence, delivery accounting, fault injection, parameter validation, JSON/chart output) |

The audit regression tests are listed in [docs/AUDIT_2026-11-03.md](docs/AUDIT_2026-11-03.md). Per-rule
positive/negative test mapping is in [docs/DETECTION_RULES.md](docs/DETECTION_RULES.md).

### Notable cases
- **Negative detection tests.** Each rule has at least one case where it must **not** fire: wrong order, outside the
  window, benign shell, repeated writes to one file, loopback when lab mode is off.
- **Correlation discipline.** An unrelated process active at the same time gets a separate incident. An
  unattributed file event creates no process→file edge. A file change *before* a privilege change is not
  temporally linked.
- **Plan example chain.** USB → shell → interpreter → network → privilege → `/etc/shadow` produces **one**
  incident with all five indicators (`test_pipeline.py::test_plan_example_chain_becomes_one_incident`).
- **Regression:** causal delivery order in USEF (see ARCHITECTURE.md §USEF).

### Unit test inputs
Upper-layer unit tests build `SecurityEvent` objects directly (`tests/conftest.py::ev/proc`) to exercise logic
deterministically. These are test fixtures only. The runtime never generates synthetic telemetry.

## Live verification (manual, 2026-11-03)
1. `sentinel --config config/lab.yaml run` with the API enabled. Collector status: process running, file running,
   network running, usb **unavailable** (WSL2).
2. `sentinel simulate` produced three incidents:

| Incident | Rules | Score | Band / status | Notes |
|----------|-------|------:|---------------|-------|
| Shell/interpreter external connection | SEN-005 | 35.0 | suspicious / suspicious | loopback counted as external (lab mode) |
| Service spawned a shell | SEN-003 + SEN-006 | 20.0 | normal / observed | one indicator (`suspicious_process`), counted once |
| Mass file modification | SEN-004 | 16.5 | normal / observed | confidence factor 0.65: actor unknown (inotify) |

   The `sensitive_write` scenario produced file telemetry but **no** SEN-002, which is correct: there was no
   privilege change.
3. From Windows: `GET /api/health`, `/api/incidents`, `/api/incidents/{id}` (timeline, events, context graph) and
   `POST .../transition` with the token (status persisted) all responded correctly. `GET /` served the built dashboard.

The dashboard UI was built (`npm run build`) and served, and every endpoint it calls was verified with curl
against a live runtime (audit re-run, including auth: no or bad token → 401, illegal transition → 422, bound to
127.0.0.1 only).

### Browser verification (readiness audit, 2026-11-03)
`node scripts/verify_dashboard.mjs <out-dir>` drives **real headless Google Chrome** over the DevTools Protocol
against a live lab runtime. It checks rendered text, takes screenshots, captures console errors and exceptions, and
records failed or 4xx/5xx requests.

Result: **26 of 26 functional checks passed**:
- overview tiles, collector health (USB `unavailable`) and USEF subscribers;
- incident list;
- incident detail: score breakdown, evidence links with confidence labels, timeline, context-graph edges, policy decisions;
- the transition form offers only allowed targets;
- a wrong token shows an error and changes nothing;
- observed → suspicious, then a second submit **without reselecting** (stale-target regression U1) → confirmed;
- events and policy views;
- an unknown incident shows an error box;
- no page-level horizontal overflow at 390 px on overview, incidents and detail;
- zero JS exceptions, zero console errors, zero failed requests.

The only unexpected HTTP response was `GET /favicon.ico → 404` (cosmetic). Screenshots were reviewed by eye. Not
verified: Firefox/Safari, real touch devices, accessibility, long-running dashboard sessions. Note: Sentinel observes
its *own* API connections (inbound `:8765`, marked `inbound`), so they appear in the event viewer as harmless
self-telemetry.

## Collector blind-spot measurement (audit)
| Probe | Observed |
|-------|----------|
| 40 × `true` (sub-millisecond processes), one poll | **0 / 40** |
| `sleep 1` | seen |
| 10 sub-poll localhost TCP connections | **0 / 10** |

## Performance (`scripts/bench_fabric.py`, best of 3, WSL2, 16 vCPU, post-audit)

| Measurement | Result | Meaning |
|-------------|--------|---------|
| fabric-only, 1 / 3 / 8 no-op consumers | ~1,054k / 818k / 540k events/s | Bus overhead only (pre-built events, no-op consumers) |
| event construction (pydantic) | ~324k events/s | Paid once per event regardless of consumer count |
| full in-memory pipeline (context + 7 rules + incidents + policy + storage) | ~20k events/s (was ~2.9k before the SEN-004 fix) | Realistic processing ceiling |
| procfs snapshot (35 processes) | 1.5 ms | Dominant collector cost per poll |

The bus is **not** the bottleneck. Detection is: the full pipeline is roughly 50× slower than the bus. The
fabric-only figures should not be quoted as Sentinel's throughput. None of this is a comparison against
independent pipelines (planned: roadmap M3, experiment E1).

## Known test caveats
- `starlette.testclient` prints a deprecation warning about `httpx` (harmless, upstream).
- Real-kernel tests depend on timing (poll intervals). They use short sleeps and retries, and passed in 3 of 3 consecutive runs.
