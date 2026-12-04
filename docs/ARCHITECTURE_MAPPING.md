# Architecture Mapping — original requirements → implementation

Status legend: **Implemented** (working, tested) · **Partial** (works with stated limits) · **Planned** (not built).
Requirement IDs refer to [ORIGINAL_REQUIREMENTS.md](ORIGINAL_REQUIREMENTS.md). Tests are in `tests/`.

| Original requirement | Proposed component | Implementation status | Evidence/test |
|---|---|---|---|
| R-01 Collect once, consume many | `sentinel/fabric.py` `EventFabric`; runtime wires Context, Detection, Storage as subscribers of one stream | Implemented | `test_fabric.py::test_multiple_consumers_receive_same_event`; `test_pipeline.py` |
| R-02/R-04 Efficiency hypothesis evaluated | `scripts/bench_fabric.py` | Partial — micro-benchmark only; no comparison vs independent pipelines yet | Benchmark output in TESTING.md |
| R-10 Layered architecture | `collectors/` → `normalize.py` → `fabric.py` → `context/` → `detection/`+`incidents.py`+`policy.py` → `api/`+`dashboard/` | Implemented | ARCHITECTURE.md |
| R-11 v0.1 end-to-end flow | `sentinel/runtime.py` `SentinelRuntime` | Implemented | `test_pipeline.py::test_plan_example_chain_becomes_one_incident`, `::test_live_lab_simulation` |
| R-12 Linux target | All collectors use Linux interfaces; runs on WSL2 Ubuntu 26.04 | Implemented | `@linux_only` tests pass on kernel 6.6 |
| R-13/R-15 Process collector | `collectors/process.py` (procfs polling, `(pid, starttime)` identity) | Partial — polling misses processes shorter than the poll interval | `test_collectors.py::test_process_collector_diff`, `::test_real_process_collector_sees_child`, `::test_process_collector_pid_reuse_is_new_process` |
| R-13/R-16 File collector | `collectors/file.py` (inotify via ctypes) | Partial — no PID/UID attribution (inotify limitation, A-5) | `test_collectors.py::test_real_file_collector` |
| R-13/R-17 Network collector | `collectors/network.py` (`/proc/net/*` + fd-inode → PID) | Partial — polling; only own-user processes attributable without root | `test_collectors.py::test_real_network_collector_attributes_own_socket`, `::test_parse_tcp_table_and_collector_diff` |
| R-13/R-18 USB/System collector | `collectors/usb.py` (sysfs polling) | Partial — unit-tested; **unavailable on stock WSL2** (A-6) | `test_collectors.py::test_usb_collector_diff`, `::test_usb_unavailable_reported_honestly` |
| R-14 eBPF where appropriate | — | Planned (BTF present on host; needs root + toolchain) | — |
| — Privilege telemetry (brief §5D) | `ProcessCollector` emits `priv.cred_change`, `priv.elevated_child`, `priv.setuid_exec` | Implemented (polling-based) | `test_collectors.py::test_privilege_observations` |
| R-19 Event Translation Layer | `sentinel/normalize.py` `Normalizer` | Implemented | `test_collectors.py` (translation asserted in real-host tests) |
| R-20 Event schema | `sentinel/schema.py` `SecurityEvent` (pydantic, frozen, tz-aware UTC) | Implemented | `test_schema.py` (9 tests incl. parametrized) |
| R-21 USEF pub/sub, routing, filtering, priority, buffering, multi-consumer | `EventFabric` (filters, stages, causal delivery, bounded priority buffer, quarantine) | Implemented | `test_fabric.py` (17 tests) |
| R-22 New modules without new collectors | `fabric.subscribe(...)`; `DetectionEngine(rules=...)` | Implemented | `test_pipeline.py::test_runtime_survives_failing_subscriber` (plugin-style subscriber) |
| R-23 Context Engine + Context Graph | `sentinel/context/engine.py`, `graph.py` | Implemented (Process, User, File, Network, USB Device; Services planned) | `test_context.py` (13 tests) |
| R-24 Relationships with evidence | Edges carry relation, event id, basis, confidence (`observed`/`inferred`/`temporal`) | Implemented — `Process → modifies → File` only when a PID is available | `test_context.py::test_unattributed_file_event_is_not_linked_to_any_process`, `::test_attributed_file_event_is_linked` |
| R-25 Chain → one contextual incident | `IncidentEngine` correlation by shared PID / observed lineage / same subject | Implemented | `test_pipeline.py::test_plan_example_chain_becomes_one_incident`; `test_incidents.py::test_correlation_by_lineage_and_shared_pid`, `::test_unrelated_process_gets_separate_incident` |
| R-26 Rule-based detection | `sentinel/detection/` (`Rule` interface, 7 rules) | Implemented | `test_detection.py` (21 tests) |
| R-27 USB + shell + network | `SEN-001 UsbShellNetworkRule` | Implemented (USB→shell link temporal unless removable-media path) | `test_detection.py::test_usb_shell_network_sequence`, `::test_usb_rule_requires_order_and_window` |
| R-28 Untrusted + sensitive file + privilege | `SEN-002 UntrustedPrivilegeSensitiveFileRule` | Implemented; live trigger needs a real privilege change (root) | `test_detection.py::test_untrusted_privilege_sensitive_file_chain`, `::test_file_before_privilege_change_is_not_temporally_linked` |
| R-29 Weights | `config.ScoringConfig.weights` (+ `mass_file_modification`, A-8) | Implemented | `test_scoring.py::test_original_plan_weights_and_bands` |
| R-30 Bands | `ThreatScorer.band_for` | Implemented | `test_scoring.py::test_original_plan_weights_and_bands` |
| R-31 Dynamic, chain-aware score | Rescored on every new detection; dedup, cap, decay, confidence | Partial — memory access & historical behaviour factors not implemented (A-4) | `test_scoring.py` (8 tests) |
| R-32 Incident record fields | `incidents.Incident` | Implemented | `test_incidents.py::test_incident_created_with_score_and_timeline` |
| R-33 Lifecycle | `IncidentStatus`, `ALLOWED_TRANSITIONS`, `IncidentEngine.transition` | Implemented — auto only Observed→Suspicious; Confirmed analyst-only | `test_incidents.py::test_lifecycle_transitions_validated`, `::test_auto_promotion_to_suspicious_but_never_confirmed` |
| R-34 ALLOW/LOG/ALERT/BLOCK | `sentinel/policy.py` `PolicyEngine` | Implemented | `test_policy.py` (8 tests) |
| R-35 Context-aware policies | Policy rules match band, rule ids (context-derived), process name | Partial — e.g. "web server runs admin utility" via SEN-003 + rule_ids; no per-device allow-list yet | `test_policy.py::test_rule_conditions_and_allow` |
| R-36 Small, local, policy-driven response | `sentinel/response.py` `Responder` (audit default; guarded SIGSTOP in enforce mode) | Implemented | `test_policy.py::test_block_is_audit_only_by_default`, `::test_enforce_mode_suspends_allowed_lab_process_and_marks_contained`, `::test_responder_guards` |
| R-37 SQLite storage | `sentinel/storage.py` (events, incidents, incident_events, detections, policy_decisions, runtime_state) | Implemented | `test_pipeline.py`, `test_api.py::test_transition_requires_token_and_validates` (persistence) |
| R-38 Plugin Manager | USEF subscription + `Rule` interface | Partial — no plugin discovery/loading or isolation boundary | — |
| R-39 Runtime lifecycle | `SentinelRuntime.start/run_once/stop`; state snapshot persisted | Partial — open incidents and policy state recovered after restart; Context Graph not persisted | `test_pipeline.py::test_live_lab_simulation`, `::test_runtime_recovers_incidents_from_storage` |
| R-40 Management layer | `sentinel/api/app.py` (FastAPI), `dashboard/` (React) | Implemented (local only; no cloud sync) | `test_api.py` (5 tests); live API + headless-Chrome check in TESTING.md |
| V-01..V-05 Long-term vision | — | Planned / out of scope | — |
