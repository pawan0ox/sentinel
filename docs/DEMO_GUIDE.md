# Demonstration Guide (5–7 minutes)

Verified on 2026-11-03 (readiness audit) on Windows 11 + WSL2 Ubuntu 26.04. Every command below was executed during
that audit. All activity is harmless and local: `/tmp/sentinel-lab`, localhost sockets, and a copy of `/bin/sh`
named `nginx`. Enforcement stays in **audit** mode.

## Before the audience arrives (once)

```powershell
cd D:\skills\Sentinel\dashboard; npm run build; cd ..
# fresh lab database, so only today's incidents appear
wsl -d Ubuntu -- bash -lc "rm -f ~/.local/share/sentinel/lab.db*"
# sanity check: expect "110 passed"
wsl -d Ubuntu --cd /mnt/d/skills/Sentinel -- bash scripts/wsl-test.sh -q
```

## Terminal layout
- **Terminal A**: runtime. **Terminal B**: commands. **Browser**: http://127.0.0.1:8765/

| # | Time | Do | Exact command / location | Expected | Say |
|---|------|----|--------------------------|----------|-----|
| 1 | 0:00 | Start Sentinel | **A:** `wsl -d Ubuntu --cd /mnt/d/skills/Sentinel -- bash -lc "SENTINEL_API_TOKEN=demo-token ~/.venvs/sentinel/bin/python -m sentinel --config config/lab.yaml run"` | `Sentinel API/dashboard: http://127.0.0.1:8765/`; collectors process/file/network **running**, usb **unavailable** | Runtime lifecycle: init → collector registration → collection. USB is honestly *unavailable*: WSL2 has no USB bus. |
| 2 | 0:45 | Architecture | Browser → **Overview** | Collector health table; USEF card with subscribers `context-engine` (stage 10), `detection-engine` (20), `storage` (30) | Collect once, consume many. One stream, three consumers, in ordered stages. The Context Engine receives events in causal (publish) order. |
| 3 | 1:30 | Collection and normalization | Browser → **Events**; optionally **B:** `curl http://127.0.0.1:8765/api/events?limit=1` | Rows with type, process, UID, target. File rows show **unattributed** | Linux-specific procfs/inotify/sysfs data → one `SecurityEvent` schema. inotify gives no PID, so we don't invent one. |
| 4 | 2:15 | Trigger the lab | **B:** `wsl -d Ubuntu --cd /mnt/d/skills/Sentinel -- bash -lc "~/.venvs/sentinel/bin/python -m sentinel simulate"` | 4 lines: `service_shell`, `interpreter_callback`, `mass_modification`, `sensitive_write`. Terminal A logs one `ALERT … [suspicious 35.0]` | All real kernel activity, harmless and local. |
| 5 | 2:45 | Incidents | Browser → **Incidents** | 3 incidents: SEN-005 **35.0 Suspicious**; SEN-003 + SEN-006 **20.0 Normal**; SEN-004 **16.5 Normal** | Scores are experimental weights, not probabilities. Mass-modification is low *because* the actor is unknown (temporal evidence, factor 0.65). |
| 6 | 3:15 | Context + confidence | Click **"Service process spawned a shell…"** | Evidence links labelled **observed** (`/proc/<pid>/exe`, ancestry `nginx(…) -> sh(…)`); correlation reason "shares process(es)"; context-graph edge table with `spawned`, `owns` | Every relationship states its basis: observed / inferred / temporal. Incidents merge only on process identity or observed lineage, never on time alone. |
| 7 | 4:00 | Score and policy | Same page: **Threat score** + **Policy decisions**; then **Policy** tab | Indicator `suspicious_process` counted **once** (2 events); decisions LOG / ALERT, mode **audit** | Duplicate evidence doesn't inflate the score. BLOCK exists but runs only in explicit enforce mode, with pidfd identity checks. |
| 8 | 4:30 | Analyst lifecycle | Lifecycle form: target `suspicious`, analyst `analyst1`, reason, token `demo-token` → **Apply** | "Moved to suspicious"; history row by analyst1 | The system only auto-promotes observed → suspicious. *Confirmed* always needs a named analyst and a reason. A critical score alone never confirms. |
| 9 | 5:15 | Persistence (optional) | Ctrl+C in A, then rerun the step-1 command; refresh the browser | Same incidents, same statuses; `curl http://127.0.0.1:8765/api/status` shows `"recovered_incidents": 3` | SQLite persistence + restart recovery of open incidents and policy state. |
| 10 | 6:00 | What WSL2 can't show live | **B:** `wsl -d Ubuntu --cd /mnt/d/skills/Sentinel -- bash scripts/wsl-test.sh -v tests/test_pipeline.py::test_plan_example_chain_becomes_one_incident tests/test_detection.py::test_usb_shell_network_sequence tests/test_detection.py::test_untrusted_privilege_sensitive_file_chain tests/test_detection.py::test_privilege_drop_does_not_trigger_untrusted_privilege_rule` | `4 passed` | USB→shell→network (rule 1) and untrusted→privilege→sensitive file (rule 2) are demonstrated by **replay tests**: no USB bus, and no root on WSL2. The full plan chain yields **one** incident with all five indicators. |

## Things to say if asked
- **Blind spots (measured):** 0 of 40 sub-millisecond processes and 0 of 10 brief connections were seen. Polling
  misses short-lived activity; eBPF is the planned fix.
- **Performance:** the bus handles about 1M events/s with no-op consumers, but the **full pipeline is about 20k
  events/s**. Quote the latter.
- **"python" network events every few seconds** in the event viewer are Sentinel observing its own dashboard API
  (inbound on :8765). Harmless.
- **Not a product:** a research prototype for the USEF and shared-context architecture. Detection is heuristic.

## If something goes wrong
| Symptom | Fix |
|---------|-----|
| Browser shows "connecting…" | Terminal A not running, or port 8765 already in use by an old run: `wsl -d Ubuntu -- bash -lc "pkill -f '[p]ython -m sentinel'"` (the brackets stop pkill from matching its own command line) |
| Old incidents are shown | Stop A, run `rm -f ~/.local/share/sentinel/lab.db*` in WSL, restart A |
| Apply → "mutations disabled" | Terminal A was started without `SENTINEL_API_TOKEN=demo-token` |
| Apply → 422 | The chosen transition is not allowed from the current status (expected behaviour) |
| No SEN-005 | Use `config/lab.yaml` (it treats loopback as external, lab only) |
