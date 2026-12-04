# Phase 5 development checkpoint

Phase 5 adds an opt-in evidence-aware policy, independent simulation authorization, durable audit outcomes and a dashboard response panel. Phase 3 and Phase 4 remain accepted in their original scopes. The owner-reported Phase 3 reference is `47020e0db92677eac4e42250c471d92d58ce6868`. The owner-reported Phase 4 reference is `47ca433e37c548c1ac01c0a39fdf0f4b0e4b194d`. The evaluated Phase 4 policy was independently sourced from the verified pre-change files, using their accepted corrective manifest.

## Dashboard demonstration

Start the synthetic replay in a WSL terminal with a fresh local database. It creates an explicitly modeled recommendation and serves a read-only API on loopback.

```bash
cd /mnt/d/skills/Sentinel
session=$(mktemp -d /tmp/sentinel-phase5-demo-XXXXXX)
"${SENTINEL_VENV:-$HOME/.venvs/sentinel}/bin/python" -B scripts/phase5/demo.py --out "$session/records" --serve
```

Alternatively, start the live audit profile from a verified checkout on Kali. Use one backend per session. These commands leave the mutation capabilities disabled for the demonstration.

```bash
env -u SENTINEL_API_TOKEN -u SENTINEL_RESPONSE_TOKEN \
  "${SENTINEL_VENV:-$HOME/.venvs/sentinel}/bin/python" -m sentinel --config config/phase5-lab.yaml run
```

Live telemetry may yield no qualifying incident, and some WSL configurations cannot use native CN_PROC.

In another terminal build from a Linux scratch copy and start Vite. The dev server proxies the existing API on port 8765.

```bash
cd /mnt/d/skills/Sentinel
ui=$(mktemp -d /tmp/sentinel-phase5-ui-XXXXXX)
cp -p dashboard/{package.json,package-lock.json,index.html,vite.config.js} "$ui/"
cp -r dashboard/src "$ui/"
cd "$ui"
npm ci
npm run dev -- --host 127.0.0.1
```

Open `http://127.0.0.1:5173/#/incidents`, select an incident, and read **Response review**. The panel shows the recommendation, restrictions, thresholds, supporting event IDs, approval requirements and any stored outcome. The modeled replay does not accept mutations. Authentication and simulation can be reproduced with the focused automated API tests. The dashboard has no new execution control.

## Evidence and next boundary

The complete WSL2 regression collected 905 tests and finished with 904 passed, zero failed and one expected native CN_PROC namespace skip in 173.34 seconds. The single warning is the existing Starlette TestClient httpx deprecation. The final focused suite passed 105 tests. Four dashboard render tests and the production build passed. The mock simulation evidence remains distinct from the Kali audit smoke, which independently passed all 11 gates for the tested candidate.

The [evaluation report](PHASE5_POLICY_EVALUATION_REPORT.md) gives the held-out comparison, costs and limitations. The [final acceptance report](PHASE5_FINAL_ACCEPTANCE_REPORT.md) and [evidence package](../benchmark-results/phase5-final-acceptance-20261203/README.md) capture native readback, source lineage and ownership. The [native runbook](PHASE5_NATIVE_INTEGRATION_RUNBOOK.md) documents the completed owner procedure.

Phase 6 planning may start from the accepted scope. Further enforcement requires separate authorization, stronger identity attribution, a reviewed target-binding and recovery model, per-operator identity and durable audit provenance, independent outcome verification, and representative benign workload evidence. The simulation and native audit results establish no authority for real responses.
