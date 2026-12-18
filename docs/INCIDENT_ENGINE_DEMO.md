# Incident-engine demonstration (audit-only)

This profile and script verify the complete local path:

Synthetic ingress -> USEF -> Context -> BehaviourDetector (SEN-105) -> IncidentEngine -> SQLite -> dashboard API.

The test is deliberately **synthetic**. It sends two events marked by the server with
`metadata.synthetic=true` and a run-specific provenance record. It does not open a
network connection, execute a shell, modify sensitive files, or represent a live attack.
Use the normal runtime profile for real telemetry.

## Start

In Ubuntu, from the repository root:

```bash
source .venv/bin/activate
python -m sentinel --config config/phase6-incident-demo.yaml run
```

In a second Ubuntu terminal:

```bash
cd ~/sentinel/dashboard
npm run dev -- --host 127.0.0.1
```

Open http://127.0.0.1:5173.

## Create and verify one incident

In a third terminal:

```bash
cd ~/sentinel
source .venv/bin/activate
python scripts/create_incident_demo.py
```

The script checks that the runtime is attached and in audit mode, reads the
current process-identity continuity generation from the API, submits an explicitly
marked SEN-105 test chain through the same-user Unix socket, then polls the API
until the incident is persisted.

Expected result: a new incident titled **Writable shell followed by attributed
outbound activity**, with rule ID SEN-105 and a synthetic provenance marker.

## Verify independently

```bash
curl -s http://127.0.0.1:8765/api/incidents | python -m json.tool
curl -s http://127.0.0.1:8765/api/status | python -m json.tool
```

Policy remains `audit`. No containment action is performed. The demo profile
uses the same SQLite database as `phase6-local.yaml`, so the incident appears
in the existing dashboard. Do not run the demo script against an unrelated
runtime profile.
