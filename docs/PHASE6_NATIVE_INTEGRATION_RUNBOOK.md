# Phase 6 native owner integration

Run one ordinary-user local audit session on Kali. The complete Phase 3 matrix and the earlier Phase 4 and 5 campaigns remain historical. Phase 6 changes the operator API, presentation and managed launcher. The native gate checks their interaction with the already accepted collector and storage paths. Use the controlled WSL tests for role separation and simulated execution. The native smoke exercises no simulation or containment request.

## Verify, transfer, build

From WSL, verify the manifest and its checksum seal before transfer. The candidate manifest includes the frontend source and lockfile, the Python requirements and the bounded local launcher. The previous phases' manifest files remain historical.

```bash
cd /mnt/d/skills/Sentinel
sha256sum -c benchmark-results/phase6-local-20261203/CANDIDATE_SHA256SUMS
sha256sum -c scripts/native_validation/phase6_local_candidate_20261203.sha256
```

From Kali, use this block to copy the approved source to a fresh local directory and record provenance. Keep all generated credentials and SQLite files in private local custody.

```bash
set -euo pipefail
umask 077
test "$(id -u)" -gt 0
shared=/media/sf_Sentinel
manifest=scripts/native_validation/phase6_local_candidate_20261203.sha256
seal=benchmark-results/phase6-local-20261203/CANDIDATE_SHA256SUMS
session=$(mktemp -d "$HOME/sentinel-phase6-XXXXXX")
mkdir "$session/source" "$session/evidence"
(
  cd "$shared"
  sha256sum -c "$seal"
  sha256sum -c "$manifest"
) > "$session/evidence/source-before.log"
(
  cd "$shared"
  awk '{print $2}' "$manifest"
  printf '%s\n' "$manifest" "$seal"
) > "$session/evidence/transfer-files.txt"
rsync -a --files-from="$session/evidence/transfer-files.txt" "$shared/" "$session/source/"
cd "$session/source"
sha256sum -c "$seal" > "$session/evidence/destination-manifest.log"
sha256sum -c "$manifest" > "$session/evidence/destination-before.log"
{ uname -sr; id -u; python3 --version; node --version; findmnt -T "$session" -n -o FSTYPE; } > "$session/evidence/environment.log"
SENTINEL_VENV="$session/env" bash scripts/phase6/install.sh > "$session/evidence/install.log" 2>&1
printf 'Session directory %s\n' "$session"
"$session/env/bin/python" -m sentinel.local --data-dir "$session/state" create native-viewer viewer
"$session/env/bin/python" -m sentinel.local --data-dir "$session/state" serve --port 8765
```

The viewer credential is printed once during creation. Do not pipe that command into the evidence log or include the sign-in page in screenshots. Open `http://127.0.0.1:8765/` in the Kali browser. Verify authenticated sign-in and review Overview, Live events, and Runtime health. In a second terminal run `/bin/sleep 2`. Look for its process receipt where available and verify the native connector namespace check and current health. Do not generate an alert just for the dashboard. The native camera, browser or screenshots may display other local activity. Review raw results privately.

## Inspect and stop

In the second terminal, use the printed session directory as `session` and run this minimal API check from the same host. The bearer value is read without echo and never appears in a URL, shell argument or JSON result.

```bash
cd "$session/source"
"$session/env/bin/python" - <<'PY'
from getpass import getpass
import json
from urllib.error import HTTPError
from urllib.request import Request, urlopen

base = "http://127.0.0.1:8765/api"
try:
    urlopen(base + "/status", timeout=5)
    raise SystemExit("Unauthenticated read was accepted")
except HTTPError as response:
    if response.code != 401:
        raise
token = getpass("Native viewer credential: ")
with urlopen(Request(base + "/status", headers={"Authorization": "Bearer " + token}), timeout=5) as response:
    state = json.load(response)
connector = next(c for c in state["collectors"] if c["name"] == "process_events")
result = {"loopback_read_guard": True, "runtime": state["running"], "policy": state["policy"]["mode"],
          "native_namespace": connector.get("diagnostics", {}).get("namespace_compatible"),
          "connector_observations": connector["observations"], "stored_events": state["storage"]["events"]}
print(json.dumps(result, indent=2))
assert result["runtime"] and result["policy"] == "audit" and result["native_namespace"] is True
assert result["connector_observations"] > 0 and result["stored_events"] > 0
PY
```

Stop the foreground server with Ctrl+C. From `"$session/source"` verify that the manifest still matches. Use a read-only SQLite connection against the now-stopped database to check persisted telemetry, an empty response workflow table, and clean shutdown.

```bash
sha256sum -c scripts/native_validation/phase6_local_candidate_20261203.sha256 > "$session/evidence/destination-after.log"
"$session/env/bin/python" - "$session/state/sentinel.db" <<'PY' > "$session/evidence/shutdown.json"
import json
from pathlib import Path
import sqlite3
import sys

with sqlite3.connect(Path(sys.argv[1]).as_uri() + "?mode=ro", uri=True) as db:
    assert db.execute("PRAGMA quick_check").fetchone()[0] == "ok"
    state = json.loads(db.execute("SELECT value FROM runtime_state WHERE key = 'status'").fetchone()[0])
    workflows = db.execute("SELECT count(*) FROM response_workflows").fetchone()[0]
    host_actions = db.execute("SELECT count(*) FROM policy_decisions WHERE action = 'BLOCK' AND executed = 1").fetchone()[0]
    events = db.execute("SELECT count(*) FROM events").fetchone()[0]
    shutdown = state["shutdown"]
    assert events > 0 and workflows == host_actions == 0 and shutdown["state"] == "complete"
    assert all(shutdown[name] == 0 for name in ["collector_pending", "fabric_pending", "storage_pending"])
    print(json.dumps({"events": events, "simulation_workflows": workflows, "recorded_host_actions": host_actions,
                      "shutdown": shutdown["state"]}, indent=2))
PY
(cd "$session/evidence" && sha256sum ./*.log shutdown.json > SHA256SUMS && sha256sum -c SHA256SUMS)
```

Keep a concise record of the browser and authenticated API checks, or report an unavailable native browser explicitly. Export only the reviewed, checksummed evidence to the owner-approved evidence share under a fresh session name. Keep credentials, local database and raw process observations out of the export. Native fallback, authentication failure, missing persistence or an incomplete shutdown is a failed or incomplete gate. Preserve that result. Native acceptance follows review of the exact manifest, environment, audit results and evidence custody.
