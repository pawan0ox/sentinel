# Phase 6 operator guide

The sidebar provides Overview, Live events, Incidents, Process investigation, Policy & response, Runtime health and Configuration. Persistent event totals have a different lifetime from live rate samples. The rate is unavailable until the running instance supplies two consistent samples. The status panels preserve unavailable counters, zero observations, degraded sources and stale snapshots as distinct states.

Select an incident to inspect its policy reason, evidence confidence, risk band, rule severity, retained receipts, review actors and simulation state. An exact process link contains both PID and starttime. The context panel shows recorded one-hop edges with direction, evidence IDs and observed, inferred or temporal labels. The operator projection bounds graphs to 40 nodes and 80 edges and renders up to 12 adjacent edges. Observed relationships and receipt order describe what was captured. They do not establish causation. Exact graph information is unavailable after restart until the context has retained it again. Historical process lookup uses persisted receipts for that same identity.

The Live events query supports event type, collector, exact PID/starttime and an inclusive UTC range derived from the browser's local time inputs. Pages contain 50 rows by default, newest first, using timestamp and event ID as a cursor. The first page refreshes while open. Later pages keep their cursor so newly arriving events do not shift them. The window is a live query rather than a frozen database snapshot. File, socket and USB evidence can be missing or conditional; the interface permits investigation without inferring exact actor identity from a PID alone.

## Synthetic demonstration

```bash
sentinel_python="$HOME/.venvs/sentinel-local/bin/python"
demo_state=$(mktemp -d /tmp/sentinel-demo-XXXXXX)
"$sentinel_python" -m sentinel.local --data-dir "$demo_state" create demo-viewer viewer
"$sentinel_python" -m sentinel.local --data-dir "$demo_state" serve --synthetic --port 8765
```

Sign in at `http://127.0.0.1:8765/`. Open Incidents to inspect two modeled episodes processed by the accepted detector. One shows an authorization denial for an unconfirmed incident and one shows a persisted simulated outcome. The top bar says **Synthetic demo**. Collector status is unavailable by design. The synthetic view is read-only, with no real collector or operating-system executor involved. Use a fresh directory for another replay.

## Live audit demonstration

```bash
sentinel_python="$HOME/.venvs/sentinel-local/bin/python"
state_dir="$HOME/.local/share/sentinel-local"
# Run this once when creating the local deployment.
"$sentinel_python" -m sentinel.local --data-dir "$state_dir" create audit-viewer viewer
"$sentinel_python" -m sentinel.local --data-dir "$state_dir" serve --port 8765
```

In a second terminal, run `/bin/sleep 2`. Inspect Live events and Runtime health. Polling can miss short lifetimes, and a normal sleep command need not generate an incident. Whether USB and network observations appear depends on the environment and actual activity. Use a native Linux browser for the native integration gate. WSL may report a connector namespace mismatch and use polling.
