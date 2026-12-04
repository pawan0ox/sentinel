# Phase 6 dashboard and deployment architecture

## Pre-change audit and baseline

The Phase 5 console already served React from FastAPI and offered overview, events, incidents, contextual evidence, policy history and response summaries. SQLite stored normalized events, incidents, decisions and simulated workflows. Its bounded event lookup returned a newest-only list. Its read endpoints were open to local clients, and incident review accepted an actor name supplied by any holder of the shared mutation key. The browser stored that key in session storage. The old run command printed the listening address before checking whether the server could bind. These are the Phase 6 targets. The accepted runtime, collectors, policy, detection and storage paths remain the basis of the new interface.

Use the verified Phase 6 pre-change snapshot from the owner to rebuild and measure the original dashboard. The starting source belongs to the owner-reported Phase 5 release `c8b7a645de62ccdb1d440fbc972b382c0c91a578`. The pre-change inventory and Phase 5 acceptance manifest establish file provenance independently of source-control operations.

## Acceptance protocol

- Preserve existing default and contextual behaviour and all approved source and evidence. Require a clean full WSL regression except the expected native-only skip. Native integration remains a separate owner gate.
- Start a clean isolated local deployment. Require a loopback-only listener, a current operator directory, safe audit configuration, a usable frontend build, startup failure on occupied port or unsafe storage, and persistent records after graceful shutdown and restart.
- Verify viewer, analyst and independent simulation capability boundaries, invalid and revoked credentials, cross-origin/host rejection, bounded requests, and redacted managed telemetry. No endpoint may add real containment. A test-approved simulation must remain an audit workflow.
- Drive the actual browser through overview, events, incident evidence, exact process investigation, policy, health and configuration. Verify loading, empty, stale, error and denied states, keyboard navigation and a narrow viewport. Record screenshots from synthetic data.
- Refuse PID-only historical joins. Limit event pages to 100 rows and graph views to 40 nodes and 80 evidence-bearing edges. Use recorded counters only, label missing metrics and distinguish the synthetic fixture from live activity.
- Compare baseline and candidate build output and local event-query timing at fixed workload sizes. Report repeated timings, payload size and their limitations. Monitor isolated startup, polling and shutdown. A quantitative throughput target was not set for this local research interface.
