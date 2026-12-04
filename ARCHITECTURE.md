# Sentinel v0.1 Architecture

The [Phase 4 detection architecture](docs/PHASE4_DETECTION_ARCHITECTURE.md) extends this baseline with
an opt-in receipt index, bounded graph profile and identity-aware behavioural hypotheses.

The [Phase 5 policy architecture](docs/PHASE5_POLICY_ARCHITECTURE.md) consumes retained contextual
evidence. Its separate local authorization path records a simulated response in SQLite. No new host
enforcement path is attached to the contextual policy.

The [Phase 6 operator workspace](docs/PHASE6_DASHBOARD_ARCHITECTURE.md) adds a bounded presentation
layer over existing evidence. The [managed API](docs/PHASE6_API_SECURITY_MODEL.md) binds reviews and
simulation workflow records to authenticated local operators.

Traceability to the original documents is in [docs/ARCHITECTURE_MAPPING.md](docs/ARCHITECTURE_MAPPING.md).

## 1. Pipeline

```
          ┌──────────── Sentinel Runtime (runtime.py) ─────────────────────────────────────────────┐
Linux ──► │ Collectors ─► Normalizer ─► USEF ─┬─[10, causal]─► Context Engine ─► Context Graph      │
procfs    │ (observe)     (translate)  (fabric)├─[20, causal]─► Detection Engine ─► Detection       │
inotify   │                                     └─[19, causal]─► Storage (SQLite)        │          │
sysfs     │                                                    Incident Engine ◄────────┘          │
          │                                                     (ThreatScorer)                      │
          │                                                         │ created/updated               │
          │                                                    Policy Engine ─► Responder           │
          └─────────────────────────────────────────────────────────────────────────────────────────┘
                    FastAPI (api/app.py) ◄── SQLite + live runtime ──► React dashboard
```

The runtime loop (default every 0.5 s) does the following on each pass: poll every collector, translate the
observations, publish them to USEF, dispatch, and flush storage. It runs the lifecycle described in the concept
document: initialization → collector registration → collection → normalization → context → detection → policy →
response → state preservation → graceful shutdown. Stage 19 admits SQLite events before detection can link them.
Detection depends on successful Context handling for its event. See the [Phase 3D.7 contract](docs/PHASE3D7_DOWNSTREAM_RELIABILITY.md)
for managed claims, partial fan-out, SQLite transaction boundaries and shutdown.

## 2. Layers and contracts

### Collectors (`sentinel/collectors/`)
Collectors only *observe*. They emit Linux-specific `RawObservation(kind, data)` objects and keep a
`CollectorHealth` record (running / degraded / unavailable / stopped, with counters and warnings).

| Collector | Interface | Observation kinds | Key limitation |
|-----------|-----------|-------------------|----------------|
| Process | `/proc/<pid>/{stat,status,cmdline,exe}` snapshot diff, identity `(pid, starttime)` | `proc.baseline`, `proc.exec`, `proc.exit`, `priv.cred_change`, `priv.elevated_child`, `priv.setuid_exec` | Polling misses processes that start and exit between polls |
| Process events (Phase 3C, **disabled by default**) | Linux proc connector (CN_PROC netlink), listener thread + bounded queue, immediate `/proc` enrichment, identity `(pid, starttime)` | `proc.exec`, `proc.exit` (same kinds/keys; metadata adds `source`, `enrichment`, `identity`, `exit_code`, `exit_signal`) | Requires the namespace self-test to pass (fails in WSL2/containers → UNAVAILABLE, polling continues); metadata of processes that vanish before enrichment is reported as unavailable |
| File | inotify (ctypes, non-blocking), recursive watches, re-arm on replace | `fs.event` (created/modified/deleted/renamed/attrib/opened) | No PID/UID in inotify |
| Network | `/proc/net/tcp{,6}`, `udp{,6}`, socket inode → `/proc/<pid>/fd` | `sock.connect`, `sock.listen` (direction, remote scope) | Polling; only processes the current user can inspect are attributable |
| USB/System | `/sys/bus/usb/devices` diff | `usb.present`, `usb.add`, `usb.remove` | Absent on stock WSL2 |

**Process sources together (Phase 3C).** When `collectors.process_events.enabled` is true, `build_collectors`
creates one `ProcessIdentityRegistry` and injects it into `ProcessEventCollector` (registered first) and the polling
`ProcessCollector`. Each collector claims a lifecycle fact (`create` / `exec` / `exit` keyed by `(pid, starttime)`)
before emitting it, so a process seen by both is published once; the poller continues to reconcile running
processes every cycle (and after event loss) and remains the only source of `priv.*` observations. See
[docs/PHASE3C_PROCESS_EVENTS_IMPLEMENTATION.md](docs/PHASE3C_PROCESS_EVENTS_IMPLEMENTATION.md).

### Event Translation Layer (`normalize.py`)
This layer is pure. It maps observation kinds to `SecurityEvent` and never judges whether something is malicious.
Observations it cannot translate are counted (`failed`, `unknown`) and dropped rather than guessed.
Baseline observations (things that already existed when Sentinel started) become `process.observed` or
`device.usb.observed`, so rules that trigger on creation do not fire for them.

### Event schema (`schema.py`)
`event_id, timestamp (tz-aware UTC), event_type, pid, ppid, uid, process_name, source, target, metadata, priority`.
The model is immutable and rejects extra fields. Each event has a category (process / file / network / privilege / device),
derived from its type.

### Unified Security Event Fabric (`fabric.py`)
- **Publish/subscribe with multiple consumers.** Each subscription has a filter (event types, categories, minimum
  priority, predicate) and a **stage**.
- **Buffering.** There is one FIFO queue per priority level, bounded in total by `max_buffer`. When the buffer is
  full, the newest event of the lowest priority is evicted in O(1), or the incoming event is shed if it ranks lowest.
  Every drop is counted, and drop warnings are rate-limited to one every 5 s. Invariant:
  `published == dispatched + dropped + pending`.
- **Batch/stage dispatch.** Each round takes the **oldest** buffered events (in publish order) as a batch and
  delivers it stage by stage. Every stage-10 consumer sees the whole batch before any stage-20 consumer sees any of it.
- **What priority means.**
  1. *Load shedding*: higher priorities survive overload.
  2. *Intra-batch order*: non-causal consumers receive each batch highest-priority first.

  Priority does **not** reorder batches.
- **Causal consumers** (`causal=True`, used by the Context Engine) receive strict publish order.
  *Design history:* in v0.1-initial, batches were selected by priority. Within a batch this was fixed by causal
  delivery. The 2026-11-03 audit then found that with a backlog larger than `batch_size`, a later HIGH event still
  overtook earlier causes *across* batches, and that eviction did a full heapify on every publish (about 1.3k
  events/s when full). Both are fixed. Regression tests: `test_causal_order_holds_across_batch_boundaries` and
  `test_overflow_eviction_is_constant_time`.
- **Error isolation.** When one consumer raises an exception, the error is counted and logged and the other consumers
  still receive the event. A consumer that fails `quarantine_after` times in a row is disabled.

### Shared Security Context Engine (`context/`)
`ContextGraph` nodes: `process`, `user`, `file`, `network`, `usb_device`. Every edge records its relation, timestamp,
source event and a **confidence basis**:

| Basis | Meaning | Weight |
|-------|---------|--------|
| `observed` | Stated directly by kernel data (ppid, real UID, socket inode in the process's fd table) | 1.0 |
| `inferred` | Derived deterministically from observed facts (multi-hop ancestry, removable-media path) | 0.8 |
| `temporal` | Only time order links them; always labelled | 0.3 |

Relations: `owns` (user→process), `spawned`, `escalated_to` (process→user), `connected_to`, `listens_on`, and the
file operations (`modified`, `created`, …). File operations are recorded **only when the event carries a PID**.

The engine also handles placeholders and PID reuse. A parent seen first through a child's ppid gets a placeholder
node, which is re-keyed once the parent's real event arrives. A reused PID gets a new node identity. Exited
processes are pruned after a retention period, and a node cap applies.

Queries: `ancestry`, `descendants`, `correlate_processes` (returns `Correlation{related, confidence, basis, path}`),
`recent` (time-windowed event history), `events_for_lineage` and `process_context` (a subgraph for the UI; user hub
nodes are not expanded).

### Detection Engine (`detection/`)
`Rule.evaluate(event, ctx) -> [Detection]`. A detection carries its ordered evidence `event_ids`, the indicators it
supports (each mapped to its events), and **evidence links**, each with a confidence. Detection confidence is the
mean weight of its links. The engine handles duplicates: within the cooldown, the same `(rule, dedup_key)` is
suppressed unless it brings new evidence events, in which case it is forwarded as an update.

| Rule | Logic | Severity | Origin |
|------|-------|----------|--------|
| SEN-001 | USB connected → shell/interpreter starts after it (within window) → that shell or a descendant opens an outbound socket | high | RC example rule 1 |
| SEN-002 | Process from an untrusted location (or its descendant) changes privilege → sensitive file event afterwards | critical | RC example rule 2 |
| SEN-003 | Service process (nginx, mysqld, …) has a shell / interpreter / network tool / admin utility among its descendants | high | CD policy example |
| SEN-004 | ≥ N distinct files changed under one watch root within T seconds | high | CD "ransomware-like" |
| SEN-005 | Shell / interpreter / network tool with an outbound connection to a public address | medium | reverse-shell indicator |
| SEN-006 | Execution from `/tmp`, `/var/tmp`, `/dev/shm`, `/run/user`, `~/Downloads`, or of a deleted binary | low | supports SEN-002 |
| SEN-007 | Process not on the expected-privileged list gains euid 0 | high | privilege threats |

### Threat scoring (`scoring.py`)
```
points(indicator) = weight × (1 + repeat_increment × min(distinct_events − 1, max_repeats))
                           × (floor + (1 − floor) × best_confidence)      # confidence_weighted, floor = 0.5
                           × 0.5^(age / half_life)                         # optional decay
total = min(cap, Σ points)      bands: 0 Normal · 25 Suspicious · 50 High Risk · 75 Critical
```
Each indicator counts once per incident. `repeat_increment` defaults to 0, so repeated events never stack linearly.
Every contribution lists its supporting event IDs and detection IDs. Applied to the plan's own examples with the
default weights, SEN-001 scores about 35 (Suspicious) and SEN-002 about 57 (High Risk), which matches the bands
stated in the plan.

### Incident Engine (`incidents.py`)
A new detection joins an open incident only when there is evidence for the link:

1. **shared PID**, or
2. **observed process lineage** between the two anchor processes (taken from the Context Graph), or
3. for unattributed detections, the **same rule and subject** (e.g. the same watch root).

An incident also has to have been active within `inactivity_close_seconds`. The reason for every merge is written
to the timeline.

Lifecycle and allowed transitions:

```
observed ─► suspicious ─► confirmed ─► contained ─► resolved
   │            ├──────────────────────►┘    ▲
   └────────────┴──────────────► resolved    │ (any open state → resolved, with reason)
```
- The system makes exactly one automatic transition: **observed → suspicious**, when the score reaches the
  Suspicious band.
- **confirmed** can be set only by a named analyst, with a reason. It is never set because of a score.
- **contained** can be set by an analyst, or automatically, but only after a containment action has actually run.

### Policy Engine & Response (`policy.py`, `response.py`)
Rules are evaluated in order and the first match wins. A rule can match on minimum band, rule IDs and process
names, and there is a default action. A new decision is recorded only when the selected action for an incident
changes. Every decision is stored, including ALLOW.

BLOCK in **audit** mode (the default) records "would SIGSTOP pid N". In **enforce** mode it sends SIGSTOP, which is
reversible, and only after these guards pass:
- the target is not PID 1, not a protected PID, and not Sentinel or one of its ancestors;
- it is not a root process (configurable);
- its name is on the allow-list, when one is set;
- the PID still has the expected name.

### Storage (`storage.py`)
SQLite (WAL) on the Linux filesystem by default (`~/.local/share/sentinel/`). Tables: `events`, `incidents`,
`incident_events`, `detections`, `policy_decisions`, `runtime_state`. Event writes are batched. Baseline events are
not stored by default. Pruning keeps events that are linked to incidents.

### API and dashboard
FastAPI exposes `/api/health`, `status`, `collectors`, `events`, `incidents`, `incidents/{id}`,
`incidents/{id}/transition` (POST, token-gated), `decisions`, `rules` and `context/process/{pid}`. The React
dashboard has five views: overview (collector health, fabric statistics), incidents, incident detail (score
breakdown, detections with confidence-labelled evidence, timeline, context-graph edges, lifecycle form), events,
and policy history with the rules list.

## 3. Deviations from the original documents (and why)

| Decision | Reason |
|----------|--------|
| Polling collectors instead of eBPF | The brief requires a working baseline before eBPF. WSL2 without root cannot load eBPF programs. |
| File events not attributed to processes | inotify provides no PID. Fabricating the link would undermine the Context Engine's credibility. |
| Added the `mass_file_modification` indicator (weight 20) | The concept document cites ransomware-like behaviour, but the weight list has no indicator for it. |
| Confidence-weighted scoring (floor 0.5) | Temporal evidence should not score the same as observed evidence. The floor keeps the plan's example bands intact. |
| BLOCK = suspend (SIGSTOP) | Blocking before execution needs an LSM. SIGSTOP is the least destructive reversible action. |
| Separate `ThreatScorer` used by the Incident Engine | Keeps scoring independently testable. The concept document places scoring "in" the Incident Engine. |
| Batch/stage dispatch with causal consumers | Required for correct context, as explained in the USEF section above. |
