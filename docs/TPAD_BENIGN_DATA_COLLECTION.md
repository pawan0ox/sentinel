# TPAD labelled behavioural collection

## Purpose

`sentinel.tpad.dataset.benign_activity` is a standalone Linux workload
generator. Real OS activity is still observed by Sentinel's process, inotify,
and procfs network collectors. When `--synthetic-socket` is supplied, the
generator also sends explicitly marked `SecurityEvent` envelopes over a
same-user Unix-domain socket. Sentinel validates these against the canonical
event schema, overwrites the source as `synthetic_ingress`, stamps synthetic
provenance, and publishes them through the live USEF. Context, Detection,
Incidents, Policy, TPAD, and the dataset recorder then process them through
their ordinary subscriptions. The generator never writes directly to a graph
or policy component.

The generator supports four **scenario labels**: acceptable, low suspicion,
medium suspicion, and high suspicion. These labels describe the designed
scenario, not a ground-truth verdict that an operation is malicious.

## Training and evaluation separation

- `acceptable` is assigned to the `benign_candidate_pending_review` partition.
  It is a candidate for benign baseline training only after human review.
- `low_suspicion`, `medium_suspicion`, and `high_suspicion` are assigned to
  `evaluation_only`. They must not be included in TPAD's benign training set.
- Every label manifest starts with `review_status: unreviewed` and
  `training_eligible: false`. The generator never approves data for training.
- TPAD learns normal behaviour from reviewed acceptable data. Suspicious
  labelled sessions evaluate anomaly detection and can later support a
  separately trained risk classifier. Do not treat TPAD anomaly scores as
  calibrated four-class probabilities.

The generator writes `collection-label.json` into the active Sentinel session
when `--sentinel-dataset-dir` is supplied. The recorder copies this sidecar
into the final Sentinel `manifest.json` as the `collection` object. This
metadata-linking option does **not** require synthetic ingress; it associates
the scenario label with the session without injecting synthetic events. Raw
`events.jsonl` rows remain unchanged. The generator also writes a JSONL action
log and its own manifest under `~/sentinel-data/tpad-generator-logs`.

## Safety and scope

- Uses only Python's standard library; no root privileges are required.
- All generated filesystem writes, reads, renames, and deletes are limited to
  uniquely named files owned by the generator in
  `~/sentinel-tpad-lab/benign-generator`.
- The generator never reads real SSH keys, credentials, browser profiles, or
  user documents. "Sensitive file access" scenarios use synthetic decoy files
  created inside the lab workspace.
- The persistence scenario creates an inert, clearly marked text artifact in
  the workspace. It does not install a service, create a startup entry, or
  modify system configuration.
- Process scenarios launch only Python children that sleep and exit normally.
- Network scenarios use loopback TCP on `127.0.0.1`; no scanning or external
  targets are used by suspicious profiles.
- Optional HTTPS `HEAD /` to `example.com` is available only for acceptable
  profiles and is disabled by default.
- The generator logs each scenario start, completion/failure, category, seed,
  scenario ID, and individual action. Ctrl+C/SIGTERM requests a controlled
  stop; owned files are cleaned up in a `finally` block.

Collector-observed file events still have no PID attribution when sourced
from inotify, and collector-observed network attribution can remain unresolved.
The synthetic ingress path is deliberately separate: its marked events carry
the generator process identity so graph relationships can be tested. Never
combine synthetic attribution with claims about collector attribution.

Synthetic ingress is disabled by default. Enable it only in a dedicated lab
configuration, and keep policy enforcement in audit mode. Configuration
validation rejects synthetic ingress when enforcement is set to `enforce`:

```yaml
synthetic_ingress:
  enabled: true
  socket_path: "~/.local/share/sentinel/synthetic-ingress.sock"
  max_event_bytes: 65536

policy:
  enforcement:
    mode: audit
```

The pilot runner uses the default socket path. It passes that socket to the
generator and records `synthetic_ingress.events_sent` and `events_failed` in
the collection label. A pilot phase must be checked for accepted synthetic
events as well as collector-observed events. The socket is local-only and has
filesystem permissions `0600`.

## Prepare the workspace

Create the watched workspace **before starting Sentinel** so the recursive
inotify collector includes it:

```bash
mkdir -p ~/sentinel-tpad-lab/benign-generator
mkdir -p ~/sentinel-data/tpad-generator-logs
```

Keep generator logs outside the watched tree and outside the Sentinel dataset
directory. Ensure `tpad-capture.yaml` has dataset recording enabled and watches
`~/sentinel-tpad-lab`.

## Run the 12-hour sequential pilot

The pilot script starts one fresh Sentinel session for each category and runs
the matching generator profile. It snapshots existing session directories and
selects only the new directory created by that Sentinel process. It passes that
exact directory and the synthetic-ingress socket to the generator, then checks
that the final manifest run ID matches the generator run ID. It gives Sentinel
an additional 60 seconds after the generator finishes so the final label sidecar
is embedded in the Sentinel manifest. Only after Sentinel stops and the
manifest checks pass does the runner clean up that run's generated files. Run
it from the repository root:

```bash
cd ~/sentinel
source .venv/bin/activate
bash scripts/run_tpad_labelled_pilot.sh
```

The four phases run sequentially:

| Order | Sentinel/generator phase | Duration | Training partition |
|---|---|---:|---|
| 1 | Acceptable (`background` profile) | 6 hours | benign candidate, pending review |
| 2 | Low suspicion | 2 hours | evaluation only |
| 3 | Medium suspicion | 2 hours | evaluation only |
| 4 | High suspicion | 2 hours | evaluation only |

The generated activity duration totals 12 hours. Sentinel runs for 60 seconds
longer in each phase to finalize the dataset manifest after the generator
writes its final label metadata. This makes total wall-clock time approximately
12 hours and 4 minutes, excluding startup overhead.

The script accepts an optional config path and data root:

```bash
bash scripts/run_tpad_labelled_pilot.sh tpad-capture.yaml
TPAD_DATA_ROOT="$HOME/sentinel-data/tpad" bash scripts/run_tpad_labelled_pilot.sh
```

Do not run another Sentinel instance against the same dataset directory at the
same time. Keep the VM powered on and prevent host sleep/suspend.

## Reproducibility and labels

The default seeds are deterministic and distinct for each phase. Each event in
the generator JSONL log contains `run_id`, `profile`, `risk_category`, and
`scenario_id`. The collection label manifest records the seed, planned and
actual times, scenario catalog, scenario outcomes, and training partition.
The generator run ID and UTC interval can be used to correlate generator
actions with the captured event stream.

A seeded scenario sequence is reproducible, but kernel scheduling, PID values,
timestamps, background OS activity, and socket ports are naturally variable.

## Review checklist

1. Confirm each Sentinel manifest contains the expected `collection` label
   and correct UTC interval.
2. Confirm recorder quality, USEF delivery, and collector-loss counters.
3. Compare scenario action logs with process, file, and network observations.
   An attempted action is not proof that a collector observed it.
4. Record missing events, collector warnings, and unresolved attribution.
5. Keep each category in its own session directory.
6. Keep every manifest `review_status` as `unreviewed` until human review.
7. Train TPAD only on reviewed acceptable data. Keep all suspicious categories
   out of benign training and use them for evaluation or a separate supervised
   risk-classification experiment.

The four labels are experimental scenario labels. They are not probabilities
or guaranteed threat severities. A later classifier must be trained and
validated against reviewed labels, with false-positive and false-negative
analysis. Do not automatically turn future captured data into training data.
