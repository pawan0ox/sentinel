# TPAD benign activity collection

## Purpose

`sentinel.tpad.dataset.benign_activity` is a standalone Linux workload generator.
It runs separately from Sentinel and does not import, start, or publish directly
to Sentinel or USEF. Sentinel observes its ordinary host activity through the
existing process, inotify, and procfs network collectors and records normalized
events through the existing opt-in USEF dataset recorder.

The generator is for telemetry coverage and repeatable collection experiments.
Generated activity is **synthetic benign workload**, not a substitute for
naturally occurring endpoint behaviour. Keep generator sessions identifiable
and review them separately before considering them for model training.

## Safety and scope

- Uses only Python's standard library; no root privileges are required.
- Writes only uniquely named files in a dedicated workspace.
- Deletes only files created by its own run.
- Starts short-lived Python child processes that sleep and exit normally.
- Creates short-lived TCP connections on `127.0.0.1`.
- Optional external activity sends low-rate HTTPS `HEAD /` requests to
  `https://example.com/`; it is disabled unless `--external-https` is supplied.
- Does not touch SSH keys, system files, browser profiles, or user documents.
- Logs generator actions outside the watched workspace and outside Sentinel's
  dataset session directory.

File events currently have no PID attribution because the collector uses
inotify. Network attribution is based on socket inode ownership and can remain
unresolved. The generator does not fabricate missing attribution.

## Prepare the watched workspace

The capture profile in the user's local `tpad-capture.yaml` watches
`~/sentinel-tpad-lab` recursively. Create the generator workspace **before
starting Sentinel**, so inotify has the directory in its initial watch tree:

```bash
mkdir -p ~/sentinel-tpad-lab/benign-generator
```

Do not put the generator log directory inside `~/sentinel-tpad-lab`.

## Short validation run (10–15 minutes)

Terminal 1 — start Sentinel for 15 minutes:

```bash
cd ~/sentinel
source .venv/bin/activate
python3 -m sentinel --config tpad-capture.yaml run --duration 900 --no-api
```

Wait until the collectors report that they have started.

Terminal 2 — run the higher-cadence validation profile for 12 minutes:

```bash
cd ~/sentinel
source .venv/bin/activate
python3 -m sentinel.tpad.dataset.benign_activity \
  --duration-seconds 720 \
  --profile validation
```

The validation profile performs one bounded coverage sweep for file create,
modify, rename, and delete; one short process lifecycle; and one loopback TCP
session. It then continues with randomized benign activities every 8–16
seconds. This profile is deliberately busy and **must not be treated as a
representative natural baseline**.

Optional public HTTPS activity can be enabled for this validation run:

```bash
python3 -m sentinel.tpad.dataset.benign_activity \
  --duration-seconds 720 \
  --profile validation \
  --external-https
```

This sends one small HEAD request to example.com during the validation sweep.

## Longer mixed collection

For a longer session, use the lower-cadence background profile. It selects
file, process, and loopback-network actions at randomized 60–180 second
intervals. Optional HTTPS requests are scheduled at randomized 5–15 minute
intervals.

Terminal 1 — 24-hour Sentinel capture:

```bash
python3 -m sentinel --config tpad-capture.yaml run --duration 86400 --no-api
```

Terminal 2 — 24-hour background workload:

```bash
python3 -m sentinel.tpad.dataset.benign_activity \
  --duration-seconds 86400 \
  --profile background \
  --external-https
```

The generator can be stopped with Ctrl+C. Sentinel can continue collecting
natural system activity if the generator finishes first. The generator writes
a JSONL activity log under `~/sentinel-data/tpad-generator-logs`; retain that
log with the collection notes so generated and natural activity can be
distinguished during review.

## Interpretation and training safeguards

1. Keep the Sentinel capture's `review_status` as `unreviewed`.
2. Check recorder and USEF loss counters in the Sentinel manifest.
3. Compare generator action logs with observed file, process, and network
   events; attempted actions are not proof that collectors observed them.
4. Record missing events, collector warnings, and unresolved attribution.
5. Keep validation-profile captures separate from background-profile captures.
6. Do not automatically label all generated events as benign or use this data
   to calibrate a production anomaly threshold.
7. Review natural-only and generated-workload sessions separately before
   selecting data for chronological training/validation splits.

The generator improves activity coverage on a mostly idle VM, but it cannot
create real-world behavioural diversity by itself. It also cannot add process
attribution to inotify file events or guarantee attribution for every socket.
