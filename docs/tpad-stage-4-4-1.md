# TPAD Stage 4.4.1 — opt-in dataset recording

The recorder stores normalized `SecurityEvent` instances from Sentinel's USEF
in causal delivery order. It does **not** scrape Linux telemetry independently,
modify ContextGraph, train a model, or change the default runtime.

## Use

```python
from sentinel.runtime import SentinelRuntime
from sentinel.tpad.dataset.recorder import TpadDatasetRecorder

runtime = SentinelRuntime()
recorder = TpadDatasetRecorder("data/tpad/raw/ubuntu-session-001.jsonl")
recorder.start(runtime.fabric)  # before collecting; includes baseline events

try:
    runtime.start_collectors()
    # Run the normal runtime loop using the project's existing lifecycle.
    # For a bounded session, invoke runtime.run_once() on your own schedule.
finally:
    # Stop the runtime's collectors/dispatch before stopping the recorder.
    # Use the normal Sentinel runtime shutdown path first.
    recorder.stop(drain=True)
```

The above is an integration sketch, **not** a standalone collection command.
Use the existing Sentinel runtime lifecycle for a real collection session.
A future explicit configuration/CLI flag will make sessions easier to operate.

## Format

Each JSONL line is `{"schema_version":1,"event":{...}}`, where `event`
is `SecurityEvent.model_dump(mode="json")`. Baseline events are retained.

A sibling `.jsonl.manifest.json` is written on a completed stop, containing
timestamps, queue admission, written, dropped and writer error counters.
`complete=false` means the local recorder observed loss or an error.
`complete=true` does **not** prove upstream completeness: inspect USEF and
collector drop/degradation counters independently.

The writer creates the dataset with restrictive file permissions on Unix.
The containing directory and manifest permissions follow the host umask;
protect the entire dataset directory (e.g. `chmod 700 data/tpad`).
Dataset paths, metadata, network endpoints and process identities may be
sensitive. Never commit raw recordings or checkpoints.

## Boundaries

- Recorder is opt-in and requires an explicit `start(fabric)` call.
- Callback does only bounded queue admission; all serialization and disk IO
  are on a writer thread.
- Queue overflow is counted, never silently treated as successful recording.
- Writer failure is reported and stops further admission.
- `stop(drain=True)` drains accepted events unless the writer failed.
- An incomplete shutdown (timeout) returns `False` and must not be treated
  as a finalized dataset.
- No replay, split, benign-label approval or training logic is included here;
  those belong to Stage 4.4.2 and later.
