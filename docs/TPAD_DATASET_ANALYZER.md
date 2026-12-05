# TPAD dataset quality analyzer

The analyzer is a read-only, standard-library utility. It streams each
`events.jsonl` file and reads its `manifest.json`; it does not change, relabel,
approve, or train on any dataset.

Run it from the repository root with the project environment active:

```bash
source .venv/bin/activate
python3 -m sentinel.tpad.dataset.analyze ~/sentinel-data/tpad
```

Pass individual session directories instead of the root to inspect a subset.
Use `--json` for machine-readable output:

```bash
python3 -m sentinel.tpad.dataset.analyze --json ~/sentinel-data/tpad
```

The default window parameters match TPAD's current 60-second window and
10-second stride. Override them with `--window-seconds` and
`--stride-seconds` when explicitly evaluating another configuration.

The report includes event/source distributions, process/file/network PID
attribution rates, duplicate IDs, malformed rows, recorder counters, USEF
loss/fanout/subscriber counters, and approximate populated sliding windows.
Window counts are time-coverage indicators only; they do not prove that every
window contains a valid provenance graph or is suitable for model input.

Chronological split suitability is flagged only when at least three distinct
UTC collection days are present. This is a conservative readiness indicator,
not an automatic split. Keep sessions separate and split chronologically to
avoid overlap leakage. Every dataset remains `unreviewed` until human review;
only reviewed acceptable data may be considered for benign training.
