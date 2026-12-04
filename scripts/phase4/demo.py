"""Replay modeled evidence into a fresh SQLite store for a read-only local demo."""
from __future__ import annotations

import argparse
from datetime import timedelta
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from sentinel.api.app import create_app
from sentinel.config import load_config
from sentinel.runtime import SentinelRuntime
from sentinel.schema import SecurityEvent

from fixtures import FAMILIES, dataset


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--out", type=Path, required=True, help="New directory on the local Linux filesystem")
    p.add_argument("--serve", action="store_true", help="Serve the walkthrough via 127.0.0.1:8765")
    args = p.parse_args()
    args.out.mkdir()
    cfg = load_config(Path(__file__).resolve().parents[2] / "config/phase4-lab.yaml")
    cfg.storage.path = str(args.out / "demo.db")
    runtime = SentinelRuntime(cfg, collectors=[])
    cases = dataset("development")["scenarios"]
    for index, family in enumerate(FAMILIES):
        entry = next(s for s in cases if s["family"] == family and s["label"] == "suspicious")
        events = [SecurityEvent.model_validate(e) for e in entry["events"]]
        runtime.ingest(e.model_copy(update={
            "timestamp": e.timestamp + timedelta(minutes=2 * index),
            "metadata": e.metadata | {"continuity_generation": index},
        }) for e in events)
    rows = runtime.storage.incidents()
    report = {"fixture_replay": True, "incidents": [{"id": r["incident_id"], "rules": r["rule_ids"]} for r in rows]}
    (args.out/"summary.json").write_text(json.dumps(report, indent=2) + "\n")
    print(json.dumps(report), flush=True)
    try:
        if args.serve:
            import uvicorn
            uvicorn.run(create_app(runtime.storage, runtime, token=""), host="127.0.0.1", port=8765)
    finally:
        runtime.storage.close()
    return 0 if len(rows) == len(FAMILIES) else 2


if __name__ == "__main__":
    raise SystemExit(main())
