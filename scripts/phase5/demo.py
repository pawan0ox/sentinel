"""Replay four clearly synthetic observations into a read-only dashboard."""
from __future__ import annotations

import argparse
from datetime import datetime
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from scripts.phase5.fixtures import NOW, dataset
from sentinel.api.app import create_app
from sentinel.config import load_config
from sentinel.policy_evidence import EvidenceView
from sentinel.runtime import SentinelRuntime
from sentinel.schema import SecurityEvent, utcnow


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--serve", action="store_true")
    args = parser.parse_args()
    args.out.mkdir()
    cfg = load_config(ROOT / "config/phase5-lab.yaml")
    cfg.storage.path = str(args.out / "synthetic.db")
    runtime = SentinelRuntime(cfg, collectors=[])
    example = next(r for r in dataset("development")["rows"] if r["expected"] == "simulate_containment")
    now = utcnow()
    events = []
    for raw in example["events"]:
        event = dict(raw)
        event["timestamp"] = now + (datetime.fromisoformat(event["timestamp"]) - NOW)
        metadata = {**event["metadata"], "synthetic": True}
        if event["event_type"] == "process.created":
            metadata["exe"] = event["target"]
        elif event["event_type"] == "network.connection":
            metadata.update(direction="outbound", remote_scope="public", baseline=False)
        event["metadata"] = metadata
        events.append(SecurityEvent.model_validate(event))
    runtime._evidence_view = lambda: EvidenceView(runtime.context.get_event, frozenset(example["healthy_sources"]),
                                                  example["generation"], "synthetic-dashboard-demo")
    runtime.ingest(events)
    summaries = [d for d in runtime.storage.decisions() if d.get("evidence_review")]
    runtime.stop(timeout=10)
    runtime.storage.close()
    if not any(d["evidence_review"]["recommendation"] == "simulate_containment" for d in summaries):
        raise SystemExit("The modeled recommendation was not recorded")
    print(f"Synthetic receipts only. Review recommendations in {cfg.storage.path}. No approval API is enabled.")
    if args.serve:
        import uvicorn
        uvicorn.run(create_app(runtime.storage, token=""), host="127.0.0.1", port=8765)


if __name__ == "__main__":
    main()
