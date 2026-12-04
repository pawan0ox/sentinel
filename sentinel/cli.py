"""Sentinel command-line interface.

    sentinel run       [--config FILE] [--duration S] [--no-api]   start runtime (+ API/dashboard)
    sentinel api       [--config FILE]                             read-only API over the SQLite store
    sentinel simulate  [--lab-dir DIR]                             generate harmless lab activity
    sentinel demo      [--config FILE]                             run runtime + simulation, print incidents
    sentinel status    [--config FILE]                             print stored status summary
"""
from __future__ import annotations

import argparse
import json
import logging
import signal
import sys
import threading
import time

from .config import SentinelConfig, load_config


def _setup_logging(level: str) -> None:
    logging.basicConfig(level=getattr(logging, level.upper(), logging.INFO),
                        format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","msg":"%(message)s"}')


def _serve(app, cfg: SentinelConfig) -> None:
    import uvicorn
    uvicorn.run(app, host=cfg.api.host, port=cfg.api.port, log_level="warning")


def cmd_run(args, cfg: SentinelConfig) -> int:
    from .api import create_app
    from .runtime import SentinelRuntime

    rt = SentinelRuntime(cfg)
    rt.start()
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    if not args.no_api:
        t = threading.Thread(target=_serve, args=(create_app(rt.storage, rt), cfg), daemon=True)
        t.start()
        print(f"Sentinel API/dashboard: http://{cfg.api.host}:{cfg.api.port}/", flush=True)
    for c in rt.status()["collectors"]:
        print(f"  collector {c['name']:<8} {c['status']:<11} {c['detail']}", flush=True)
    deadline = time.monotonic() + args.duration if args.duration else None
    while not stop.is_set() and (deadline is None or time.monotonic() < deadline):
        stop.wait(1)
    rt.stop()
    print(json.dumps(rt.status()["storage"]), flush=True)
    return 0


def cmd_api(args, cfg: SentinelConfig) -> int:
    from .api import create_app
    from .storage import Storage

    _serve(create_app(Storage(cfg.storage.path)), cfg)
    return 0


def cmd_simulate(args, cfg: SentinelConfig) -> int:
    from .simulate import run_all

    for line in run_all(args.lab_dir):
        print(line, flush=True)
    return 0


def cmd_demo(args, cfg: SentinelConfig) -> int:
    from .runtime import SentinelRuntime
    from .simulate import run_all

    rt = SentinelRuntime(cfg)
    rt.start()
    time.sleep(1.5)  # baseline
    for line in run_all(args.lab_dir):
        print(line, flush=True)
    time.sleep(3)
    rt.stop()
    incs = rt.storage.incidents()
    print(f"\n{len(incs)} incident(s):")
    for i in incs:
        print(f"  [{i['severity']:<10} {i['score']['total']:5.1f}] {i['status']:<10} {i['title']}  rules={i['rule_ids']}")
    for d in rt.storage.decisions()[:20]:
        print(f"  policy {d['action']:<5} executed={d['executed']!s:<5} {d['outcome']}")
    return 0


def cmd_status(args, cfg: SentinelConfig) -> int:
    from .storage import Storage

    st = Storage(cfg.storage.path)
    print(json.dumps({"counts": st.counts(), "last_shutdown": st.get_state("last_shutdown")}, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="sentinel", description="Sentinel endpoint security runtime (v0.1)")
    p.add_argument("--config", default=None, help="YAML config file")
    p.add_argument("--log-level", default="INFO")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run"); r.add_argument("--duration", type=float, default=None); r.add_argument("--no-api", action="store_true")
    sub.add_parser("api")
    s = sub.add_parser("simulate"); s.add_argument("--lab-dir", default="/tmp/sentinel-lab")
    d = sub.add_parser("demo"); d.add_argument("--lab-dir", default="/tmp/sentinel-lab")
    sub.add_parser("status")
    args = p.parse_args(argv)
    _setup_logging(args.log_level)
    cfg = load_config(args.config)
    return {"run": cmd_run, "api": cmd_api, "simulate": cmd_simulate, "demo": cmd_demo, "status": cmd_status}[args.cmd](args, cfg)


if __name__ == "__main__":
    sys.exit(main())
