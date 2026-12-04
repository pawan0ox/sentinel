#!/usr/bin/env python3
"""Collect Phase 3D.6 native preflight environment and instrumentation-default evidence (no experiment workload)."""
from __future__ import annotations

import argparse
import json
import os
import platform
import socket
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from sentinel.collectors import ProcessEventCollector  # noqa: E402
from sentinel.collectors import proc_connector as pc  # noqa: E402
from sentinel.config import SentinelConfig  # noqa: E402
from sentinel.runtime import build_collectors  # noqa: E402

REFERENCE = {"distribution": "Kali GNU/Linux Rolling", "kernel": "6.16.8+kali-amd64", "python": "3.14.7",
             "cpu_count": 2, "memory_gib": 4.79}


def _kv(path: Path) -> dict:
    out = {}
    try:
        for line in path.read_text(errors="replace").splitlines():
            if ":" in line:
                k, v = line.split(":", 1)
                out[k.strip()] = v.strip()
    except OSError:
        pass
    return out


def _read_int(path: Path):
    try:
        return int(path.read_text().strip())
    except (OSError, ValueError):
        return None


def collect() -> dict:
    status = _kv(Path("/proc/self/status"))
    nspid_raw = status.get("NSpid")
    nspid = [int(x) for x in nspid_raw.split()] if nspid_raw else None
    mem = _kv(Path("/proc/meminfo"))
    mem_kib = int(mem["MemTotal"].split()[0]) if "MemTotal" in mem else None
    swap_total = int(mem["SwapTotal"].split()[0]) if "SwapTotal" in mem else None
    swap_free = int(mem["SwapFree"].split()[0]) if "SwapFree" in mem else None
    load = None
    try:
        load = [float(x) for x in Path("/proc/loadavg").read_text().split()[:3]]
    except (OSError, ValueError):
        pass
    os_release = {}
    try:
        for line in Path("/etc/os-release").read_text().splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                os_release[k] = v.strip().strip('"')
    except OSError:
        pass
    netlink_path = Path("/proc/net/netlink")
    try:
        netlink_header = netlink_path.read_text(errors="replace").splitlines()[0].split()
    except (OSError, IndexError):
        netlink_header = None
    linux_native = (platform.system() == "Linux" and "microsoft" not in platform.release().lower()
                    and nspid is not None and len(nspid) == 1)
    ok, reason = pc.supported_platform()
    default = SentinelConfig()
    default_instrument = default.collectors.process_events.performance_instrumentation
    explicit_off = ProcessEventCollector(instrument=False)._perf is None
    explicit_on = ProcessEventCollector(instrument=True)._perf is not None
    runtime_cfg = SentinelConfig()
    runtime_cfg.collectors.process_events.enabled = True
    built = build_collectors(runtime_cfg)
    built_events = next((x for x in built if isinstance(x, ProcessEventCollector)), None)
    runtime_instrument_off = built_events is not None and built_events._perf is None
    diffs = {}
    env = {"distribution": os_release.get("PRETTY_NAME"), "kernel": platform.release(),
           "python": platform.python_version(), "python_executable": sys.executable,
           "cpu_count": os.cpu_count(), "memory_gib": None if mem_kib is None else round(mem_kib / 1048576, 2),
           "memory_available_kib": int(mem["MemAvailable"].split()[0]) if "MemAvailable" in mem else None,
           "swap_total_kib": swap_total, "swap_used_kib": None if swap_total is None or swap_free is None else swap_total - swap_free,
           "load_average": load, "nspid": nspid, "native_pid_namespace": linux_native,
           "cn_proc_platform_supported": ok, "cn_proc_platform_reason": reason,
           "receive_buffer_default": _read_int(Path("/proc/sys/net/core/rmem_default")),
           "receive_buffer_max": _read_int(Path("/proc/sys/net/core/rmem_max")),
           "proc_net_netlink_available": netlink_path.exists(), "proc_net_netlink_header": netlink_header,
           "production_runtime_instrumentation_default": default_instrument,
           "runtime_builder_instrumentation_off": runtime_instrument_off,
           "explicit_constructor_instrumentation_off": explicit_off,
           "explicit_constructor_instrumentation_on": explicit_on}
    checks = {"distribution": env["distribution"] == REFERENCE["distribution"],
              "kernel": env["kernel"] == REFERENCE["kernel"], "python": env["python"] == REFERENCE["python"],
              "cpu_count": env["cpu_count"] == REFERENCE["cpu_count"],
              "memory_gib": (env["memory_gib"] is not None and abs(env["memory_gib"] - REFERENCE["memory_gib"]) <= 0.3)}
    for key, match in checks.items():
        if not match:
            diffs[key] = {"observed": env.get(key), "reference": REFERENCE[key],
                          "comparability_impact": "record and assess; this environment is not assumed equivalent"}
    return {"schema": "phase3d6-native-preflight-v1", "created_at_utc": datetime.now(timezone.utc).isoformat(),
            "environment": env, "reference_environment": REFERENCE, "reference_comparability": checks,
            "environment_differences": diffs,
            "native_candidate": bool(linux_native and ok and default_instrument is False and runtime_instrument_off
                                     and explicit_off and explicit_on),
            "cn_proc_self_test": "not_run_by_this_probe; run phase3d2_harness.py preflight",
            "socket_identity_correlation": "not_run_by_this_probe; inspect native self-test diagnostics",
            "sequence_discontinuities": {"meaning": "advisory only; nonzero E1 low-pressure gaps require investigation",
                                          "acceptance_failure_by_itself": False}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args(argv)
    if args.out.exists():
        raise SystemExit(f"refusing to overwrite {args.out}")
    result = collect()
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(result, indent=2), encoding="utf-8")
    print(json.dumps({"native_candidate": result["native_candidate"],
                      "environment_differences": result["environment_differences"]}, indent=1))
    return 0 if result["native_candidate"] else 3


if __name__ == "__main__":
    raise SystemExit(main())
