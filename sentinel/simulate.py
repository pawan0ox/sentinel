"""Controlled local lab scenarios.

These generate *real*, harmless activity that Sentinel's collectors observe on
the host kernel. Nothing here contacts external systems, needs privileges, or
touches files outside the lab directory. Use with ``config/lab.yaml`` (which
watches the lab dir and treats loopback as "external" for SEN-005 only).

Scenarios:
  1. mass_modification    - write and rename 40 files in <lab>/docs           (SEN-004)
  2. interpreter_callback - python3 holds an outbound localhost TCP connection (SEN-005, lab mode)
  3. service_shell        - a copy of /bin/sh named 'nginx' in <lab>/bin
                            spawns a shell running `id`                        (SEN-003, SEN-006)
  4. sensitive_write      - modify <lab>/sensitive/authorized_keys            (sensitive-path telemetry;
                            SEN-002 additionally needs a privilege change, which requires root)
"""
from __future__ import annotations

import os
import shutil
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path


def _lab(lab_dir: str) -> Path:
    p = Path(lab_dir).resolve()
    if "sentinel-lab" not in p.name:
        raise ValueError("lab directory name must contain 'sentinel-lab' (safety check)")
    p.mkdir(parents=True, exist_ok=True)
    return p


def mass_modification(lab: Path, n: int = 40) -> str:
    d = lab / "docs"
    d.mkdir(exist_ok=True)
    for i in range(n):
        (d / f"report{i:03d}.txt").write_text(f"lab document {i}\n")
    for i in range(n):
        src = d / f"report{i:03d}.txt"
        src.rename(src.with_suffix(".txt.locked"))
    return f"mass_modification: wrote and renamed {n} files in {d}"


def interpreter_callback(hold_seconds: float = 3.0) -> str:
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0)); srv.listen(1); srv.settimeout(10)
    port = srv.getsockname()[1]
    child = subprocess.Popen([sys.executable if Path(sys.executable).name.startswith("python") else "python3", "-c",
                              f"import socket,time;s=socket.create_connection(('127.0.0.1',{port}));time.sleep({hold_seconds})"])
    try:
        conn, _ = srv.accept()
        time.sleep(hold_seconds)
        conn.close()
    finally:
        srv.close(); child.wait(timeout=10)
    return f"interpreter_callback: python3 pid {child.pid} connected to 127.0.0.1:{port} for {hold_seconds}s"


def service_shell(lab: Path) -> str:
    bindir = lab / "bin"
    bindir.mkdir(exist_ok=True)
    fake = bindir / "nginx"
    shutil.copy2("/bin/sh", fake)
    # parent sleeps briefly so the poller observes it before the child starts
    p = subprocess.run([str(fake), "-c", "sleep 1.2; sh -c 'id >/dev/null; sleep 1.5'"], timeout=20)
    return f"service_shell: '{fake}' (a copy of /bin/sh) spawned sh -> id (exit {p.returncode})"


def sensitive_write(lab: Path) -> str:
    d = lab / "sensitive"
    d.mkdir(exist_ok=True)
    f = d / "authorized_keys"
    with open(f, "a") as fh:
        fh.write(f"# sentinel lab marker {time.time()}\n")
    return f"sensitive_write: appended to {f}"


def run_all(lab_dir: str = "/tmp/sentinel-lab") -> Iterator[str]:
    if not sys.platform.startswith("linux"):
        raise SystemExit("lab scenarios must run on Linux (WSL2)")
    lab = _lab(lab_dir)
    for d in ("docs", "sensitive", "bin"):
        (lab / d).mkdir(exist_ok=True)
    time.sleep(1.0)  # let the file collector arm watches on new dirs
    yield service_shell(lab)
    yield interpreter_callback()
    yield mass_modification(lab)
    yield sensitive_write(lab)
    os.sync()
