"""Harmless owned workload driver. Probes and paths are written only in private custody."""
from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
import json
import random
import signal
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
import time
from pathlib import Path

from .common import PROTOCOL, read

CHILD = """
import os,time,sys
with open('/proc/self/stat') as f:
    start=int(f.read().rsplit(')',1)[1].split()[19])
print(os.getpid(),start,flush=True)
time.sleep(float(sys.argv[1]))
"""


def child(kind, seconds):
    mark = time.perf_counter()
    r = subprocess.run([sys.executable, "-B", "-c", CHILD, str(seconds)], text=True,
                       capture_output=True, check=True, timeout=5)
    pid, starttime = map(int, r.stdout.split())
    return {"pid": pid, "starttime": starttime, "class": kind, "launch_to_reap_s": time.perf_counter() - mark}


def loopback():
    message = b"sentinel-owned-workload"
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(2)
        with socket.create_connection(listener.getsockname(), timeout=2) as peer:
            with listener.accept()[0] as accepted:
                accepted.settimeout(2)
                peer.sendall(message)
                seen = accepted.makefile("rb").read(len(message))
                if seen != message:
                    raise RuntimeError("owned loopback payload mismatch")


def tasks(path, spec, seed):
    payload = random.Random(seed).randbytes(spec["file_bytes"])
    with TemporaryDirectory(prefix="round-", dir=path) as name:
        base = Path(name)
        source = base / "sample.bin"
        source.write_bytes(payload)
        copy = base / "copy.bin"
        shutil.copyfile(source, copy)
        renamed = base / "renamed.bin"
        copy.rename(renamed)
        archive = base / "sample.tar"
        with tarfile.open(archive, "w") as bundle:
            bundle.add(renamed, arcname="sample.bin")
        with tarfile.open(archive) as bundle:
            if bundle.extractfile("sample.bin").read() != payload:
                raise RuntimeError("owned archive readback mismatch")
        with sqlite3.connect(base / "activity.db") as database:
            database.execute("CREATE TABLE local_rows (i INTEGER)")
            database.executemany("INSERT INTO local_rows VALUES (?)", ((i,) for i in range(spec["sqlite_rows"])))
            if database.execute("SELECT count(*) FROM local_rows").fetchone()[0] != spec["sqlite_rows"]:
                raise RuntimeError("owned SQLite workload mismatch")
        shell = subprocess.run(["/bin/sh", "-c", "printf %s sentinel"], capture_output=True, timeout=3, check=True)
        if shell.stdout != b"sentinel":
            raise RuntimeError("owned shell workload mismatch")
        loopback()
        return sum((i * i + seed) % 251 for i in range(spec["cpu_items"]))


def drive(out, level, seed, seconds=None):
    protocol = read(PROTOCOL)
    spec = protocol["levels"][level]
    path = out / "watched"
    mark = time.monotonic()
    cadence = protocol["sustained"]["cadence_seconds"]
    with (out / "truth.jsonl").open("x") as truth:
        rounds = 1 if seconds is None else seconds // cadence
        for index in range(rounds):
            if seconds is not None:
                time.sleep(max(0, mark + index * cadence - time.monotonic()))
            epoch = seed + index
            kinds = ["short"] * spec["short"] + ["long"] * spec["long"]
            random.Random(epoch).shuffle(kinds)
            if spec["idle_seconds"]:
                time.sleep(spec["idle_seconds"])
                score, ground = 0, []
            else:
                score = tasks(path, spec, epoch)
                with ThreadPoolExecutor(max_workers=spec["concurrency"]) as threads:
                    jobs = [threads.submit(child, kind, protocol["life_seconds"][kind]) for kind in kinds]
                    try:
                        ground = [job.result() for job in jobs]
                    except BaseException:
                        for job in jobs:
                            job.cancel()
                        raise
            truth.write(json.dumps({"round": index, "seed": epoch, "checksum": score, "children": ground}) + "\n")
            truth.flush()
        if seconds is not None:
            time.sleep(max(0, mark + seconds - time.monotonic()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("level", choices=tuple(read(PROTOCOL)["levels"]))
    parser.add_argument("seed", type=int)
    parser.add_argument("--seconds", type=int)
    args = parser.parse_args()
    if args.seconds is not None and (args.level != "moderate" or not 5 <= args.seconds <= 600 or args.seconds % 5):
        parser.error("sustained segments require moderate load, a multiple of 5 seconds, and at most 600 seconds")
    def stop(_signum, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, stop)
    drive(args.out, args.level, args.seed, args.seconds)


if __name__ == "__main__":
    main()
