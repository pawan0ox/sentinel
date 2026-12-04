"""Common protocol, measurement and provenance helpers for Phase 7."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import random
import statistics
import subprocess

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL = ROOT / "scripts/phase7/protocol.json"
MANIFEST = "scripts/native_validation/phase7_evaluation_candidate_20261203.sha256"
SEAL = "benchmark-results/phase7-development-20261203/CANDIDATE_SHA256SUMS"


def read(path: Path):
    return json.loads(path.read_text())


def write(path: Path, data):
    with path.open("x", encoding="utf-8") as stream:
        json.dump(data, stream, sort_keys=True, indent=2, allow_nan=False)
        stream.write("\n")


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def plan(mode, protocol):
    rows = []
    rng = random.Random(protocol["order_seed"])
    for level in protocol[f"{mode}_levels"]:
        for block in range(protocol["repetitions"]):
            profiles = protocol[f"{mode}_profiles"].copy()
            rng.shuffle(profiles)
            seed = rng.randrange(1, 2**31)
            rows.extend({"run_id": f"{level}-{block}-{profile}", "level": level, "block": block,
                         "profile": profile, "seed": seed} for profile in profiles)
    return rows


def native_eligible(system, release, uid, filesystem):
    return system == "Linux" and "microsoft" not in release.lower() and uid > 0 and filesystem == "ext4"


def environment(path):
    mount = subprocess.run(["findmnt", "-T", str(path), "-n", "-o", "FSTYPE"], check=True, text=True, capture_output=True)
    return {"system": platform.system(), "kernel": platform.release(), "python": platform.python_version(),
            "uid": os.geteuid(), "filesystem": mount.stdout.strip(), "affinity_cpus": len(os.sched_getaffinity(0)),
            "online_cpus": os.cpu_count()}


def mem_available():
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])
    return None


def verify_manifest(root=ROOT):
    expected = (root / SEAL).read_text().splitlines()
    if expected != [f"{digest(root / MANIFEST)}  {MANIFEST}"]:
        raise ValueError("candidate seal mismatch")
    rows = {}
    for line in (root / MANIFEST).read_text().splitlines():
        checksum, name = line.split("  ", 1)
        path = PurePosixPath(name)
        if path.is_absolute() or ".." in path.parts or not path.parts or path in rows:
            raise ValueError("unsafe or duplicate manifest entry")
        file_path = root / path
        if (not file_path.is_file() or file_path.is_symlink()
                or root.resolve() not in file_path.resolve().parents or digest(file_path) != checksum):
            raise ValueError(f"candidate path mismatch: {name}")
        rows[path] = checksum
    if not rows:
        raise ValueError("empty candidate manifest")
    return {"entries": len(rows), "sha256": digest(root / MANIFEST)}


def source_hashes(root=ROOT):
    paths = sorted(set((root / "sentinel").rglob("*.py")) | set((root / "scripts/phase7").glob("*.py"))
                   | {root / "requirements.txt", root / "config/phase6-local.yaml", root / "scripts/phase7/protocol.json"})
    return {path.relative_to(root).as_posix(): digest(path) for path in paths}


def summarize(values):
    if not values:
        return None
    centre = statistics.median(values)
    return {"n": len(values), "median": centre, "mean": statistics.mean(values), "min": min(values), "max": max(values),
            "mad": statistics.median(abs(x - centre) for x in values)}


def paired_bounds(values, seed, draws=4000):
    if len(values) < 2:
        return None
    rng = random.Random(seed)
    boot = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(draws))
    return [boot[int(draws * .025)], boot[int(draws * .975) - 1]]
