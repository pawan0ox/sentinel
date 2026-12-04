"""Verify the Phase 6 archive and recompute the local and native evidence summaries."""
from __future__ import annotations

import argparse
from hashlib import sha256
import json
from pathlib import Path, PurePosixPath
import re
from statistics import median
import tarfile
from tempfile import TemporaryDirectory

DEV = "benchmark-results/phase6-local-20261203"
MANIFEST = "scripts/native_validation/phase6_local_candidate_20261203.sha256"
MANIFEST_SHA = "9045453078b5d4ca0904f3d017180d62fedbe0ee6d07a60eb078001e620ed160"
ALLOW_SHA = "ce5deacd1b5a6a5555b7b174a09edf0b053c5f740a31b3d97cefe565599593e1"
SESSION = "sentinel-phase6-XxL2ye"
ARCHIVE = SESSION + ".tar.gz"
ARCHIVE_SHA = "2f7b81d37447f84c449ecd1533908a86c7bd647fbade8dd7df8d294d61a566e1"
ARCHIVE_BYTES = 4226
FILES = frozenset({
    "api-check.log", "browser-check.log", "destination-after.log", "destination-before.log",
    "destination-manifest.log", "environment.log", "install-status.log", "source-before.log",
    "transfer-files.txt", "shutdown.json",
})
CLOSURE_DOCS = frozenset({
    "README.md", "CHANGELOG.md", "IMPLEMENTATION_STATUS.md", "TESTING.md",
    "docs/IMPLEMENTATION_ROADMAP.md", "docs/PHASE6_DEVELOPMENT_CHECKPOINT.md",
    "docs/SENTINEL_TEAM_HANDOVER.md", "docs/SENTINEL_HANDOVER_CHECKLIST.md",
})
STATUSES = ("collector_pending", "fabric_pending", "storage_pending")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as stream:
        return sha256(stream.read()).hexdigest()


def unique(items):
    result = {}
    for key, value in items:
        require(key not in result, "Duplicate structured evidence field")
        result[key] = value
    return result


def read_json(path):
    return json.loads(path.read_text(), object_pairs_hook=unique)


def read_sums(path):
    rows = []
    for line in path.read_text().splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match is not None, "Malformed checksum inventory entry")
        checksum, name = match.groups()
        relative = PurePosixPath(name)
        require(not relative.is_absolute() and ".." not in relative.parts and relative.parts and "\\" not in name,
                "Unsafe inventory path")
        rows.append((relative.as_posix(), checksum))
    require(bool(rows), "Empty checksum inventory")
    return unique(rows)


def checked_inventory(base, inventory):
    rows = read_sums(inventory)
    for name, expected in rows.items():
        require((base / name).is_file() and not (base / name).is_symlink()
                and digest(base / name) == expected, f"Checksum mismatch or missing file: {name}")
    return rows


def candidate(repo, backup):
    manifest = repo / MANIFEST
    require(digest(manifest) == MANIFEST_SHA, "Candidate manifest digest mismatch")
    rows = read_sums(manifest)
    require(len(rows) == 215 and read_sums(repo / DEV / "CANDIDATE_SHA256SUMS") == {MANIFEST: MANIFEST_SHA},
            "Unexpected candidate manifest entries or seal")
    archived = {}
    if backup is not None:
        archived = checked_inventory(backup, backup / "BACKUP_SHA256SUMS.txt")
        require(set(archived) == CLOSURE_DOCS and all(rows.get(name) == checksum for name, checksum in archived.items()),
                "Closure backup differs from the tested candidate")
    changed = {}
    for name, expected in rows.items():
        path = repo / name
        require(path.is_file() and not path.is_symlink(), f"Missing or linked candidate file: {name}")
        current = digest(path)
        if current != expected:
            require(archived.get(name) == expected, f"Candidate mismatch: {name}")
            changed[name] = {"tested_sha256": expected, "closure_sha256": current}
    return rows, {"manifest_sha256": MANIFEST_SHA, "entries": len(rows), "matched_directly": len(rows) - len(changed),
                  "restored_from_verified_backup": changed, "backup_inventory_sha256":
                  digest(backup / "BACKUP_SHA256SUMS.txt") if backup is not None else None}


def extract(archive, destination):
    with tarfile.open(archive, "r:gz") as bundle:
        members = bundle.getmembers()
        require(len(members) <= len(FILES) + 2 and sum(item.size for item in members) <= 256 * 1024,
                "Unexpected archive size or member count")
        seen, regular = set(), set()
        for item in members:
            path = PurePosixPath(item.name)
            require(not path.is_absolute() and ".." not in path.parts and path not in seen
                    and "\\" not in item.name, "Unsafe or duplicate archive member")
            require((item.isdir() and not path.parts) or (item.isreg() and len(path.parts) == 1),
                    "Unexpected archive member type or location")
            seen.add(path)
            if item.isreg():
                regular.add(path.as_posix())
        require(regular == FILES | {"SHA256SUMS"}, "Native archive membership differs")
        bundle.extractall(destination, filter="data")


def native_environment(path):
    lines = path.read_text().splitlines()
    require(len(lines) == 10 and lines[0].startswith("Linux ") and lines[1].isdigit() and lines[2].isdigit()
            and lines[3].split() == ["total", "used", "free", "shared", "buff/cache", "available"]
            and re.fullmatch(r"Mem:\s+(\d+(?:\.\d+)?)Gi\s+.*", lines[4]) and lines[5].startswith("Swap:")
            and re.fullmatch(r"Python \d+\.\d+\.\d+", lines[6])
            and re.fullmatch(r"v\d+\.\d+\.\d+", lines[7])
            and re.fullmatch(r"\d+\.\d+\.\d+", lines[8]), "Invalid native environment record")
    return {"kernel": lines[0].split()[1], "uid": int(lines[1]), "cpus": int(lines[2]),
            "ram_gib_approx": float(lines[4].split()[1][:-2]), "python": lines[6].split()[1],
            "node": lines[7], "npm": lines[8], "filesystem": lines[9]}


def counts(active, shutdown):
    require(set(active) == {"loopback_read_guard", "runtime", "policy", "native_namespace", "connector_observations",
                            "stored_events"} and active["loopback_read_guard"] is True and active["runtime"] is True
            and active["native_namespace"] is True and active["policy"] == "audit", "Native API gate failed")
    require(all(type(active[key]) is int and active[key] > 0 for key in ("connector_observations", "stored_events")),
            "Native API counts unavailable or invalid")
    require(set(shutdown) == {"sqlite_integrity", "events", "simulation_workflows", "recorded_host_actions",
                              "shutdown", "pending"} and shutdown["sqlite_integrity"] == "ok"
            and shutdown["shutdown"] == "complete" and set(shutdown["pending"]) == set(STATUSES)
            and all(type(zero) is int and zero == 0 for zero in (
                shutdown["simulation_workflows"], shutdown["recorded_host_actions"], *shutdown["pending"].values())),
            "Native shutdown, SQLite, or audit-only check failed")
    require(type(shutdown["events"]) is int and shutdown["events"] >= active["stored_events"],
            "Final SQLite event count contradicts earlier API count")
    return shutdown["events"] - active["stored_events"]


def native(export, rows):
    archive = export / ARCHIVE
    require(read_sums(export / "SHA256SUMS") == {ARCHIVE: ARCHIVE_SHA}
            and archive.stat().st_size == ARCHIVE_BYTES and digest(archive) == ARCHIVE_SHA,
            "Native archive does not match the export checksum and expected digest")
    with TemporaryDirectory(prefix="sentinel-phase6-independent-") as scratch:
        destination = Path(scratch)
        extract(archive, destination)
        entries = checked_inventory(destination, destination / "SHA256SUMS")
        require(set(entries) == FILES, "Incomplete native internal checksum inventory")
        lines = [f"{name}: OK" for name in rows]
        require((destination / "source-before.log").read_text().splitlines() == [f"{MANIFEST}: OK"] * 2 + lines,
                "Source-before verification differs from the candidate")
        for name in ("destination-before.log", "destination-after.log"):
            require((destination / name).read_text().splitlines() == lines, "Destination verification differs")
        require((destination / "destination-manifest.log").read_text().splitlines() == [f"{MANIFEST}: OK"]
                and (destination / "transfer-files.txt").read_text().splitlines()
                == list(rows) + [MANIFEST, f"{DEV}/CANDIDATE_SHA256SUMS"], "Native transfer inventory or destination seal mismatch")
        environment = native_environment(destination / "environment.log")
        require(environment == {"kernel": "6.16.8+kali-amd64", "uid": 1000, "cpus": 4, "ram_gib_approx": 5.9,
                                "python": "3.14.7", "node": "v24.22.2", "npm": "12.2.2", "filesystem": "ext4"},
                "Native environment differs from the accepted session")
        require((destination / "install-status.log").read_text().splitlines() == ["install=0"],
                "Installer exit status missing or nonzero")
        browser = unique(line.split("=", 1) for line in (destination / "browser-check.log").read_text().splitlines())
        require(set(browser) == {"signin", "overview", "live_events", "runtime_health"}
                and set(browser.values()) <= {"y", "n"} and browser["signin"] == "y",
                "Native browser sign-in unavailable or not confirmed")
        active = read_json(destination / "api-check.log")
        shutdown = read_json(destination / "shutdown.json")
        growth = counts(active, shutdown)
        require((active["connector_observations"], active["stored_events"], shutdown["events"]) == (15502, 15883, 18736),
                "Native counts differ from the accepted session")
    return {"archive": {"session": SESSION, "sha256": ARCHIVE_SHA, "bytes": ARCHIVE_BYTES,
                        "regular_members": len(entries) + 1, "internal_checksums_verified": len(entries)},
            "source_checks": {"source_before": 215, "destination_before": 215, "destination_after": 215,
                              "transfer_entries": 217, "checked_seal": True},
            "environment": environment, "install_status": 0,
            "native_browser_manual": {"answers": browser, "browser_access": "PASS", "individual_page_coverage": "PARTIAL",
                                      "coverage_qualifier": "Owner sign-in and general exploration; individual answers are manual self-reports."},
            "authenticated_api_summary": active, "owner_sqlite_shutdown_summary": shutdown, "stored_event_growth": growth,
            "database_exported": False, "network_installation_mode": "not established"}


def development(repo):
    base = repo / DEV
    checked_inventory(base, base / "SHA256SUMS")
    require(digest(base / "RELEASE_ALLOWLIST.txt") == ALLOW_SHA, "Development publication allowlist mismatch")
    paths = (base / "RELEASE_ALLOWLIST.txt").read_text().splitlines()
    inventory = read_json(base / "PATH_INVENTORY.json")
    require(len(paths) == 55 and len(inventory["modified_existing"]) == 18 and len(inventory["introduced_paths"]) == 37
            and paths == sorted(set(inventory["modified_existing"]) | set(inventory["introduced_paths"]))
            and all((repo / name).is_file() and not (repo / name).is_symlink() for name in paths),
            "Development publication paths or inventory differ")
    tests = read_json(base / "verification.json")
    full = tests["full_wsl"]
    require((full["collected"], full["passed"], full["failed"], full["skipped"], full["warnings"],
             full["seconds"], full["exit_code"]) == (912, 911, 0, 1, 1, 168.85, 0)
            and "911 passed, 1 skipped, 1 warning in 168.85s" in (base / "wsl-full.txt").read_text()
            and "PID namespace mismatch" in (base / "wsl-full.txt").read_text()
            and "StarletteDeprecationWarning" in (base / "wsl-full.txt").read_text()
            and tests["focused"]["passed"] == 71 and "71 passed" in (base / "wsl-focused.txt").read_text()
            and tests["dashboard_render"]["passed"] == 4 and "pass 4" in (base / "dashboard-render.txt").read_text()
            and "✓ built" in (base / "frontend-build.txt").read_text()
            and "pydantic==2.14.2" in (base / "installed-versions.txt").read_text(), "Development test records disagree")
    browser = read_json(base / "browser-verification.json")
    require(len(browser["checks"]) == 31 and browser["failures"] == [] and browser["browsers"] == {
        "engine": "Chromium", "desktop": [1440, 1050], "mobile": [390, 844]}
        and len(browser["screenshots"]) == 5 and browser["deployment"] == {"loopback": True, "policy_mode": "audit",
        "database_preserved": True, "workflow_reservations": 0, "shutdown": "complete",
        "environment": "isolated local Linux/WSL"}, "Browser or isolated deployment record differs")
    for filename in browser["screenshots"]:
        require((base / "screenshots" / filename).read_bytes().startswith(b"\x89PNG\r\n\x1a\n"), "Invalid screenshot")
    return {"allowlist_sha256": ALLOW_SHA, "development_paths": 55, "wsl": full,
            "focused_passed": 71, "dashboard_render_passed": 4, "chromium": browser,
            "pinned_install_and_matched_assets_reported": tests["installed_snapshot"]}


def performance(repo):
    evidence = read_json(repo / DEV / "performance.json")
    require(evidence["synthetic_rows"] == 12_000, "Unexpected workload size")
    median_rows = {}
    for name, route in (("baseline", "/api/events?limit=50"), ("candidate", "/api/event-page?limit=50")):
        workers = evidence["repetitions"][name]
        samples = [worker["queries"][0] for worker in workers]
        require(len(samples) == 5 and all(s["path"] == route and s["requests"] == 60 for s in samples),
                "Unexpected route or worker sample count")
        median_rows[name] = {"api_latency_ms": median(s["median_ms"] for s in samples),
                             "event_response_bytes": median(s["bytes"] for s in samples),
                             "combined_gzip_asset_bytes": sum(asset["gzip_bytes"] for asset in evidence["build"][name]),
                             "peak_worker_rss_kib": median(worker["peak_process_rss_kib"] for worker in workers)}
    before, after = median_rows["baseline"], median_rows["candidate"]
    change = {name: round(100 * (after[name] - before[name]) / before[name], 2) for name in before}
    return {"workers_per_version": 5, "rows_per_worker": 12000, "requests_per_query_per_worker": 60,
            "baseline": before, "candidate": after, "change_percent": change,
            "scope": "Raw Phase 5 endpoint versus authenticated, redacted Phase 6 endpoint; local ASGI workers.",
            "engineering_hypothesis": "partially_supported_within_local_scope"}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export_dir", type=Path)
    parser.add_argument("--repo", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--closure-backup", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    rows, source = candidate(args.repo, args.closure_backup)
    result = {"schema": "sentinel-phase6-closure-v1", "candidate": source,
              "development": development(args.repo), "native": native(args.export_dir, rows),
              "performance": performance(args.repo),
              "automated_review": "Mandatory archived evidence checks passed. See the acceptance matrix for the scoped decision."}
    formatted = json.dumps(result, indent=2, sort_keys=True) + "\n"
    if args.output:
        with args.output.open("x", encoding="utf-8") as stream:
            stream.write(formatted)
    else:
        print(formatted, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
