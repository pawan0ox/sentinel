"""Run on Kali against the retained session. Emit aggregate verification facts only."""

import argparse
from pathlib import Path
import json
import sqlite3
from contextlib import closing

from review import CANDIDATE, PRIVATE_INVENTORY, export, index, read, require, sha


def inspect(session):
    public, _ = export(session / "public-review")
    private = session / "PRIVATE_SHA256SUMS"
    require(sha(private) == PRIVATE_INVENTORY, "unexpected private inventory seal")
    files = index(private)
    names = {p.relative_to(session).as_posix() for p in (session / "campaign").rglob("*") if p.is_file()}
    names |= {p.name for p in session.iterdir() if p.is_file() and p != private}
    require(names <= files.keys() and all((session / name).is_file() for name in files), "private inventory membership mismatch")
    for name, checksum in files.items():
        rel = Path(name)
        path = session / rel
        require(not rel.is_absolute() and ".." not in rel.parts and not path.is_symlink() and session in path.resolve().parents,
                "unsafe inventory member")
        require(sha(path) == checksum, "private artifact checksum differs")
    source = session / "source"
    manifest = source / "scripts/native_validation/phase7_evaluation_candidate_20261203.sha256"
    source_files = index(manifest)
    require(sha(manifest) == CANDIDATE and len(source_files) == 244
            and all(sha(source / p) == digest for p, digest in source_files.items()), "private candidate differs")
    for name in ("source-before.log", "destination-before.log", "destination-after.log"):
        found = set((session / name).read_text().splitlines())
        require(all(f"{p}: OK" in found for p in source_files), "source verification log incomplete")
    plan = read(session / "campaign/planned.json")
    preflight = read(session / "campaign/native-preflight.json")
    require(plan["environment"]["uid"] > 0 and plan["candidate"] == {"entries": 244, "sha256": CANDIDATE}
            and not plan["smoke_only"] and preflight["exit"] == 0 and preflight["status"] == "complete"
            and preflight["result"]["status"]["connector"]["namespace_compatible"] is True, "preflight prerequisite failed")
    require((session / "exit.txt").read_text().splitlines() == ["orchestrator=0", "log=0"], "runner or log failed")
    result = read(session / "campaign/campaign-private.json")
    require(result["source_intact"] and result["source_hashes"] == plan["source_before"] == public["source_hashes"]
            and read(session / "campaign/summary.json") == public, "private source or public summary mismatch")
    campaigns = session / "campaign"
    monitored = [r for r in public["rows"] if r["readback"] is not None]
    db_rows = [(campaigns / r["run_id"] / "telemetry.sqlite", r) for r in monitored]
    db_rows.append((campaigns / "sustained.sqlite", public["sustained"][-1]))
    for db, row in db_rows:
        require(db.relative_to(session).as_posix() in files, "unsealed database")
        with closing(sqlite3.connect(db.as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
            require(conn.execute("PRAGMA quick_check").fetchall() == [("ok",)], "SQLite integrity failed")
            counts = {name: conn.execute(f"SELECT count(*) FROM {name}").fetchone()[0]
                      for name in ("events", "incidents", "detections", "policy_decisions", "response_workflows")}
            counts["recorded_host_actions"] = conn.execute(
                "SELECT count(*) FROM policy_decisions WHERE action='BLOCK' AND executed=1").fetchone()[0]
            require(counts == row["readback"]["counts"], "persisted counts differ")
    return {"schema": "sentinel-phase7-native-custody-v1", "private_inventory_sha256": sha(private),
            "verified_inventory_entries": len(files), "source_log_checks": 3, "candidate_entries": len(source_files), "candidate_sha256": CANDIDATE,
            "ordinary_user_verified": True, "cn_proc_preflight_verified": True, "orchestrator_and_logging_exit_zero": True,
            "private_databases_reopened": len(db_rows), "public_summary_sha256": sha(session / "public-review/summary.json")}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("session", type=Path)
    args = parser.parse_args()
    print(json.dumps(inspect(args.session.resolve()), indent=2, sort_keys=True))
