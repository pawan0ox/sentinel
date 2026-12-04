"""Seal private native evidence and stage just the independently recomputed public projection."""
import argparse
from pathlib import Path

from .analysis import analyze_campaign
from .common import digest, read, write


def stage(session, destination, candidate_sha256, exit_code, source_verified):
    raw = session / "campaign"
    private_index = session / "PRIVATE_SHA256SUMS"
    files = [path for path in raw.rglob("*") if path.is_file()] if raw.is_dir() else []
    files += [p for p in session.iterdir() if p.is_file()]
    with private_index.open("x") as stream:
        for path in sorted(files):
            if path.is_symlink():
                raise ValueError("unexpected link in private evidence")
            stream.write(f"{digest(path)}  {path.relative_to(session).as_posix()}\n")
    destination.mkdir()
    proof = {"candidate_manifest_sha256": candidate_sha256, "exit": exit_code,
             "postrun_source_verified": source_verified, "private_inventory_sha256": digest(private_index),
             "review": "requires owner inspection", "mandatory_campaign_pass": False}
    result = raw / "campaign-private.json"
    if result.is_file():
        summary = analyze_campaign(read(result))
        if summary != read(raw / "summary.json") or summary["mode"] != "native":
            raise ValueError("independent aggregation did not reproduce a native summary")
        proof["mandatory_campaign_pass"] = exit_code == 0 and source_verified and summary["engineering_pass"]
        write(destination / "summary.json", summary)
    write(destination / "review-status.json", proof)
    with (destination / "SHA256SUMS").open("x") as stream:
        for path in sorted(destination.glob("*.json")):
            stream.write(f"{digest(path)}  {path.name}\n")
    return 0 if proof["mandatory_campaign_pass"] else 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("session", type=Path)
    parser.add_argument("destination", type=Path)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--exit", type=int, required=True)
    parser.add_argument("--source-verified", action="store_true")
    args = parser.parse_args()
    return stage(args.session, args.destination, args.candidate, args.exit, args.source_verified)


if __name__ == "__main__":
    raise SystemExit(main())
