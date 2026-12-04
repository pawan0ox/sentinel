"""Verify the original source candidate using current files and the closure backup."""

import argparse
import json
from pathlib import Path

from review import CANDIDATE, DEV, MANIFEST, ROOT, export, index, read, require, sha


BACKUP_DIGEST = "e9095f5717673196d505414732e3815adbf8394034ace458fffe3744ec874f4b"
SUPPLEMENTARY_DIGEST = "ff681c32ab1a2946d1759924951c9a83d5ca860dee7cfe5e2f03c21853d7e6a3"
ORIGINAL_ALLOWLIST = "86d6ceef156a88bc4747e0116026795d08cd3c346aab7c803edb278729d89861"
PROVISIONAL_ALLOWLIST = "38463a7c1d67d106014e5547491097edc45af6733f9525df044ca67b63f2bf46"
ORIGINAL_PHASE5 = "fc67c99ac0d6e05d96b629d8d955d2e69d39ed052b01142d3fe070dc482c3452"
RECEIPT_DIGEST = "ff3e7a95ea4e64e36b822163ec2d1c26b52a1d41d491e3667bc28b12854e5779"


def verified_backup(backup, digest, count):
    inv = backup / "BACKUP_SHA256SUMS.txt"
    backed = index(inv)
    require(sha(inv) == digest and len(backed) == count
            and all(sha(backup / name) == checksum for name, checksum in backed.items()), "closure backup mismatch")
    return backed


def verified_receipt(folder):
    native, public_checksums = export(folder / "native-reviewed")
    receipt_dir = folder / "native-custody"
    require({p.name for p in receipt_dir.iterdir()} == {"receipt.json", "SHA256SUMS"}
            and all(p.is_file() and not p.is_symlink() for p in receipt_dir.iterdir()), "unexpected custody receipt inventory")
    receipt_path = receipt_dir / "receipt.json"
    require(index(receipt_dir / "SHA256SUMS") == {"receipt.json": RECEIPT_DIGEST}
            and sha(receipt_path) == RECEIPT_DIGEST, "custody receipt checksum mismatch")
    review = read(folder / "native-reviewed/review-status.json")
    expected = {"schema": "sentinel-phase7-native-custody-v1", "verified_inventory_entries": 651,
                "candidate_sha256": CANDIDATE, "candidate_entries": 244, "source_log_checks": 3,
                "private_databases_reopened": 51, "ordinary_user_verified": True, "cn_proc_preflight_verified": True,
                "orchestrator_and_logging_exit_zero": True, "private_inventory_sha256": review["private_inventory_sha256"],
                "public_summary_sha256": public_checksums["summary.json"]}
    receipt = read(receipt_path)
    require(receipt == expected and all(type(receipt[k]) is type(v) for k, v in expected.items()), "custody receipt evidence mismatch")
    require(sum(r["readback"] is not None for r in native["rows"]) + 1 == expected["private_databases_reopened"],
            "custody database count differs from projected monitored runs and the sustained database")
    return receipt


def reconcile(backup, supplementary):
    backed = verified_backup(backup, BACKUP_DIGEST, 11)
    supplemented = verified_backup(supplementary, SUPPLEMENTARY_DIGEST, 21)
    folder = Path(__file__).resolve().parent
    provisional = supplementary / folder.relative_to(ROOT)
    provisional_allow = provisional / "RELEASE_ALLOWLIST.txt"
    old_paths = provisional_allow.read_text().splitlines()
    require(sha(provisional_allow) == PROVISIONAL_ALLOWLIST and len(set(old_paths)) == len(old_paths) == 73,
            "provisional allowlist mismatch")
    for name, checksum in index(provisional / "RELEASE_SHA256SUMS").items():
        original = (supplementary if name in supplemented else ROOT) / name
        require(sha(original) == checksum, f"provisional release bytes unavailable: {name}")
    receipt = verified_receipt(folder)
    candidate = index(MANIFEST)
    require(sha(MANIFEST) == CANDIDATE and len(candidate) == 244, "original candidate manifest mismatch")
    changes = {}
    for name, expected in candidate.items():
        now = sha(ROOT / name)
        if now != expected:
            if backed.get(name) == expected:
                checkpoint = backup.name
            else:
                require(supplemented.get(name) == expected, f"unbacked candidate drift: {name}")
                checkpoint = supplementary.name
            changes[name] = {"original_sha256": expected, "closure_sha256": now, "backup": checkpoint}
    for name in backed:
        require(sha(ROOT / name) != backed[name], f"planned document unchanged: {name}")
    prior = (DEV / "RELEASE_ALLOWLIST.txt").read_text().splitlines()
    require(sha(DEV / "RELEASE_ALLOWLIST.txt") == ORIGINAL_ALLOWLIST and len(set(prior)) == len(prior) == 47,
            "original development allowlist changed")
    phase5 = ROOT / "benchmark-results/phase5-policy-20261203/SHA256SUMS"
    prior5 = read(ROOT / "benchmark-results/phase5-final-acceptance-20261203/release-reconciliation.json")
    hash5 = {Path(name).name: checksum for name, checksum in index(phase5).items()}
    hash5["SHA256SUMS"] = ORIGINAL_PHASE5
    hash5["RELEASE_ALLOWLIST.txt"] = prior5["original_development_allowlist_sha256"]
    excluded = prior5["excluded_original_paths"]
    require(len(excluded) == 13 and all(sha(ROOT / name) == hash5[Path(name).name] for name in excluded), "Phase 5 exclusions drifted")
    allow = folder / "RELEASE_ALLOWLIST.txt"
    paths = allow.read_text().splitlines()
    require(paths == sorted(set(paths)) and set(prior) <= set(old_paths) <= set(paths)
            and not set(paths).intersection(excluded), "release scope mismatch")
    for name in paths:
        p = ROOT / name
        require(not Path(name).is_absolute() and ".." not in Path(name).parts and not any(c in name for c in "*?[]")
                and p.is_file() and not p.is_symlink() and ROOT in p.resolve().parents, "unsafe or missing release path")
    existing = set(backed).union(read(DEV / "PATH_INVENTORY.json")["existing_modified"]) - set(read(DEV / "PATH_INVENTORY.json")["introduced"])
    require(existing <= set(paths), "existing path lost from release scope")
    return {"candidate_sha256": CANDIDATE, "candidate_entries": len(candidate), "current_candidate_matches": len(candidate) - len(changes),
            "restored_original_bytes_from_backup": changes, "closure_backup_name": backup.name, "closure_backup_inventory_sha256": BACKUP_DIGEST,
            "closure_backup_entries": len(backed), "original_development_paths_retained": len(prior), "verified_unchanged_phase5_private_paths": len(excluded),
            "supplementary_backup_name": supplementary.name, "supplementary_backup_inventory_sha256": SUPPLEMENTARY_DIGEST,
            "supplementary_backup_entries": len(supplemented), "provisional_release_paths_retained": len(old_paths),
            "native_custody_receipt_sha256": RECEIPT_DIGEST, "native_private_inventory_verified_locally_entries": receipt["verified_inventory_entries"],
            "release_allowlist_sha256": sha(allow), "release_paths": len(paths), "existing_modified_paths": sorted(existing),
            "introduced_paths": sorted(set(paths) - existing)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backup", type=Path)
    parser.add_argument("supplementary_backup", type=Path)
    args = parser.parse_args()
    print(json.dumps(reconcile(args.backup, args.supplementary_backup), indent=2, sort_keys=True))
