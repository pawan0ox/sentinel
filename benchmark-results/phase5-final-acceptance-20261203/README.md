# Phase 5 final acceptance evidence

The independent reviewer reopened the native SQLite database in immutable, read-only mode after verifying that the WAL was empty. It recomputed 11 mandatory gates from the extracted archive, confirmed the exact owned SEN-103 relationship, and reproduced the stored observation recommendation. The checked results distinguish native audit activity from controlled simulation and actual containment.

| Artifact | Contents |
| --- | --- |
| `native-archive.sha256` | Verified digest of the original 52,692-byte export |
| `independent-acceptance.json` | Gates, native source checks, exact owned evidence, SQLite integrity, policy decision, telemetry and recomputed policy comparison |
| `verification-summary.json` | Scope and results of the previously completed WSL2 and dashboard checks, plus checks of the independent verifier |
| `preservation.json` | Verified Phase 3 and Phase 4 manifest and archive digests |
| `development-public.sha256` | Integrity for the original reproducible Phase 5 research and test artifacts included in the release |
| `closure-documentation.json` | Candidate versus closure hashes for seven updated documents and the sealed owner backup inventory |
| `release-reconciliation.json` | Original allowlist and exact path dispositions, including publication exclusions |
| `RELEASE_ALLOWLIST.txt` | Exact paths for owner review and selective staging |
| `closure-integrity.sha256` and `SHA256SUMS` | Intended release and compact-package checksums with no self-reference |
| `recompute.py` | Independent standard-library verifier |

## Verify from the repository

```bash
closure=benchmark-results/phase5-final-acceptance-20261203
(cd "$closure" && sha256sum -c SHA256SUMS)
sha256sum -c "$closure/closure-integrity.sha256"
sha256sum -c "$closure/development-public.sha256"
sha256sum -c benchmark-results/phase5-policy-20261203/CANDIDATE_SHA256SUMS
```

The release includes a subset of the original [development evidence](../phase5-policy-20261203/README.md). The development README also describes the complete owner-held package. Public readers can use `development-public.sha256` to verify the included subset. The owner preserves the original development checksum list and logs intact.

## Recompute from the owner-held archive

Request the two original export files as a pair and the closure document backup if you need independent raw evidence review. They remain outside source control. The verifier extracts into a fresh temporary directory and checks the current candidate bytes or the verified pre-change document copies. Use Python 3.12 or newer for the archive extraction filter.

```bash
closure=benchmark-results/phase5-final-acceptance-20261203
native_export=/mnt/d/skills/Sentinel_evidence/phase5-audit-20261203T070912Z-nP4FcS
doc_backup=/mnt/d/skills/Sentinel_backups/Phase5_FinalAcceptance_PreChange_20261203T071614686381Z
out=$(mktemp -d /tmp/sentinel-phase5-independent-XXXXXX)
(cd "$native_export" && sha256sum -c SHA256SUMS)
(cd "$doc_backup" && sha256sum -c BACKUP_SHA256SUMS.txt)
python3 -B "$closure/recompute.py" "$native_export" --closure-backup "$doc_backup" \
  --output "$out/independent-acceptance.json"
cmp "$closure/independent-acceptance.json" "$out/independent-acceptance.json"
```

To reconstruct the tested source, copy exactly the 194 manifest paths into a fresh directory, using the verified backup for the seven paths identified in `closure-documentation.json`. Copy the original manifest and its seal and verify from that directory. Recalculation never performs a workload, modifies the original archive or accesses an enforcement executor. The public summary omits raw command lines, unrelated process records, filesystem and group details, and local usernames from developer logs. [Final acceptance](../../docs/PHASE5_FINAL_ACCEPTANCE_REPORT.md)
