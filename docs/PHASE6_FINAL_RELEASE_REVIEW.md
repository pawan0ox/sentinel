# Phase 6 final release review

**Ready for owner scope inspection and selective staging.** Phase 6 is accepted for the managed local workspace, credential-bound review and simulated authorization, and native audit integration. This closure only changes documentation and evidence. The candidate manifest preserves the original tested source. The closure inventory reconciles documentation separately. [Final acceptance report](PHASE6_FINAL_ACCEPTANCE_REPORT.md)

## Owner pre-commit verification

Run the following from the repository and leave the published manifests unchanged.

```bash
cd /mnt/d/skills/Sentinel
development=benchmark-results/phase6-local-20261203
closure=benchmark-results/phase6-final-acceptance-20261203
backup=/mnt/d/skills/Sentinel_backups/Phase6_FinalAcceptance_PreChange_20261203T111052193378Z
native_export=/mnt/d/skills/Sentinel_evidence/sentinel-phase6-XxL2ye
(cd "$development" && sha256sum -c SHA256SUMS)
(cd "$closure" && sha256sum -c SHA256SUMS)
sha256sum -c "$development/CANDIDATE_SHA256SUMS"
sha256sum -c "$closure/release-integrity.sha256"
(cd "$backup" && sha256sum -c BACKUP_SHA256SUMS.txt)
scratch=$(mktemp -d /tmp/sentinel-phase6-owner-review-XXXXXX)
python3 -B "$closure/recompute.py" "$native_export" --closure-backup "$backup" \
  --output "$scratch/independent-acceptance.json"
cmp "$closure/independent-acceptance.json" "$scratch/independent-acceptance.json"
```

Review the actual branch and staging scope independently. Use only the paths in the [final exact-path allowlist](../benchmark-results/phase6-final-acceptance-20261203/RELEASE_ALLOWLIST.txt). Check for unrelated files and earlier experimental artifacts. Inspect the staged scope before committing. The closure did not inspect or change Git state.

## Publication and custody

The Phase 6 development allowlist remains unchanged. Its redacted evidence and explicitly labeled synthetic screenshots are included in the consolidated release. Raw WSL logs, native archives, private databases, generated credentials, operator registry, temporary directories, installed dependencies and generated frontend bundles are outside the allowlist. All 13 intentionally excluded Phase 5 private paths remain excluded and intact. The native digest and structured summaries can be published. Independent repetition of the native database queries requires separately authorized access to the private owner-held database.

The temporary native viewer credential exposed during the session is omitted from the release. The owner confirmed revocation exit code 0. A subsequent live authentication attempt on Kali remains untested.

Suggested commit message

```text
feat(dashboard): finalize Phase 6 managed workspace and native audit acceptance
```
