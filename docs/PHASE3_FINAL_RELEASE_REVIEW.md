# Phase 3 owner release review

The last reported committed baseline is `5fa98dd` (`feat(telemetry): finalize Phase 3D.5 collector concurrency, instrumentation and native evaluation`). The release allowlist is an inventory of intended paths derived from manifests, backups, prior reports and this closeout. The owner must inspect the actual working tree and index before staging. No Git command was run during the closure.

## Scope of the allowlist

The exact path list lives in [release-paths.txt](../benchmark-results/phase3-final-acceptance-20261202/release-paths.txt). It includes:

- Production changes from Phase 3D.6–3D.7 in `sentinel/` covering collector transport diagnostics, provenance and continuity, identity-safe normalization, Context, detection, managed delivery, policy, runtime and storage.
- Phase 3D.6–3D.8 validation code, paired timing and paced-concurrency test corrections, targeted tests and historical candidate manifests. Source paths already present with the intended content may show no difference.
- Architecture, status, development checkpoint, methodology, runbook, final report and handover documentation.
- The final compact evidence package and the preceding resource-recovery verification package, whose logs back the final WSL2 result.

The source inventory compares against the complete `Phase3D6_20261130T094236Z` checkpoint, which already contains early 3D.6 work. The review adds early 3D.6 paths explicitly using the batch changelogs, the pre-Batch-1 snapshot, and the historical batch manifests and tests. It also adds documented files outside the final candidate manifest. The historical manifest includes unchanged operational dependencies, so its entire file set is not a proposed commit. The allowlist covers path membership only. Review file content and unrelated changes within those paths before staging.

Keep raw native archives, backups, scratch extraction, caches, temp drivers, run databases and unselected exploratory evidence out of the release. Earlier detailed regression and synthetic development packages remain archival evidence. If already versioned, preserve them. Otherwise review separately before inclusion. The previously reported unrelated paths remain outside the allowlist:

- `benchmark-results/reference-2026-11-16-collection-paired/`
- `benchmark-results/reference-2026-11-18-collection-paired/`
- `benchmark-results/reference-2026-11-24-collection-paired/summary-full.md`
- `docs/PHASE3D2_NATIVE_VALIDATION_REPORT.md`
- `docs/PHASE3D_NATIVE_VALIDATION_PLAN.md`

The last two documents can be retained as optional research references. This release does not require either untracked path.

## Separate native-tested and closure provenance

The unchanged native-tested manifest has 147 entries and SHA-256 `10605d2bfe2bdf2d0dbd9d4f9c2ca9ffc97436490b14ca7895a3174cd3c159ea`. The closure modified seven of its documentation entries only. The other 140 paths, including all production, validation and test sources, match it byte for byte.

The seven originals are backed up in `/mnt/d/skills/Sentinel_backups/Phase3_FinalClosure_PreChange_20261202T132605881056Z`. Its `BACKUP_SHA256SUMS.txt` has SHA-256 `95b9671fc236b7c823182003a4af9d3f1271a054c384d544e51b24fc3b60219f`. Use that backup and the active source to reproduce the exact file content in the historical 147-entry manifest. The accepted manifest was neither regenerated nor edited. [Closure documentation inventory](../benchmark-results/phase3-final-acceptance-20261202/closure-documentation.sha256)

## Owner-operated review and staging

Run the following yourself from the repository root to inspect scope and existing staging. An unexpected staged path should be reviewed before adding any Phase 3 changes.

```bash
allowlist=benchmark-results/phase3-final-acceptance-20261202/release-paths.txt
git status --short --untracked-files=all
git diff --stat 5fa98dd
git diff --cached --name-status
git diff --name-status
git diff --check
```

Inspect each proposed diff, including new files that status lists as untracked. For a mixed file, review and stage individual intended hunks using `git add -p -- path` in place of the bulk add. Once the allowlist and existing index are fully reviewed, using literal pathspecs avoids matching paths by wildcard.

```bash
git --literal-pathspecs add --dry-run --pathspec-from-file="$allowlist"
git --literal-pathspecs add --pathspec-from-file="$allowlist"
git diff --cached --name-status
git diff --cached --check
git diff --cached --stat
```

Commit only after comparing the staged list and content to the review scope. The owner decides whether to create a release or push.

## Suggested commit

`feat(telemetry): finalize Phase 3 native reliability and handover`

Suggested body:

> Preserve exact process identity and continuity across collector recovery, USEF
> delivery, context, incidents and persistence. Close Phase 3 with isolated native
> validation, bounded post-regression resource recovery and independent evidence review.
>
> Record 39 valid native workload rows and two passing controlled campaigns on
> four-CPU Kali. Keep the tested candidate manifest distinct from closure docs.
> Document measured ENOBUFS and same-identity recovery, residual uncertainty,
> reproducibility and the Phase 4 onboarding baseline.

Suggested milestone summary: **Phase 3 accepted under its controlled native scope.** Native regression, live process lifecycle and loss recovery, two controlled kernel-to-SQLite detection paths, and bounded stability were verified on one four-CPU Kali VM. Native PID reuse, six-hour soak, historical reconstruction and production deployment remain outside the demonstrated claims.
