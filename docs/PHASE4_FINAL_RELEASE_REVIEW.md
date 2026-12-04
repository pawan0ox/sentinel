# Phase 4 owner release review

The independently verified corrective Kali smoke closes Phase 4 in the declared experimental scope. The owner-selected branch `phase4-context-detection` and accepted Phase 3 commit `47020e0db92677eac4e42250c471d92d58ce6868` are owner-reported. No Git commands were executed for this closure, so the actual index and untracked state require owner inspection. [Acceptance report](PHASE4_FINAL_ACCEPTANCE_REPORT.md)

## Exact intended paths

The [release allowlist](../benchmark-results/phase4-final-acceptance-20261203/release-paths.txt) has **132 sorted, literal paths**. It merges the 103-path pilot allowlist and 18-path corrective allowlist with one overlapping smoke script. The union has 120 paths. Four closure documentation paths and eight compact evidence paths add 12 more. All paths exist in the repository. This is a path membership list based on the published development inventories. The owner reviews actual content before selecting hunks or paths.

The list preserves the controlled evaluation, original failure report, corrective reproduction and test logs, final provenance and reviewed source. It excludes raw archives, checkout backups, local SQLite files, extracted runs, dependency directories, browser profiles, caches, build output and unrelated historical files. The successful and unsuccessful raw exports remain outside the repository. The owner retains custody of both.

## Source and documentation integrity

The original Phase 4 manifest retains its 166 entries and SHA-256 `512d2546f114988ef69569084358c6a8fb2f6fa6c03b5d166501a9e1ad396699`. The corrective native-tested manifest retains 173 entries and SHA-256 `0a13d3cb49a321ff3f04815d0bb8140656c9bba02c49d68a6a1d4664c71c78b1`. The Phase 3 historical manifest retains SHA-256 `10605d2bfe2bdf2d0dbd9d4f9c2ca9ffc97436490b14ca7895a3174cd3c159ea`.

The verified seven-file closure backup is `/mnt/d/skills/Sentinel_backups/Phase4_FinalClosure_PreChange_20261203T054417504655Z`. Inventory SHA-256 `11da31766f9a07277293c376b599e3a72b1fb4714d5aabacc48e089652edf345`. All seven original copies match the corrective manifest. The other 166 corrective-candidate entries verify directly from the active tree. For the original Phase 4 manifest, use the closure backup for those seven documents and the earlier corrective pre-change backup for `scripts/phase4/native_smoke.py`. Its remaining 158 entries match the active files. The earlier Phase 3 and Phase 4 snapshots preserve the corresponding historical versions of documents updated before this closure.

Modified documents are `README.md`, `CHANGELOG.md`, `IMPLEMENTATION_STATUS.md`, `docs/IMPLEMENTATION_ROADMAP.md`, `docs/PHASE4_DEVELOPMENT_CHECKPOINT.md`, `docs/SENTINEL_TEAM_HANDOVER.md` and `docs/SENTINEL_HANDOVER_CHECKLIST.md`. The two new root documents are `docs/PHASE4_FINAL_ACCEPTANCE_REPORT.md` and this review. The separate [closure integrity inventory](../benchmark-results/phase4-final-acceptance-20261203/closure-integrity.sha256) checks these nine current files. It does not assign native-tested provenance to their new bytes.

## Owner review

Inspect the branch and actual index yourself before staging. Review the allowlist against the staged and unstaged content and keep unrelated work separate. The list may name a file already present on your branch with identical contents.

```bash
allowlist=benchmark-results/phase4-final-acceptance-20261203/release-paths.txt
git status --short --untracked-files=all
git diff --stat 47020e0db92677eac4e42250c471d92d58ce6868
git diff --cached --name-status
git diff --check
git --literal-pathspecs add --dry-run --pathspec-from-file="$allowlist"
```

After reviewing those results and the individual changes, use selective path staging or stage individual intended hunks in mixed files. Verify the staged set before committing.

```bash
git --literal-pathspecs add --pathspec-from-file="$allowlist"
git diff --cached --name-status
git diff --cached --check
```

Suggested commit message:

```text
feat(detection): finalize Phase 4 contextual pilot and native acceptance
```

The commit description can record the opt-in behavioural profile, controlled precision/recall trade-offs and the independent corrective smoke review. Phase 5 is ready for scope and evidence planning. Implementation requires approval and predeclared privacy, live attribution and safety gates.
