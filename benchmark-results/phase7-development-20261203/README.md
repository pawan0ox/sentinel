# Phase 7 development evidence

This inventory separates accepted historical evidence, constructed Phase 7 holdouts, integrated WSL2 operation and the planned native matrix. The raw WSL output, owned identities, database contents and private runtime traces were retained outside the release paths. The native campaign has yet to run.

| Evidence | Contents |
| --- | --- |
| `FROZEN_SHA256SUMS`, `fixtures/` | Protocol and immutable labelled inputs sealed before evaluation. The freeze inventory uses repository-relative paths. |
| `native-plan.json`, `wsl-plan.json` | Seeds, randomized block order and tested or planned profiles. |
| `wsl-summary.json` | Minimized numeric trial rows, configurations, source hashes, paired estimates and restart/fault results. |
| `controlled-results.json`, `controlled-analysis.json` | Label, rule and recommendation outcomes by constructed scenario, with aggregate rates and persistence gates. |
| `historical-recomputed.json` | Independently recomputed scoped Phase 1–6 measures and archived input digests. |
| `sqlite-independent.json` | Independent read-only check of each monitored database, with only the numeric result published. |
| `focused-test.txt`, `full-wsl-test.txt` | Redacted final regression logs. The raw successes, exploratory pilots and unsuccessful development attempts remain in the private archive. |
| `figures/` | SVG plots generated from the numeric reports. |
| `PATH_INVENTORY.json`, `RELEASE_ALLOWLIST.txt` | Verified backup, evidence custody and exact intended publication scope. |
| `CANDIDATE_SHA256SUMS`, `SHA256SUMS` | Native candidate manifest seal and evidence package checksum inventory. |

## Reproduce

From the repository root, using the project's Python environment:

```bash
pkg=benchmark-results/phase7-development-20261203
sha256sum -c "$pkg/FROZEN_SHA256SUMS"
sha256sum -c "$pkg/CANDIDATE_SHA256SUMS"
sha256sum -c scripts/native_validation/phase7_evaluation_candidate_20261203.sha256
(cd "$pkg" && sha256sum -c SHA256SUMS)
python -B -m scripts.phase7.campaign --mode native --plan-only | cmp - "$pkg/native-plan.json"
python -B -m scripts.phase7.campaign --mode wsl --plan-only | cmp - "$pkg/wsl-plan.json"
```

Use the [methodology](../../docs/PHASE7_EXPERIMENTAL_METHODOLOGY.md) for experimental units and acceptance rules and the [development checkpoint](../../docs/PHASE7_DEVELOPMENT_CHECKPOINT.md) for the full reproduction commands. The native [owner runbook](../../docs/PHASE7_NATIVE_EVALUATION_RUNBOOK.md) stages a private ext4 session and exports only owner-reviewed summarized records.
