# Phase 5 policy study evidence

The held-out dataset contains 240 independently labelled incident scenarios with identical inputs supplied to the actual Phase 4 policy and Phase 5. It contains no live endpoint data. The development set contains 48 separate cases. The Phase 4 source was recovered from the verified 97-file pre-change backup and checked against its published candidate manifest before importing `PolicyEngine`. The two policies use the configurations and source digests recorded in each result.

| Evidence | Contents |
| --- | --- |
| `DATASET_SHA256SUMS` | Frozen development and held-out fixtures and predeclared evaluation protocol |
| `held-out-result.json` | Per-case decisions, derived counts, configurations, source hashes and ten process-level measurements |
| `development-result.json` | The earlier one-repetition development checkpoint and its source hashes |
| `safety-validation.json` | Targeted pytest verdicts covering response and authorization |
| `focused-final.log`, `wsl-full.log`, `dashboard-render.log`, `dashboard-build-final.log` | Final focused, full, and frontend results |
| `focused-attempt-*.log` | Preserved development runs, including a missing nested configuration check and a mistyped test path |
| `provenance.json` | Verified historical archive and candidate digests, Phase 5 backup location and inventory digest |
| `RELEASE_ALLOWLIST.txt` and `PATH_INVENTORY.json` | Intended selective release paths and exact before/after file inventory |
| `CANDIDATE_SHA256SUMS` | Independent seal for the Phase 5 source manifest |
| `SHA256SUMS` | Checksums for this compact package |

## Reproduction

```bash
cd /mnt/d/skills/Sentinel
evidence=benchmark-results/phase5-policy-20261203
snapshot=/mnt/d/skills/Sentinel_backups/Phase5_PreChange_20261203T062744418472Z
python_bin="${SENTINEL_VENV:-$HOME/.venvs/sentinel}/bin/python"
(cd "$evidence" && sha256sum -c SHA256SUMS && sha256sum -c DATASET_SHA256SUMS)
sha256sum -c "$evidence/CANDIDATE_SHA256SUMS"
sha256sum -c scripts/native_validation/phase5_policy_candidate_20261203.sha256
results=$(mktemp -d /tmp/sentinel-phase5-evaluation-XXXXXX)
"$python_bin" -B scripts/phase5/fixtures.py held_out "$results/held-out.json"
cmp "$results/held-out.json" "$evidence/held-out.json"
"$python_bin" -B scripts/phase5/evaluate.py "$snapshot" "$results/held-out.json" "$results/results.json"
bash scripts/wsl-test.sh -q -rs
```

Ask the repository owner for the pre-change snapshot if it is unavailable. Evaluation predicts recommendations only, including the mapped legacy audit BLOCK tier. Mock authorization and outcome evidence is separate. No native Phase 5 smoke or live response was executed. The owner-run native audit instructions are in the [runbook](../../docs/PHASE5_NATIVE_INTEGRATION_RUNBOOK.md). See the [evaluation report](../../docs/PHASE5_POLICY_EVALUATION_REPORT.md) for interpretation.
