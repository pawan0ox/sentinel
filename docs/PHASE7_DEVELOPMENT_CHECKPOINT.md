# Phase 7 development checkpoint

**Closure addendum.** The owner later completed all 60 native timed trials and both 600-second segments. Independent analysis reproduced the public results and verified the Kali custody receipt. Phase 7 is accepted within its declared scope. The entries below retain the original development checkpoint. [Final review](PHASE7_FINAL_ACCEPTANCE_REPORT.md)

The accepted Phase 6 starting revision was supplied as `93cdf7731d33a0d6b035d6e8b1b9bd8a3049d81e`. The Phase 1–6 manifests, sealed results and excluded historical private files were retained. The working change introduces evaluation tooling, fixtures, tests and documentation. Production modules, default profiles, operator controls and existing tests retain their accepted bytes. Preserve all experiments, including earlier failed attempts, when continuing this phase.

## Evidence and status

| Gate | Development result |
| --- | --- |
| Protocol and attribution | Frozen before measurement. Exact live process attribution requires owned PID/starttime. Live file, socket and USB causality remains unestablished. |
| Workload and aggregation | All 80 randomized WSL worker rows completed. The independently recomputed summary matched byte for byte. All 61 monitored SQLite databases passed independent read-only checks. |
| Controlled quality | The frozen 144 detector and 80 policy scenarios reproduced their decisions. Contextual false positives and unjustified strongest recommendations decreased. Detector recall also decreased. |
| Stability and audit | Both 60-second managed segments completed with persisted restart and zero pending work. All 25 injected fault controls passed. No response workflows or recorded host actions in the monitored databases. |
| Regression | Focused 75 passed, one existing warning, 6.55 s. Full WSL 922 collected, 921 passed, one native CN_PROC namespace skip, one existing Starlette `httpx` warning, zero failures, 193.44 s, exit 0. |
| Native readiness | Plan-only schedule reproduced exactly. All 60 native timed trials, both 600-second segments, source verification, native preflight and separate fault and safety gates remain owner-operated. |

H1 is supported for the historical shared-collection comparison. H2 is inconclusive for the new comparison. H3 and H4 are supported for the constructed holdouts, including the detection recall trade-off. H5 is supported for the measured local WSL scope. H6 is partially supported by the short WSL and accepted injection evidence. Phase 7 acceptance remains pending native verification. Phase 8 can begin after independent review of the native evidence, final limitations and release scope.

An early focused run failed because its synthetic row lacked the new API-verification field. The test fixture was corrected without changing a gate. The original log and preliminary runs remain inside the private archive. Pilots are outside the five-block measurements. The exact public release inventory is independent of the native transfer manifest.

## Reproduce the development measurements

Run from the project root using the project Python environment. Keep the fresh result directory private on the WSL Linux filesystem. Live measurement opens real loopback listeners and requires the same socket permissions as the accepted Linux tests.

```bash
umask 077
work=$(mktemp -d /tmp/sentinel-phase7-reproduction-XXXXXX)
evidence=benchmark-results/phase7-development-20261203
sha256sum -c "$evidence/FROZEN_SHA256SUMS"
python -B -m scripts.phase7.controlled evaluate "$evidence/fixtures" --output "$work/controlled.json"
python -B -m scripts.phase7.analysis controlled "$work/controlled.json" "$work/controlled-analysis.json"
python -B -m scripts.phase7.campaign --mode wsl --out "$work/wsl"
python -B -m scripts.phase7.analysis live "$work/wsl/campaign-private.json" "$work/wsl-recomputed.json"
cmp "$work/wsl/summary.json" "$work/wsl-recomputed.json"
bash scripts/wsl-test.sh -q -rs tests/test_phase7_evaluation.py tests/test_phase3d7_delivery.py tests/test_phase4_behaviour.py tests/test_phase5_policy.py tests/test_phase6_operator.py
bash scripts/wsl-test.sh -q -rs
```

From the original checkout with historical archives present, `python -B -m scripts.phase7.historical "$work/historical.json"` independently recomputes the historical scope. Results from a fresh controlled replay can vary in stopwatch fields while counts and decisions should reproduce. For the supplied figures use Matplotlib 3.11.2 and NumPy 2.5.5 in a separate plotting environment and run `python -B -m scripts.phase7.figures "$evidence/wsl-summary.json" "$evidence/controlled-analysis.json" "$work/figures"`. No plot dependencies were added to Sentinel.

Review the [backup and exact release scope](../benchmark-results/phase7-development-20261203/PATH_INVENTORY.json), the [public evidence](../benchmark-results/phase7-development-20261203/README.md), the [research limitations](PHASE7_RESEARCH_LIMITATIONS.md) and the [owner-operated native campaign](PHASE7_NATIVE_EVALUATION_RUNBOOK.md).
