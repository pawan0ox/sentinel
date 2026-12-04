# Phase 6 local verification evidence

This package contains the WSL2 regression result, related test summary, dependency lock installation and frontend build records, local Chromium result and inspected screenshots, and the controlled API comparison. The screenshots are synthetic. The browser harness also checked isolated live audit startup and persistence under WSL2. Native Kali validation remains with the owner.

| Artifact | Use |
| --- | --- |
| `verification.json` and `wsl-full.txt` | Regression counts, source and method |
| `browser-verification.json`, `frontend-build.txt`, `dashboard-render.txt` | Browser, asset and dashboard evidence |
| `installed-versions.txt` | Fresh isolated deployment dependency versions |
| `screenshots/` | Overview, incident, exact process, health and narrow-layout states |
| `performance.json` | Five independent timing repetitions per version and production asset measurements |
| `CANDIDATE_SHA256SUMS`, `PATH_INVENTORY.json` | Candidate seal, baseline, backup and source changes |
| `RELEASE_ALLOWLIST.txt`, `SHA256SUMS` | Intended publication paths and package inventory |

The owner retains the raw development logs, including initial install, test import, browser assertion and performance harness attempts, outside the intended publication set. The WSL log here masks local account paths and test-child PIDs. No native or live telemetry screenshots, SQLite files, credentials, generated frontend output, dependency directories or browser profiles are in this package.

## Reproduction

```bash
phase6=benchmark-results/phase6-local-20261203
(cd "$phase6" && sha256sum -c SHA256SUMS)
sha256sum -c "$phase6/CANDIDATE_SHA256SUMS"
sha256sum -c scripts/native_validation/phase6_local_candidate_20261203.sha256
bash scripts/wsl-test.sh -q -rs
```

Build using `bash scripts/phase6/install.sh` in an isolated source directory. From that directory, run the local browser harness using the installed interpreter and an available Chromium executable.

```bash
work=$(mktemp -d /tmp/sentinel-browser-check-XXXXXX)
node scripts/phase6/verify_browser.mjs "$HOME/.venvs/sentinel-local/bin/python" "$(command -v chromium)" "$work/results"
```

If Chromium is already available from another local installation, supply its executable path instead. For the API comparison, build the old dashboard from the verified pre-change snapshot copied into a scratch directory and the Phase 6 dashboard from the candidate source. Run `python -B scripts/phase6/measure.py SNAPSHOT CANDIDATE OLD_DIST NEW_DIST` from the Sentinel development Python environment with its existing test dependencies. Workload and interpretation are in the [evaluation report](../../docs/PHASE6_EVALUATION_REPORT.md).
