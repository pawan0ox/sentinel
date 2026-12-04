# Phase 7 native owner campaign

The native campaign completed and passed review, including the verified Kali custody receipt. This runbook preserves the original execution procedure for reproducibility. [Final acceptance](PHASE7_FINAL_ACCEPTANCE_REPORT.md)

The campaign requires an ordinary Kali account, native CN_PROC compatibility, sufficient memory and space, and a private ext4 directory. The reference machine had four vCPUs and approximately 6 GiB RAM. The runner records the actual environment. It refuses WSL and fails preflight if the native connector cannot pass its namespace self-test. No actual response is executed and no external destination is used by any workload.

## Prepare and inspect the frozen candidate

On WSL, verify both the manifest seal and the development evidence checksum inventory before copying. The native candidate includes the plan, protocols, evaluation source, accepted test dependencies and runtime source. This is a new manifest. The Phase 1–6 manifests remain historical.

```bash
cd /mnt/d/skills/Sentinel
sha256sum -c benchmark-results/phase7-development-20261203/CANDIDATE_SHA256SUMS
sha256sum -c scripts/native_validation/phase7_evaluation_candidate_20261203.sha256
(cd benchmark-results/phase7-development-20261203 && sha256sum -c SHA256SUMS)
```

On Kali, use an already compatible Python environment or provision an ordinary-user venv. Network access may be needed to install pinned dependencies. The timed campaign generates loopback traffic only. No frontend build is necessary for the test: the managed profile exercises the actual authenticated API with dashboard-shaped requests. Phase 6's audited Chromium results remain separate browser evidence.

```bash
cd /media/sf_Sentinel
export SENTINEL_VENV="$HOME/.venvs/sentinel-phase7"
python3 -m venv "$SENTINEL_VENV"
"$SENTINEL_VENV/bin/python" -m pip install -r requirements-dev.txt -c scripts/phase6/python-constraints.txt
"$SENTINEL_VENV/bin/python" -m pip check
bash scripts/phase7/run-native.sh --plan-only
```

Review the plan with the owner. It specifies **60 randomized timed trials** (six profiles × two intensities × five blocks), one short native connector preflight, two 600-second segments at five-second cadence with a restart, one accepted synthetic loss suite and a bounded targeted control suite. Allow at least 30–40 minutes including setup and trials. The optional 1–2 hour soak is outside the acceptance gate. It requires a separate declared run and resource budget.

## Run and monitor

```bash
bash scripts/phase7/run-native.sh --run
```

The wrapper creates a fresh directory under the native user's home, verifies the share, transfers the exact manifest into a local source directory and verifies the destination. It logs environment and dependency checks, then runs the preflight, controlled blocks, sustained restart and fault controls, and reverifies source. The console prints run IDs and progress. Monitor the printed session's `progress.log` from another terminal if desired. This requires no interaction during a sustained segment.

Native resource admission uses the unchanged frozen limits, including at least 512 MiB available and 2 GiB free, a load allowance of twice the online CPUs with bounded initial recovery, worker RSS of 512 MiB, database and sidecar size of 128 MiB, and at most 512 sampled descriptors. The timed watchdog is 30 seconds per short trial, plus the declared duration for a sustained segment. Ctrl+C interrupts the supervisor, which terminates the evaluation-owned process group with bounded cleanup. Preserve the printed private directory even on interruption. Known failures, skipped rows and partial logs are evidence. If the wrapper stops before projection, review the private evidence before deciding on any rerun.

## Mandatory checks and reviewed export

Require the exact source and evidence seals, a passing CN_PROC preflight, all 60 eligible matrix cells, both completed sustained segments, restored counts on restart, SQLite integrity, zero pending at shutdown, zero workflow reservations or recorded executed host responses, valid identity/denominator aggregation, and passing targeted and accepted synthetic fault controls. Review the prior synthetic quality tests and complete WSL regression from the same candidate. Any source drift, failed gate or missing evidence keeps native acceptance open. Scientific direction or effect size is never a validity gate.

The wrapper independently recomputes the aggregate and produces `public-review` beside the private checksum inventory. Check `review-status.json` and examine the minimized `summary.json` before export. Raw databases, actor names, command lines, paths and ground-truth PIDs remain in local custody. From the **printed session directory**, use the following after review:

```bash
set -euo pipefail
session=$(pwd -P)
test -f "$session/public-review/review-status.json"
(cd "$session/public-review" && sha256sum -c SHA256SUMS)
target="/media/sf_SentinelEvidence/${session##*/}-reviewed"
mkdir "$target"
cp "$session/public-review/SHA256SUMS" "$session/public-review/"*.json "$target/"
(cd "$target" && sha256sum -c SHA256SUMS)
```

Export failure summaries if needed, with their failed or incomplete classification intact. Keep the local private evidence and its inventory for independent review. A zero exit from the wrapper does not confer production approval.
