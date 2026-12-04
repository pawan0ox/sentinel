# Phase 4 evaluation and gates

The baseline is the verified pre-change source snapshot. The Phase 3 commit ID is owner-reported. The candidate and baseline consume identical immutable normalized receipts. `development.json` has 72 cases and `held-out.json` has 210. Commands below use the WSL virtual environment and create new outputs. Evaluation starts no live collector or network traffic.

```bash
cd /mnt/d/skills/Sentinel
source_dir=benchmark-results/phase4-context-20261203
baseline=/mnt/d/skills/Sentinel_backups/Phase4_PreChange_20261203T033929993652Z
py="$HOME/.venvs/sentinel/bin/python"
(cd "$baseline" && sha256sum --quiet -c BACKUP_SHA256SUMS.txt)
(cd "$source_dir" && sha256sum --quiet -c SHA256SUMS)
sha256sum -c "$source_dir/predeclared-protocol.sha256"
fresh=$(mktemp -d /tmp/sentinel-phase4-replay-XXXXXX)
"$py" -B scripts/phase4/fixtures.py held_out "$fresh/held-out.json"
cmp "$fresh/held-out.json" "$source_dir/held-out.json"
"$py" -B scripts/phase4/evaluate.py --baseline "$baseline" --dataset "$fresh/held-out.json" \
  --output "$fresh/evaluation" --repetitions 5
```

Use `held-out-final/result.json` as the final quantitative record. It includes exact source hashes, configuration digests, per-scenario predictions, per-family results and the performance distributions. The original held-out replay remains available for comparison. Retain unsuccessful test and build logs. Timing, UUIDs on persisted demo incidents and absolute paths vary on replay. The offline evaluator compares semantic predictions and scores across repetitions.

See the [methodology](../../docs/PHASE4_EXPERIMENTAL_METHODOLOGY.md), [report](../../docs/PHASE4_DETECTION_EVALUATION_REPORT.md) and [development checkpoint](../../docs/PHASE4_DEVELOPMENT_CHECKPOINT.md).
