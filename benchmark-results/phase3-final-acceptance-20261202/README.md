# Compact Phase 3 acceptance evidence

The accepted session is `phase3-final-resource-20261202T125827Z-77F9ji`. Its full invocation is `phase3d8-20261202T125957Z-czt3dpdm` and its plan-only invocation is `phase3d8-20261202T125937Z-lyo9hkea`. Ask the owner for the original `final-native-evidence.tar.gz` and `SHA256SUMS` from that exact session. Keep the raw archive outside the repository.

This package includes the independent aggregate compressed without losing fields, raw-derived quantitative summary, offline audit script and reference checksums. The absolute collector path differs between fresh aggregations. The audit normalizes that one location field while comparing all values. No experiment or live telemetry is initiated by these commands. Use the standard repository Python environment. Run from the repository root in WSL2 or Linux.

```bash
set -euo pipefail
package="$PWD/benchmark-results/phase3-final-acceptance-20261202"
export_dir=/mnt/d/skills/Sentinel_evidence/phase3-final-resource-20261202T125827Z-77F9ji
(cd "$package" && sha256sum -c SHA256SUMS)
(cd "$export_dir" && sha256sum -c SHA256SUMS)
(cd "$export_dir" && sha256sum -c "$package/archive.sha256")
analysis=$(mktemp -d /tmp/sentinel-phase3-review-XXXXXX)
mkdir "$analysis/session"
python3 - "$export_dir/final-native-evidence.tar.gz" "$analysis/session" <<'PY'
from pathlib import PurePosixPath
import sys
import tarfile

with tarfile.open(sys.argv[1]) as archive:
    names = set()
    for member in archive:
        name = PurePosixPath(member.name)
        if name in names or name.is_absolute() or '..' in name.parts or not (member.isdir() or member.isreg()):
            raise SystemExit(f"Unexpected archive entry: {member.name}")
        names.add(name)
    archive.extractall(sys.argv[2], filter="data")
PY
full="$analysis/session/results/phase3d8-20261202T125957Z-czt3dpdm"
plan="$analysis/session/results/phase3d8-20261202T125937Z-lyo9hkea"
cmp "$full/SHA256SUMS" "$package/native-invocation.sha256"
cmp "$plan/SHA256SUMS" "$package/plan-only.sha256"
(cd "$full" && sha256sum --quiet -c SHA256SUMS)
(cd "$plan" && sha256sum --quiet -c SHA256SUMS)
(cd "$analysis/session/kali-backup" && sha256sum --quiet -c ../kali-backup.sha256)

python3 -B scripts/native_validation/phase3d8_native_runner.py --mode aggregate \
  --experiment-dir "$full" --report "$analysis/independent-acceptance.json"
python3 -B "$package/recompute.py" "$analysis/session" \
  "$analysis/independent-acceptance.json" "$analysis/quantitative-summary.json"
cmp "$analysis/quantitative-summary.json" "$package/quantitative-summary.json"
```

Python versions without the tarfile data filter should use the tested WSL2 environment. The audit uses the established benchmark evaluator for lifecycle scoring and independently cross-checks commands, raw records, SQL readback, admission decisions and anchor verification. The latency statistics use nearest rank. Metadata correctness uses eligible records only. All full campaign row statistics are preserved in the compressed aggregate.

The post-acceptance checksums for seven edited and two new root documentation files are in `closure-documentation.sha256`. Verify these from the repository root with `sha256sum -c "$package/closure-documentation.sha256"`. These files have separate provenance from the native-tested manifest. The full list of proposed release paths is `release-paths.txt`. [Final report](../../docs/PHASE3_FINAL_ACCEPTANCE_REPORT.md) · [Owner review](../../docs/PHASE3_FINAL_RELEASE_REVIEW.md)
