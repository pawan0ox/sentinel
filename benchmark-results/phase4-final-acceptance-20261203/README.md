# Phase 4 final acceptance evidence

Use the original successful archive from `Sentinel_evidence/phase4-corrected-20261203T054144Z-U3s9m9`. Obtain the archive and its exported `SHA256SUMS` from the owner. This package contains the archive checksum, a standard-library acceptance auditor, the independent gate and SQLite summary, the research and correction summary, and separate release and closure integrity inventories. It contains no raw archive or local database.

From the repository root, replay the audit against the preserved export. The auditor verifies the archive, extracts it into a fresh temporary directory, validates transfer lists and backup hashes, and reads SQLite directly. It checks that the archived WAL is empty before immutable readback. It compares the supporting rows, telemetry, source provenance and regenerated gates with the native report.

```bash
set -euo pipefail
cd /mnt/d/skills/Sentinel
package="$PWD/benchmark-results/phase4-final-acceptance-20261203"
export_dir=/mnt/d/skills/Sentinel_evidence/phase4-corrected-20261203T054144Z-U3s9m9
(cd "$package" && sha256sum -c SHA256SUMS)
sha256sum -c "$package/closure-integrity.sha256"
(cd "$export_dir" && sha256sum -c SHA256SUMS && sha256sum -c "$package/native-archive.sha256")
review=$(mktemp -d /tmp/phase4-closure-check-XXXXXX)
python3 -B "$package/recompute.py" "$export_dir" "$review/independent-acceptance.json"
cmp "$review/independent-acceptance.json" "$package/independent-acceptance.json"
```

The native-tested candidate manifest remains historical. The seven post-acceptance documentation edits have the tested bytes in the verified pre-closure backup. To verify all 173 entries against this mixed historical source state:

```bash
python3 - /mnt/d/skills/Sentinel_backups/Phase4_FinalClosure_PreChange_20261203T054417504655Z <<'PY'
from hashlib import sha256
from pathlib import Path
import sys

backup = Path(sys.argv[1])
manifest = Path("scripts/native_validation/phase4_native_smoke_corrective_candidate_20261203.sha256")
assert sha256(manifest.read_bytes()).hexdigest() == "0a13d3cb49a321ff3f04815d0bb8140656c9bba02c49d68a6a1d4664c71c78b1"
inventory = backup / "BACKUP_SHA256SUMS.txt"
assert sha256(inventory.read_bytes()).hexdigest() == "11da31766f9a07277293c376b599e3a72b1fb4714d5aabacc48e089652edf345"
before = dict(line.split("  ", 1)[::-1] for line in inventory.read_text().splitlines())
rows = manifest.read_text().splitlines()
assert len(rows) == 173
for line in rows:
    expected, name = line.split("  ", 1)
    path = backup / name if name in before else Path(name)
    assert sha256(path.read_bytes()).hexdigest() == expected, name
print("Verified 173 native-tested files using the active tree and seven preserved documents")
PY
```

The [research and lineage summary](research-and-lineage.json) recomputes classification metrics from the existing recorded predictions and throughput/delay medians from five recorded repetitions per profile. The prior [fixture evidence](../phase4-context-20261203/README.md) and [correction evidence](../phase4-native-smoke-correction-20261203/VERIFICATION.md) retain their own inventories. The failed native archive remains a separate externally held export. [Final acceptance report](../../docs/PHASE4_FINAL_ACCEPTANCE_REPORT.md) · [Release review](../../docs/PHASE4_FINAL_RELEASE_REVIEW.md)
