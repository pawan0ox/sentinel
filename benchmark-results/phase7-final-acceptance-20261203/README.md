# Phase 7 reviewed native evidence

This package retains the exact sealed owner exports, independently recomputed public results, vector figures and release scope. The [acceptance report](../../docs/PHASE7_FINAL_ACCEPTANCE_REPORT.md) records the accepted scope after independent review of the owner's successful Kali custody receipt. Raw native databases, PID/starttime records, usernames, command-line telemetry, operator registry and private runtime logs remain on Kali.

| Evidence | Contents |
| --- | --- |
| `native-reviewed/` | Original export bytes, validated against its exact inventory. The checksum of the private native inventory is a provenance reference. |
| `native-custody/` | Exact receipt and its checksum. The owner verified 651 private inventory entries and 51 database readbacks on Kali. The independent review verified the receipt and its linkage to the sealed candidate and public summary. |
| `recomputed.json` and `review.py` | Source and matrix checks, reported safety and storage rechecks, exact capture, paired timing, controlled outcomes and sustained results. |
| `figures/` and `figures.py` | Native lifecycle, resource and sustained measures, and controlled detection and policy. The sustained chart shows sampled points and a restart. No live loss latency was measured. |
| `source-reconciliation.json` and `reconcile.py` | Original candidate restoration through the verified closure backup and exact release path audit. |
| `custody_receipt.py` | Owner-side, read-only verifier for the retained Kali session. It emits minimized verification facts and does not transmit the artifact list or raw data. |
| `RELEASE_ALLOWLIST.txt`, `RELEASE_SHA256SUMS` and `SHA256SUMS` | Exact staging scope, current-byte inventory and compact package checksum inventory. Release checks omit the two inventory files to avoid circular hashes. The package inventory additionally covers the release inventory. |

The scope review checked the development allowlist, the native projection's keys and configuration fields, textual artifacts and plots. Measured public data uses aggregate counters, bounded time series, run identifiers and checksums. Synthetic fixture labels remain public by design. Native private artifacts, the earlier private WSL archive, all 13 excluded Phase 5 artifacts and unrelated development data stay in their existing custody.

## Reproduce without running the workloads

Run from the repository root. A pin-compatible plotting environment with Matplotlib 3.11.2 can generate the supplied SVGs. The independent numeric verifier uses only the Python standard library. The historical recomputation also requires the previously retained Phase 1 and 2 archives.

```bash
final=benchmark-results/phase7-final-acceptance-20261203
work=$(mktemp -d /tmp/sentinel-phase7-review-XXXXXX)
(cd "$final" && sha256sum -c --strict SHA256SUMS)
(cd "$final/native-reviewed" && sha256sum -c --strict SHA256SUMS)
(cd "$final/native-custody" && sha256sum -c --strict SHA256SUMS)
python3 -B "$final/review.py" "$final/native-reviewed" "$work/recomputed.json"
cmp "$final/recomputed.json" "$work/recomputed.json"
python3 -B "$final/figures.py" "$final/native-reviewed/summary.json" "$work/recomputed.json" "$work/figures"
diff -rq "$final/figures" "$work/figures"
python -B -m scripts.phase7.historical "$work/historical.json"
cmp "$work/historical.json" benchmark-results/phase7-development-20261203/historical-recomputed.json
```

See the [release review](../../docs/PHASE7_FINAL_RELEASE_REVIEW.md) for the two-backup source reconciliation and exact publication checks. These commands do not repeat the Kali custody inspection or either workload campaign.
