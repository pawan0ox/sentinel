# Phase 6 independent acceptance evidence

This package verifies the original Phase 6 candidate and the owner-exported Kali audit evidence. It contains summaries and reproducible checks. The full native archive, database and operator registry stay in owner custody. The independent review parsed the owner-executed SQLite summary. Repeating those database queries requires separately authorized access to private Kali evidence.

| Artifact | Contents |
| --- | --- |
| `ACCEPTANCE_MATRIX.md` | Original requirements, decision, evidence sources and limits |
| `recompute.py` and `independent-acceptance.json` | Strict archive validation, archived-gate review, development verification and recomputed performance |
| `native-archive.sha256` | Checksum of the owner-held native export |
| `closure-inventory.json` | Documentation backup and original candidate reconciliation |
| `verification-summary.json` | Verified historical preservation, evidence provenance, review controls and limits |
| `release-reconciliation.json` and `RELEASE_ALLOWLIST.txt` | Exact release paths and intentional publication exclusions |
| `release-integrity.sha256` and `SHA256SUMS` | Source-relative release integrity and compact-package checksums |

From the repository root, verify the compact and original development evidence and the release inventory:

```bash
development=benchmark-results/phase6-local-20261203
closure=benchmark-results/phase6-final-acceptance-20261203
(cd "$development" && sha256sum -c SHA256SUMS)
(cd "$closure" && sha256sum -c SHA256SUMS)
sha256sum -c "$closure/release-integrity.sha256"
sha256sum -c "$development/CANDIDATE_SHA256SUMS"
```

To reproduce the independent review, request the owner’s archive and its checksum file, plus the pre-closure documentation backup. Run the exact commands in the [release review](../../docs/PHASE6_FINAL_RELEASE_REVIEW.md). The verifier creates a temporary private review directory and executes no runtime or benchmark. The native browser flags record manual observations and do not substitute for the separately archived WSL automation.

To assemble the tested source in a fresh checkout, copy the 215 manifest paths into a scratch directory. Use the verified pre-closure copies for the eight documents identified in `closure-inventory.json`. Copy the original manifest and its seal to their respective paths under that directory and verify them there. The manifest and original artifacts remain unchanged after documentation closure.
