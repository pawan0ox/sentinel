# Phase 4 candidate record

- Manifest `scripts/native_validation/phase4_context_candidate_20261203.sha256`
- Entries 166
- SHA-256 `512d2546f114988ef69569084358c6a8fb2f6fa6c03b5d166501a9e1ad396699`
- Baseline `47020e0db92677eac4e42250c471d92d58ce6868` (owner-reported). Backup runtime files matched the historical Phase 3 manifest.
- Accepted Phase 3 native manifest SHA-256 `10605d2bfe2bdf2d0dbd9d4f9c2ca9ffc97436490b14ca7895a3174cd3c159ea`
- Backup `/mnt/d/skills/Sentinel_backups/Phase4_PreChange_20261203T033929993652Z`, 82 entries, inventory SHA-256 `d014f24915b6e3a53dd5db657512ea87af4ecdaa9c18e2da8f7a4feed0183e6f`
- 14 existing paths changed, 16 new production, fixture, test, frontend and documentation paths, one new manifest, and 72 evidence and release-review paths. [Exact inventory](file-inventory.json) · [Owner review allowlist](release-paths.txt)

All 166 manifest entries verified. The evaluated final production source hashes match the manifest files. Collectors, normalization, USEF, persistence, policy and response code match the backup and the accepted Phase 3 source. The candidate's manifest covers code, tests and primary documentation and fixtures. A separate SHA-256 inventory covers the local results and logs.

## Gates

| Gate | Outcome |
|---|---|
| Initial focused attempt | Interrupted at the first socket-dependent API test in the restricted run. Log and exit retained. |
| Socket-enabled focused suite | 86 passed in 5.58 s, one existing warning. |
| Expanded focused suite | First command referenced an absent test path and collected no tests. Corrected command passed 107 in 9.30 s, one existing warning. |
| Final full WSL regression | `bash scripts/wsl-test.sh -q -rs` collected 829, passed 828, skipped 1, failed 0, exit 0 in 164.32 s. The CN_PROC PID namespace mismatch explains the skip. The existing Starlette TestClient httpx deprecation was the sole warning. The earlier interrupted run is retained. |
| Dashboard | Two isolated renderer tests passed. The pre-existing platform-specific dependency directory lacked Linux Rollup. Locked dependencies installed in a fresh Linux scratch directory and Vite production build passed. |
| Headless browser | Contextual and legacy incident details rendered against the read-only local API, with expected score and evidence. Browser stderr shows headless WSL DBus/GPU messages. |
| End-to-end fixture demo | Six distinct contextual incident types persisted. The first attempt with coincident session epochs exposed a demo isolation issue and was preserved. |
| Native smoke preparation | Runbook Bash blocks, helper C syntax and Python imports checked. No native Kali smoke was run. |

The system-Python development attempt lacked the project dependencies. The approved WSL virtual environment successfully replayed the development and held-out fixtures. The held-out profile comparison and repeated performance records are in `held-out-final/result.json`. The earlier held-out measurements remain available. No Git operations, native tests or deployments occurred during this batch.

[Development checkpoint](../../docs/PHASE4_DEVELOPMENT_CHECKPOINT.md) · [Native runbook](../../docs/PHASE4_NATIVE_INTEGRATION_RUNBOOK.md)
