# Phase 6 final acceptance

**Accepted on 2026-12-03 within the declared managed local audit, investigation and simulation-accountability scope.** The WSL and automated browser gates are complete. Independent review of the owner-operated Kali export established successful manifest transfer, installation, authenticated local deployment, native process connector compatibility, persistence and clean shutdown. Native individual page coverage remains partial. The original automated browser gate was satisfied separately by Chromium in WSL.

## Candidate and evidence lineage

The owner-reported Phase 5 starting revision is `c8b7a645de62ccdb1d440fbc972b382c0c91a578`. Source identity was reviewed through file checksums. The 215-entry Phase 6 candidate manifest SHA-256 is `9045453078b5d4ca0904f3d017180d62fedbe0ee6d07a60eb078001e620ed160`. Source share and destination verification logs match that manifest, including the post-run destination record. The transfer contained 217 paths, including the manifest and its seal. No executable, deployment script, production frontend source or tests changed during closure. A fresh reconstruction with the eight verified pre-closure documents matched all 215 entries. Historical manifests and evidence remain in their original custody. [Candidate reconciliation](../benchmark-results/phase6-final-acceptance-20261203/closure-inventory.json)

The archive from `sentinel-phase6-XxL2ye` is **4,226 bytes**. Its SHA-256 is `2f7b81d37447f84c449ecd1533908a86c7bd647fbade8dd7df8d294d61a566e1`. Its 11 regular files were exactly the expected evidence and checksum inventory. All ten internal checksums matched after safe extraction into a fresh private review location. [Independent results](../benchmark-results/phase6-final-acceptance-20261203/independent-acceptance.json)

## Native audit deployment

The archived environment records Kali kernel `6.16.8+kali-amd64`, an ordinary user with UID 1000, four CPUs, approximately 5.9 GiB RAM, Python 3.14.7, Node.js v24.22.2, npm 12.2.2 and a local ext4 filesystem. The initial owner-reported prerequisite check stopped at missing npm. The owner installed npm and used a fresh candidate session. Installer exit `0` and the functional dashboard support the successful native build and startup. Fully offline installation is unverified.

The managed server launched on IPv4 loopback port 8765 in audit mode. The archived status result reports that the unauthenticated request was rejected, the authenticated runtime was active, and native CN_PROC namespace compatibility was true. It reported **15,502 connector observations** and **15,883 stored events**. Those counters measure different stages and may include different sources. They provide no guarantee of complete delivery, zero event loss, or full collector attribution.

The owner confirmed browser sign-in and general exploration. The unchanged browser log records affirmative sign-in, overview, live events and runtime health flags. The individual page flags are manual self-reports. This is sufficient for the native access gate. Detailed route and interaction evidence comes from the automated WSL browser checks. [Acceptance matrix](../benchmark-results/phase6-final-acceptance-20261203/ACCEPTANCE_MATRIX.md)

## Persistence, shutdown and credentials

The archived owner-run read-only SQLite summary records `quick_check=ok`, **18,736** final events, **0** simulation workflows and **0** recorded executed BLOCK decisions. The final SQLite count is 2,853 above the earlier API count. Shutdown was `complete` and collector, fabric and storage pending counts were all zero. Independent review verified these exported values against the expected gates. The original database and operator registry remain private on Kali. Independent review had access to the query summary only. Recorded decision counts cannot establish the absence of every operating-system side effect. Real containment was outside the exercise.

An initial shutdown-verification wrapper had a shell heredoc formatting error. The corrected read-only check completed without restarting Sentinel. An initial export confirmation mismatch stopped before archiving. The subsequent export-only command succeeded. These owner-reported procedural events establish no runtime defect.

The temporary viewer credential was exposed in private conversation and has been omitted from the release. The owner confirmed successful execution of revocation after shutdown and export, with exit code 0. Subsequent live authentication rejection was not tested on Kali. The managed registry retains pseudonymous credential identities and role capabilities. Separate analyst and approver credentials do not prove that two distinct people participated. The compatibility launchers retain their earlier local access model. [Managed API and credential handling](PHASE6_API_SECURITY_MODEL.md)

## Local testing and engineering findings

The accepted WSL2 regression recorded **911 passed, zero failed, one expected native PID namespace skip and one existing Starlette warning** out of 912 tests in **168.85 seconds**. The focused suite passed 71 tests. Four render tests passed, and the clean pinned production build reproduced the browser-tested asset hashes byte for byte. Chromium passed 31 automated checks on 1440 × 1050 and 390 × 844 viewports. The initial event-filter assertion mistakenly included menu text. The corrected check scoped the assertion to rendered table rows and passed. The failed attempt remains in the private development evidence.

| Controlled metric | Phase 5 | Phase 6 | Change |
| --- | ---: | ---: | ---: |
| Median API latency | 2.211 ms | 2.908 ms | +31.56% |
| Event response payload | 16,551 bytes | 14,400 bytes | −13.00% |
| Combined gzip JS/CSS | 53,261 bytes | 58,948 bytes | +10.68% |
| Median peak worker RSS | 65,656 KiB | 68,160 KiB | +3.81% |

The measurements use five independent workers per version and 12,000 deterministic SQLite rows per worker. Percentage changes use the unrounded archived medians. Phase 5 returned a raw page while Phase 6 authenticated access and projected redacted data. The comparison measures those whole endpoints, so the cost of each mechanism remains unknown. The hypothesis is **partially supported** within the controlled local scope. Sustained overhead, long-duration retention performance, fleet scale and production readiness remain outside the evaluation. [Evaluation report](PHASE6_EVALUATION_REPORT.md)

## Handoff scope

Use the managed launcher with private local state and supported Python, Node.js and npm prerequisites. The deployment guide gives the exact start, sign-in, and Ctrl+C shutdown commands. The native runbook remains the historical smoke procedure. The owner can review and selectively stage the listed paths after verifying their inventories. [Deployment guide](PHASE6_DEPLOYMENT_GUIDE.md) · [Release review](PHASE6_FINAL_RELEASE_REVIEW.md)

Phase 7 is ready for evaluation planning only. Predeclare end-to-end telemetry reliability, detection precision and recall, recommendation quality, latency, throughput, resource cost, benign workload effects, loss and recovery, long-duration stability, dashboard and API overhead, and privacy. Use representative consenting local workloads with reproducible configs and documented limitations. Stronger live file, socket and USB attribution is necessary for claims that depend on those relationships. Real operating-system response remains outside the Phase 5 and Phase 6 simulation scope.
