# Phase 6 local evaluation

The managed dashboard, operator roles and isolated deployment passed the local acceptance checks. Native Kali integration is the remaining gate. The assessment draws on the verified Phase 5 source snapshot, the established WSL regression, Chromium checks against the actual built frontend and a controlled API comparison.

## Verification

| Gate | Result |
| --- | --- |
| Full WSL2 regression | 912 collected, 911 passed, zero failed, one native CN_PROC namespace skip, one existing Starlette deprecation warning, 168.85 s. |
| Related WSL suite | 71 passed, including independent approval requests, revoked-analyst rejection, private state, exact event filtering and earlier policy and API tests. |
| Dashboard | Four render tests passed and production build completed. |
| Browser | 31 checks passed on Chromium at 1440 × 1050 and 390 × 844. Covered all major routes, denied sign-in, filtered and empty results, unavailable identity, keyboard navigation, no external page requests and no browser storage of credentials. |
| Isolated deployment | Pinned Python and frontend installation, authenticated loopback startup, startup refusal without credentials or with a non-loopback configuration, occupied-port handling, real WSL persistence, graceful shutdown and restart. Zero workflow reservations in the live audit check. |
| Native Kali | Pending one owner-operated deployment smoke. The isolated live run was WSL2. |

Five publication-safe synthetic screenshots show overview, incident, exact process investigation, runtime health and the narrow layout. Reviewed staging runs retain the initial import, browser assertion and installation diagnostics privately. The final frontend build and browser run include the fixes found in screenshot review. The full Python suite was repeated after changing approval to use a separate request and adding explicit coverage for a revoked analyst. [Evidence package](../benchmark-results/phase6-local-20261203/README.md)

## Bounded comparison

The Phase 5 and Phase 6 ASGI workers each loaded 12,000 deterministic synthetic SQLite rows in a fresh Linux directory. Five independent processes per version ran 60 measured requests per query after five warm-ups. Versions alternated across repetitions. Measurements include ASGI routing and serialization but exclude collection, browser rendering, live-ingestion contention, startup and internet latency. The previous route returned raw receipts and required no read credential. The candidate route authenticated the operator, bounded its page and projected fields. This compares those complete operations.

| Measurement | Phase 5 newest 50 | Phase 6 authenticated page of 50 | Phase 6 exact identity page |
| --- | ---: | ---: | ---: |
| Median of worker medians | 2.211 ms | 2.908 ms | 2.776 ms |
| Median worker p95 | 2.751 ms | 3.187 ms | 3.149 ms |
| Median CPU per 60 requests | 145.365 ms | 183.139 ms | 175.268 ms |
| Median response size | 16,551 bytes | 14,400 bytes | 3,748 bytes |

Median worker peak RSS was 65,656 KiB for Phase 5 and 68,160 KiB for Phase 6. These figures include the interpreter, test client and seeded data. The exact identity page returned fewer rows at this selectivity. Combined production JS and CSS grew from 169,448 to 185,875 bytes, or from 53,261 to 58,948 bytes gzip. The frontend dependency set is unchanged. The overview fetches four small resources each refresh cycle at 15-second spacing after the previous request completes. The page uses the existing runtime counters and local resources. A separate live runtime CPU baseline and fleet-scale concurrency were not measured.

The engineering hypothesis is **partially supported in this local scope**. The browser and deployment checks establish usable local investigation with independent operator capabilities at modest measured cost in these synthetic operations. Earlier audit and containment limitations remain. The evaluation does not establish long-run storage bounds, real containment safety, or broad Linux distribution coverage.
