# Phase 3D.6G Fault-Injection and Stress Report

**State:** synthetic audit complete for the listed deterministic campaigns; native verification has not been performed.  
**Date:** 2026-11-30  
**Source lineage:** Batch 2 manifest `e13f909864ba258a98f74427027c4c0c936d8fbca1036b334d4693617203afd8`; current candidate is separately identified by `scripts/native_validation/phase3d6_native_candidate_manifest.sha256`.

## 1. Executive summary

The final audit found and corrected two boundary-provenance defects. A queued event could otherwise acquire the registry generation after a known loss boundary at delayed delivery time, and a truncated datagram prefix could be tagged with the post-boundary generation because truncation was marked before decoding. Pending observations now retain the generation captured at notification receipt; truncation captures its generation before publishing loss. Synthetic tests cover both event-first and poller-first claim orders. Exact `(pid, starttime)` deduplication is preserved, while stale-generation conditional facts cannot create or use PID-only suppression.

The reconnect path now publishes a boundary both when a socket fails and after a successful resubscription. A reconciliation pass while disconnected therefore cannot imply that notifications missing throughout the outage have been recovered. Reconciliation completion reports scheduled work processing and unresolved work separately; it is not a declaration of a full process inventory or historical completeness.

The final deterministic campaign evaluated 127 rows: 125 main rows plus 5,000-track and 10,000-track ceiling probes grouped as two additional rows. All rows passed their declared synthetic checks. The campaign observed zero fabricated lifecycle notifications and zero wrong exact-identity attributions. The independent evaluator correctly leaves incorrect merge count unavailable: a collector's own suppression counter is not independent ground truth. Queue overflow accounted for 55 deliberately dropped observations in the campaign. No native Linux behavior is inferred from these Windows-host synthetic runs.

The Phase 3D.6 native runner, preflight, aggregation contract, candidate manifest, and Kali runbook are prepared. The required WSL command could not run because no WSL Linux distribution is installed. Phase 3D.6G is therefore **partial** as a cross-platform verification milestone, and 3D.6H preparation is complete. The next owner checkpoint is the native Kali session.

## 2. Method and evidence

The fault harness uses a controlled synthetic procfs tree, encoded CN_PROC notifications, and an independent simulated lifecycle ledger. It accepts fixed seeds, workload sizes, scenario identifiers, repetitions, explicit fault schedules, timeouts, and output directories. Per-scenario output retains ground truth, generated/withheld/delivered notifications, intentional filtering, transport indications, queue drops, reconciliation actions, emitted observations, exact/conditional/unknown attribution, and remaining historical uncertainty. The evaluator compares emitted facts to the simulator ledger rather than treating collector counters as truth.

The campaign is reproducible and bounded. Output directories are unique and each run retains raw scenario rows, partial progress, final JSON, and checksums. Earlier failed or incomplete runs remain in their original directories. No experiment was removed or rerun over an existing result.

Evidence root: `benchmark-results/phase3d6-synthetic-campaign-20261130T111702Z/`.

| Evidence | Result |
|---|---|
| `fault-final-corrected/phase3d6_fault_results.json` | 125 main scenarios, five repetitions for the configured matrix, status pass |
| `fault-resource-ceilings-corrected/phase3d6_fault_results.json` | 5,000- and 10,000-track probes, status pass |
| `fault-final-corrected/phase3d6_fault_results_combined.json` | combined 127-row source, checksummed |
| `fault-final-corrected/phase3d6_fault_aggregate.json` | independent aggregate, checksummed |
| `fault-final-corrected/phase3d6_fault_acceptance.json` | acceptance summary, checksummed |
| `performance-core-v3/phase3d6_synthetic_performance.json` | five-repetition Batch 2/current comparison, checksummed |
| `performance-smoke/failure.json` and earlier `performance-*` directories | preserved initial failures and iterations |

### Experiment register

| Scenario | Configuration / repetitions | Expected invariant | Observed outcome | Classification |
|---|---|---|---|---|
| Missing lifecycle matrix | All 8 FORK/EXEC/EXIT presence combinations; known-loss and silent-loss contexts; 5 repetitions per cell | No fabricated fact; no unsafe identity upgrade; unknown history remains explicit | 80 rows passed; fabricated observations 0; wrong exact attribution 0 | PASS, synthetic |
| Repeated transport loss | 10,000 scheduled indications per run; 5 runs, mixed loss classes | Monotonic epochs; no boundary silently lost; latest work remains identifiable | 50,000 indications processed; 5 rows passed | PASS, synthetic |
| Queue overflow and cross-source recovery | Capacities 1, 16, 256; 5 repetitions each | Queue drop distinct from transport loss; dropped facts are not delivered claims; exact dedup retained | 15 rows passed; 55 intentional queue drops accounted | PASS, synthetic |
| Resource/reconciliation counts | 100, 400, 1,000 tracks; 5 repetitions each | At most 32 stat inspections per poll; verified, retired, or explicitly unresolved results | 15 rows passed; 4, 13, and 32 polls respectively; no unresolved tracks in these fixtures | PASS, synthetic |
| Resource ceilings | 5,000 and 10,000 tracks; one bounded probe each | Read batch remains bounded; completion counters match the boundary | 157 and 313 polls, maximum 32 inspections per poll; both completed | PASS, synthetic; not a hard time bound |
| PID reuse orderings | Conditional old identity / exact replacement, event-first and poller-first; 5 repetitions | Exact facts remain deduplicable; conditional pre-boundary facts do not suppress replacement evidence | All configured rows passed; zero wrong exact attribution | PASS for supported synthetic evidence; silent-loss ambiguity remains |
| Boundary provenance race | Queued fact crosses boundary before claim, both source orderings; 5 repetitions | Originating generation, not claim time, controls PID-only eligibility | All configured rows passed | PASS, deterministic |
| Truncated prefix provenance | Decodeable prefix accompanies truncation, both source orderings | Prefix cannot inherit post-loss generation | Corrected implementation passed the new contract tests | PASS, deterministic contract |
| Disconnected reconciliation / resubscription | Two failures, a disconnected reconciliation pass, successful subscription, then connected pass | Offline verification cannot resolve outage continuity | New boundary after resubscription remained pending and completed only against that boundary | PASS, deterministic contract |

The 127-row aggregate reports `incorrect_merges: null` by design. It also reports exact, conditional, and unknown attributions separately. No claim of universal correctness follows from finite runs.

### Coverage of the original eleven §13 proposals

| Original proposal | Configuration and repetitions | Expected invariant | Observed outcome | Status | Evidence |
|---|---|---|---|---|---|
| Missing FORK/EXEC/EXIT combinations | All 8 combinations × known/silent loss × 5 repeats = 80 rows | No fabricated fact or unsafe identity upgrade | 80/80 pass; fabricated 0; wrong exact attribution 0 | PASS for this matrix | `fault-final-corrected/phase3d6_fault_results.json`; `tests/test_phase3d6_reconciliation.py` |
| Repeated transport loss | 10,000 indications × 5 repeats | Monotonic epochs; newest boundary retained | 50,000 indications processed; all rows pass | PASS for bounded schedule | Same results file |
| Loss during reconciliation | Barrier-controlled new-loss injection during verification; deterministic unit execution per case, not a 100-run campaign | Stale verification result rejected | Result rejected in deterministic hook tests; no randomized repetition series | PASS for deterministic case; stress repetitions unrun | `tests/test_phase3d6_reconciliation.py::test_new_loss_during_verification` |
| PID reuse during verification | Replacement before/during reconciliation and both claim orderings; deterministic unit cases, plus 5 harness repetitions per configured reuse ordering | Old result/fact cannot retire, merge, or suppress new exact identity | Supported synthetic cases passed; silent-loss ambiguity remains | PASS for supported cases; universal attribution impossible | `fault-final-corrected/phase3d6_fault_results.json`; `tests/test_phase3d6_reconciliation.py` |
| Queue overflow × registry | Capacities 1/16/256 × 5 repeats | Queue drops remain delivery loss; poller can establish independently observed current fact | 15 rows passed; 55 drops accounted; no transport epoch inferred from queue-only drop | PASS | Same results file; `tests/test_phase3d6_reconciliation.py::test_queue_overflow_does_not_block_poller_fact` |
| Continuous churn / high track counts | 100/400/1,000 × 5; 5,000 and 10,000 × 1. No continuous two-hour churn or 100,000-track run | Bounded per-poll work and progress under churn | 32 stat-read ceiling held; probes completed; continuous additions/removals under sustained loss not run | PARTIAL | `fault-final-corrected/phase3d6_fault_results.json`; `fault-resource-ceilings-corrected/phase3d6_fault_results.json` |
| Delayed/reordered notifications | Deterministic queued boundary, delayed FORK/EXEC/EXIT and zero-timestamp cases; no native cross-CPU campaign | Late evidence cannot mutate a newer verified identity | Stale cases remain conditional/unattributable or are rejected; timestamp-free attribution remains unresolved | PARTIAL | `tests/test_phase3d6_reconciliation.py::test_delayed_exec_exit_and_fork_do_not_mutate_newer_track`, `test_delayed_untracked_notification_cannot_adopt_current_pid_holder`, `test_zero_timestamp_notification_is_unattributable_and_does_not_change_track`; native E2/E3 pending |
| Stop/restart cycles | Deterministic stop/restart/session changes; no 1,000-cycle/10-minute loop | Single listener/session; stale completion cannot contaminate restart | Tested session guards pass; long repeated lifecycle loop not run | PARTIAL | `tests/test_phase3d6_reconciliation.py::test_stop_or_restart_during_verification`; native campaign pending |
| Persistently unreadable procfs | Deterministic permission/unreadable variants and retry exhaustion behavior | Unreadable is unresolved, never interpreted as absent | No fabricated EXIT; unresolved result remains explicit | PASS for deterministic cases | `tests/test_phase3d6_reconciliation.py::test_unreadable_verification_is_not_absence`; reconciliation retry/exhaustion tests |
| Diagnostic concurrency | Deterministic concurrent diagnostic callers and socket replacement/shutdown tests; no 8-caller/10-minute run | One sample per interval; stale samples not attached to replacement socket | Deterministic callers and replacement checks pass; soak duration unrun | PARTIAL | `tests/test_phase3d6_reconciliation.py::test_concurrent_diagnostic_callers_sample_once`, `test_socket_replaced_during_sampling_is_classified_stale` |
| Long-run memory | Tracemalloc at 100/400/1,000 × 5 and 5,000/10,000 × 1; no six-hour run and no RSS measurement | No live-object growth across equivalent cycles | High-water peaks recorded; long-duration flatness and allocator/RSS behavior not established | PARTIAL | `phase3d6_fault_aggregate.json`; `phase3d6_synthetic_performance.json` |

“PASS” above means the specified finite deterministic case passed. The six partial rows identify campaign-scale duration or native coverage that the original proposal requested but that was not run.

## 3. Provenance and registry continuity audit

The relevant stages are distinct:

1. The kernel supplies a connector timestamp. It is event-time evidence and may be absent, invalid, or reordered across CPUs.
2. Listener receipt is recorded using the collector's monotonic clock. The continuity generation is sampled before decoding or loss publication.
3. Observation construction creates a `RawObservation` with its own observation timestamp and event metadata. This is not kernel event time.
4. Queue insertion stores the observation together with its source session and registry boundary generation. Queue insertion time is not substituted for source epoch.
5. Queue drain removes pending work from the collector queue. It does not prove downstream delivery.
6. Registry claim uses the pending generation. A later claim cannot make a pre-boundary conditional fact current.
7. Downstream emission can fail after drain; current accounting retains `after_drain.in_delivery_or_failed` rather than asserting successful delivery.

The dangerous ordering was: conditional A is queued, loss advances the boundary, A exits, PID is reused by B, then A is delivered and claimed. Claim-sequence floors alone do not prevent this because the claim occurs after the floor. The pending generation fixes that gap: A's stale conditional fact cannot participate in post-boundary PID-only matching. An exact fact with independent starttime evidence can still deduplicate exactly. The registry is not globally reset on loss.

Registry boundary publication and claims have an explicit synchronization invariant: the source generation is captured before the relevant boundary can become visible to the observation; polling claims capture a generation at scan start; the registry lock serializes generation checks and claims. A claim racing boundary publication is either recorded against the old generation and treated as stale afterward, or sees the new generation. It cannot silently be assigned a post-boundary generation based only on delayed claim time. Boundary mutation is ordered without holding the queue lock while acquiring the registry lock; the audit found no new lock cycle in these paths.

The MSG_TRUNC path needed a separate correction. A valid prefix can decode into an observation, but the datagram as a whole signals possible loss. The listener now captures the pre-loss generation before calling `_mark_loss`, and the prefix enters with that captured provenance. It remains conditional where identity evidence is conditional.

## 4. Delayed and incomplete notifications

The collector rejects invalid/zero event timestamps for ordering decisions and never upgrades the current PID holder into proof of an older event's identity. When an existing tracked FORK timestamp proves that an EXIT predates the tracked process, the EXIT is withheld from retiring that track. Delayed FORK/EXEC/EXIT paths are covered by deterministic tests, including a process first tracked through EXEC and a reconciliation-retired PID tombstone.

There is no independent historical attribution for every late notification. In particular, a PID-only or timestamp-free notification after PID reuse cannot be safely assigned to the old or new process merely because procfs currently exposes the new holder. The present stale-holder heuristic is one-way: positive evidence can exclude the current holder; a negative result does not prove that holder. It uses monotonic event delay versus proc starttime age with a two-tick margin and an early-boot bypass. `/proc/<pid>/stat` starttime is based on boot-time and is adjusted for time namespaces by Linux; clock domains, suspend behavior, tick granularity, and namespace offsets mean this heuristic is not independent identity evidence. See [Linux v6.16 `fs/proc/array.c`](https://github.com/torvalds/linux/blob/v6.16/fs/proc/array.c).

Therefore delayed notification safety is **partial**. Supported evidence prevents demonstrated stale retirement in covered cases, but ambiguous history stays conditional or unattributable. The silent-loss case where both old and replacement lifetimes lack independent identity evidence remains an explicit ambiguity.

## 5. Reconnect and recovery semantics

Socket failure publishes a continuity boundary immediately. Repeated failed reconnect attempts do not erase it. A successful socket connection alone is not enough: successful resubscription publishes a second boundary so a reconciliation pass performed while disconnected cannot stand in for the outage. Current-state reconciliation verifies known tracks only; it cannot enumerate every process lifetime or reconstruct missed historical EXEC/EXIT facts. Transport-unavailable, reconnected, reconciliation pending/in-progress/complete, unresolved tracks, and historical continuity remain separate diagnostics. Existing CollectorStatus RUNNING/DEGRADED behavior is preserved.

The tested reconnect sequence is two socket failures, an offline pass, resubscription, and a connected pass. The new boundary remains distinct and monotonic. Collector stop during an in-progress reconnect and late listener completion continue to rely on session checks and socket generation. Unit coverage exercises stale session/restart behavior; a native socket lifecycle stress test remains pending.

## 6. Reconciliation completion

Completion fields distinguish:

- scheduled items processed;
- affected tracks resolved, retired, superseded, or unresolved;
- a work set invalidated by a newer boundary;
- work exhausted while identities remain unresolved;
- historical continuity that is irrecoverable;
- whether reconciliation was required at all.

An empty boundary work list means that scheduled work was processed. It does not mean all active system processes were reconstructed. A permanently unreadable proc entry remains unresolved after retry exhaustion. A newer transport epoch invalidates stale work and prevents attributing that completion to the newer boundary. A boundary with no active tracks can complete zero scheduled checks while still leaving historical uncertainty. The synthetic results exercised normal verification and resolution; the permanently unreadable process case is deterministic unit coverage, not a row in the final high-cardinality timing campaign.

## 7. Concurrency, churn, and shutdown

Deterministic tests use barriers/events and injected verification hooks for track replacement, track removal, EXEC mutation, new loss during stat inspection, stop/session changes, registry boundary claims, delayed queue delivery, socket replacement diagnostics, and late listener completion. Existing tests reject stale reconciliation results after replacement, EXEC, new loss, stop, and restart. Repeated diagnostic sampling during shutdown uses the socket-generation cache so a sample is not attached to a replacement socket. Targeted identity and native contract suites passed on Windows; Linux-specific procfs and symlink fixtures could not all execute in this environment.

The complete deterministic hooks establish tested outcomes, not a proof over every scheduler interleaving. No uncontrolled sleep is the primary synchronization mechanism in the new contract tests. Timeout is not labeled deadlock without thread-stack/progress evidence. A dedicated long-running, subprocess-isolated multi-hour churn campaign was not run. High-cardinality tests covered 10,000 tracks, but not the earlier planning proposal's 100,000 tracks or two-hour continuous churn. Those remain native follow-up work.

### Work and resource observations

| Active tracks | Polls to complete | Max stat reads per poll | Result |
|---:|---:|---:|---|
| 100 | 4 | 32 | resolved |
| 400 | 13 | 32 | resolved |
| 1,000 | 32 | 32 | resolved |
| 5,000 | 157 | 32 | resolved |
| 10,000 | 313 | 32 | resolved |

The 32-read bound is an operation-count limit, not a hard wall-clock deadline. State-lock acquisition is capped at 50 ms per attempt; total wait across attempts and inspection latency can vary. Work-list construction/copy and dictionary scans are O(N). Instrumented 400-track samples showed a maximum measured lock wait around 5.1 µs and maximum hold around 73 µs on this host, while one work-list build was about 62.6 µs; these are synthetic Windows measurements only. Synthetic ceiling setup plus run took about 13.8 s at 5,000 and 27.9 s at 10,000. Those wall times include fixture creation and are not a Linux poll-time guarantee.

Tracemalloc peaks across resource rows ranged from 224,779 to 8,314,388 bytes, with a median of 582,912 bytes; the 5,000/10,000 rows were about 4.77 MB/8.31 MB. RSS was not measured, and allocator-retained RSS cannot be inferred from tracemalloc. No flat long-duration leak conclusion is made.

Registry exact facts retain their correctness-oriented expiry semantics. The PID-level fuzzy indices now have a hard capacity; when full, fuzzy indices are cleared and PID-only matching is disabled for the registry lifetime, while exact facts remain. This fail-closed behavior avoids unsafe arbitrary identity eviction. It trades PID-only match availability for bounded index growth. Synthetic resource rows configured their capacity at twice the workload size, so they validate growth/accounting but do not reproduce production saturation behavior; dedicated cap-exhaustion tests cover the fail-closed transition.

## 8. Synthetic performance comparison

The preserved Batch 2 source snapshot and final candidate were run on the same Windows host with identical fake proc readers, seed/workload, and five repetitions. These values are not native Linux performance and must not be compared directly to earlier WSL2 reports.

| Measurement | Batch 2 median | Final candidate median | Notes |
|---|---:|---:|---|
| Ingestion, instrumentation off | 434,750 ns/notification | 458,900 ns/notification | final about 5.6% higher on this fake-proc Windows workload |
| Ingestion, instrumentation on | 455,750 ns/notification | 473,500 ns/notification | noisy run ranges; not a native claim |
| Loss indication | 635.21 ns/op | 696.39 ns/op | bounded micro-operation |
| Diagnostics snapshot | 11,999.5 ns/op | 12,821.8 ns/op | instrumentation off |
| Exact registry claim | 37,095.3 ns/op | 2,109.8 ns/op | final index-maintenance change materially improved this synthetic operation |
| Reconciliation, 100 tracks | 4.29 ms/poll | 4.37 ms/poll | four polls |
| Reconciliation, 400 tracks | 4.45 ms/poll | 4.26 ms/poll | thirteen polls |
| Reconciliation, 1,000 tracks | 4.71 ms/poll | 4.83 ms/poll | 32 polls |

Across the five repetitions, off-mode ingestion ranges were 426,250–437,350 ns for Batch 2 and 442,500–462,550 ns for final. On-mode ranges were 447,650–643,350 ns and 442,200–492,850 ns. The exact-claim result reflects the changed index implementation; it is not a universal speedup claim. Prior 38 µs WSL2 figures remain historical reported measurements and were not reproduced by this different Windows harness. A full Phase 3D.5 source comparison is unsupported because a trustworthy complete source snapshot was unavailable; no baseline was manufactured. Batch 1 and Batch 2 manifest history remains separate from the candidate manifest.

## 9. Corrective findings and invariants

| Invariant | Evidence and status |
|---|---|
| No fabricated lifecycle notifications | Independent ground-truth aggregate reports 0 in 127 synthetic rows; PASS for these scenarios |
| No wrong exact identity attribution | Aggregate reports 0; no incorrect exact attribution observed |
| No false exact promotion | Conditional evidence stays conditional in provenance/PID reuse tests |
| No stale reconciliation result applied to replacement | Deterministic barrier tests; PASS in tested races |
| No unsafe registry suppression across known boundary | Stored source generation and claim tests; PASS |
| No stale socket sample attached to new generation | Socket-generation tests; PASS |
| Queue accounting consistent | 55 intentional drops reported and accounted, distinct from transport epochs; PASS |
| Unavailable measurement remains unavailable | Native aggregator contract preserves null/unsupported; PASS |
| No newer boundary lost | Repeated-loss and reconnect tests show monotonic epochs; PASS in tested schedules |
| No false historical-complete claim | Completion and docs expose irrecoverable continuity; PASS |
| No new unbounded diagnostic history | No per-loss event log; sequence tracker capped at 4096 CPUs; PASS by code inspection/tests |
| No lock-order cycle demonstrated | Lock audit and deterministic interleavings; tested, not a universal proof |
| Shutdown/restart safe | Session/socket generation tests; native lifecycle repetition remains pending |
| No unexplained major normal-path regression | About 5.6% Windows fake-proc median change; investigate on native host; not accepted as universal regression |
| Native acceptance trustworthy | Plan-only contracts and real harness-writer→aggregator tests; PASS for orchestration contracts, no native acceptance |

## 10. Regression verification

- Added five native-contract tests; no tests removed or weakened.
- `tests/test_phase3d6_native_contracts.py`: 9 passed, including real harness-writer to aggregator, manifest path/tamper checks, runner plan-only, provenance race, truncation, and reconnect contracts.
- `tests/test_process_identity_registry.py` selected boundary/exact/index/concurrency cases: 6 passed, 24 deselected. A broader run of the two focused files produced 35 passed and 4 fixture setup errors when Windows denied proc-fixture symlink creation (`WinError 1314`); no assertion failure was reported in that run.
- A previous wider Windows attempt had 44 passed, 71 failed, and 25 fixture errors, overwhelmingly because the Windows environment lacks Linux `/proc`, `os.O_DIRECTORY`, and symlink privileges. These failures are retained as environment-limited evidence and are not treated as passing Linux tests.
- Required `bash scripts/wsl-test.sh -q -rs`: **unavailable**; PowerShell reported that `bash` is not installed, and `wsl.exe --list --quiet` returned no distributions. Earlier Phase 3D.6 report of 688 passed, 1 expected native-only skip is historical; it is not this final candidate's full regression result.
- Native Kali regression: not run, as instructed.
- Native-only skip remains intact and was not weakened.

The current candidate manifest covers 106 source, test, script, configuration, dependency, and Phase 3D.6 handoff files. The runner's independent source verifier checked all 106 entries with zero mismatches; the final manifest SHA-256 is recorded in the consolidated completion report. The Batch 1 manifest hash remains `5560f0beabbac021da8b8013a588d4e50264b8aa4d2f1878bb0ffecbb780ea6f`, and the complete Batch 2 manifest hash is `e13f909864ba258a98f74427027c4c0c936d8fbca1036b334d4693617203afd8`. The preserved Phase 3D.5 native evidence checksum table verified 13 files with zero mismatches. Three timestamped backup manifests were retained and verified: `Phase3D6_20261130T094236Z` (`BCF4298BE00614C50316A7322B120FC76FB4F7D18FBD4A47FA5173D075790D31`), `Phase3D6_Continuation_20261130T103645Z` (`7AF8E49AAAD37A5FE2651B3E8C1D639AAC92C02E595947B784686BAE3FB1FF1F`), and `Phase3D6_Finalization_20261130T123315Z` (`D6A3C8C6838C4059C174242FA635FE9517D37F1380BDFF88B95363CFF6A7E0F8`).

## 11. Limits and unresolved research questions

1. Native CN_PROC numbering, actual ENOBUFS and `/proc/net/netlink` `Drops` behavior, native buffer sizing, and procfs load behavior remain unverified.
2. Delayed notifications without independent starttime evidence remain conditionally attributable; timestamp heuristics cannot recover impossible history.
3. Silent loss without an indication can leave PID reuse ambiguous. No implementation can reliably separate two lifetimes when required identity evidence is absent.
4. Queue drain and downstream delivery acknowledgment are not atomic. Failure after drain remains a Phase 3D.7 handoff.
5. Reconciliation verifies known tracks; it does not reconstruct a full process inventory or missed lifecycle history.
6. Long-duration memory flatness, two-hour churn, 100,000-track behavior, native stop/restart stress, and true RSS bounds remain unmeasured.
7. No native baseline comparison is available for the complete Phase 3D.5 architecture.

## 12. Native entry criteria and worker decision

Use `docs/PHASE3D6_NATIVE_RUNBOOK.md` for transfer and execution. The mandatory first gate is native regression plus preflight. The reference target was Kali Rolling, kernel `6.16.8+kali-amd64`, Python `3.14.7`, two vCPUs, and about 4.79 GiB guest-visible RAM. Differences must be recorded and classified, not silently treated as equivalent. A sequence discontinuity is advisory; it is a finding to investigate, not by itself a collector failure or confirmed loss.

Do not decide on a dedicated ingestion worker from procfs cost, sequence gaps, or metadata coverage alone. Consider a separate bounded-decoupling design only if native evidence shows actual transport loss, sustained receive backlog/socket pressure, slow recovery attributable to synchronous processing, or an unacceptable relationship between enrichment and notification reception. Also measure whether deferred enrichment loses metadata for short-lived processes. The possible decision outcomes remain: retain the architecture, optimize synchronous processing, study bounded decoupling separately, or defer for insufficient evidence. **Decision: undetermined pending native results.**

## 13. Phase 3D.7 downstream reliability handoff

Plan, do not implement in this batch:

- Define collector queue drain, registry claim, downstream translation, USEF publication, and successful consumer delivery as separate acknowledgment boundaries.
- Make failure after drain explicit; specify retry ownership, duplicate handling, idempotency keys, and ordering without claiming delivery that did not occur.
- Account for Event Translation Layer failures and USEF load shedding through observable counters and uncertainty propagation.
- Preserve causal ordering where required; test reordering across process create/exec/exit and correlated context events.
- Represent reconciliation-derived current-state evidence distinctly from a directly observed lifecycle event. Never serialize inferred absence as an ordinary observed `proc.exit`.
- Carry historical incompleteness into USEF and Context Graph consumers. Define how unknown termination, stale identity, conditional identity, and late evidence affect graph edges and node keys.
- Audit PID-only graph keys and ensure conditional observations delivered out of order cannot contaminate a verified identity node.
- Test downstream interruption, replay/recovery, duplicate suppression across delivery failure, and graph consistency after partial delivery.
- Native acceptance: force translator and subscriber failures; reconcile source queue, translation, fabric, subscriber, and graph counts from independent evidence; demonstrate no false exact identity or fabricated EXIT; report unresolved downstream gaps.

## 14. Phase 3D.8 final reliability validation handoff

The later final campaign should integrate evidence from Phases 3D.2–3D.7 and cover native lifecycle capture, exact/conditional identity, metadata coverage, concurrency, transport loss, userspace queue pressure, reconciliation, PID reuse, downstream delivery, USEF, context graph consistency, long-duration churn, resource usage, shutdown/restart, configuration defaults, and reproducibility. Define scenario ground truth and invalid-run rules before execution; preserve every repetition and failed run; report architecture-level repetitions rather than treating individual processes as independent experimental units. The final report should combine the phase-specific findings without converting current-state verification into historical completeness. No Phase 3D.8 experiment or implementation was started here.

## 15. Final Linux corrective gate

The earlier WSL access limitation applied to the isolated tool session. The owner's Ubuntu installation was functional. Running the original command in the owner context reproduced 3 failures, 708 passes, 1 skip and 1 warning in 167.52 seconds.

| Regression | Cause | Correction |
|---|---|---|
| EXEC-first late EXIT | The old fixture expected an EXIT dated before the tracked EXEC to close the track. That expectation conflicted with the PID reuse safeguard. | Verify an ordered EXIT closes the track. Separately model delivery of an older holder's EXIT after the replacement starts and verify that the replacement, registry delivery, and recent EXIT state are unaffected. |
| PID reuse after verification | The scenario sorted integer and unknown starttimes for the same PID using direct tuple ordering. | Sort nullable starttimes explicitly. Assert the surviving exact facts, the replacement's two PID-only lifecycle observations, and the absence of an inferred EXIT for the original holder. |
| Zero timestamps in one datagram | The old test expected observations from unusable timestamps. | Keep the equal-valid-timestamp datagram order check. Verify zero timestamps are counted and preserve both an empty PID slot and an existing track. A subsequent valid EXIT can still close the track. |

The safeguard audit found that an already tracked PID with an unknown starttime could adopt a replacement that the same age check would exclude for an untracked PID. Tests now cover FORK, EXEC, and EXIT in this situation. The collector preserves the existing track when exclusion succeeds. An excluded zombie yields a separate PID-only EXIT with registry fuzzy matching disabled. See the reconciliation and identity contract for the remaining clock and historical evidence limits.

The targeted Linux run passed 187 tests with one expected WSL connector namespace skip. The full owner-context Ubuntu WSL2 command passed 716 tests with 1 skip and 1 warning in 166.33 seconds. The native connector self-test skipped because the connector PIDs belonged to a different PID namespace. Pytest reported a Starlette `httpx` deprecation. WSL printed a separate systemd user-session startup message, and the regression command exited successfully. Five net test cases were added. The earlier synthetic timing and long-duration coverage figures describe their original source snapshots. Native Kali acceptance remains pending.
