# Phase 3D.6 — Native Experiment Plan (planning only; nothing executed)

Reference environment (re-verify at session start): Kali GNU/Linux Rolling, kernel `6.16.8+kali-amd64`,
Python 3.14.7, 2 vCPUs, ~4.79 GiB RAM. Record `uname -a`, CPU count, `/proc/net/netlink` header, effective
`SO_RCVBUF`, `net.core.rmem_default/rmem_max`.

## 0. Preflight (mandatory, before any experiment)

1. Full native regression (expect current WSL2 count minus native-only differences; record skips).
2. **Deferred production-runtime smoke test**: build collectors from a default `SentinelConfig`
   (`performance_instrumentation` absent → false), start the runtime ~30 s with a small fork workload; require
   `perf == {"enabled": false, "status": "unavailable"}`, `loss`, `transport`, `queue`, `sequence`, `recovery`
   present, namespace self-test passed, `transport.socket.status == "available"` (else record the status).
3. Sequence-contract check: run the low-pressure baseline and require `sequence.discontinuities == 0` with no
   ENOBUFS and `Drops` unchanged. If violated, sequence evidence stays advisory and H2 is dropped.

## 1. Design rules

* Replication unit = whole run. ≥5 runs per cell. Order: randomized complete blocks (each block contains every
  cell once, order by recorded seed; Latin-square rotation across blocks). Record seed and order in `plan.json`.
* Ground truth: harness-generated PIDs/starttimes (existing phase3d2 harness). Report counts, not only percents.
* Safety: per-run timeout, abort if load avg > 4×vCPU for 30 s or free RAM < 512 MiB; never alter host sysctls
  persistently (per-socket `SO_RCVBUF` only); no production default changes.

## 2. Experiments

| ID | Hypothesis | Independent var. | Controlled | Measures (units) | Success | Failure | Reps |
|---|---|---|---|---|---|---|---|
| E1 baseline | low pressure ⇒ no loss indications | none | burst 10, life 5 ms, instr off | loss by category (count), seq gaps, Drops, queue high-water | all 0, 100% creation | any indication | 5 |
| E2 burst | listener delay grows with burst; queue unaffected | burst 10/50/100/200 | rcvbuf default, instr off | Drops, rmem peak (bytes), ENOBUFS, queue high-water/occupancy, exact identity % | separation socket vs queue evidence | indications without ground-truth effect, or queue pressure | 5/cell |
| E3 rcvbuf | small rcvbuf ⇒ transport loss, seq gaps co-occur | SO_RCVBUF 4 KiB/default/4 MiB (requested & effective recorded) | burst 100 | ENOBUFS, Drops Δ, seq gaps, missing creations vs ground truth | ENOBUFS/Drops/gaps agree with ground-truth misses | gaps with no misses (false positive) | 5/cell |
| E4 queue (isolated test harness only) | small max_queue ⇒ queue_overflow only | max_queue 16/256 (harness ctor, not prod) | burst 100, rcvbuf 4 MiB | queue_dropped, transport counters | only queue counters move | transport counters move | 5/cell |
| E5 injected gaps | B2 reconciliation correctness | synthetic omission of FORK/EXEC/EXIT (replay) | – | false identities, uncertain marks | 0 false identities | any | deterministic |
| E6 PID reuse after gap | no identity upgrade across gap | forced pid_max wrap in a container/VM only | – | registry decisions | 0 wrong merges | any | 5 |
| E7 long run | stale tracks bounded | 2 h mixed workload | – | tracked, tracks_pruned, RSS | bounded | growth | 1–2 |
| E8 instr on/off | overhead of diagnostics | performance_instrumentation | burst 50 | harness CPU s, coverage | report CI only | – | 5/cell, counterbalanced |

Limitations: single host, 2 vCPU, VM scheduling noise; `Drops` semantics are kernel-dependent; sequence contract
unverified until E1/E3; E6 requires an isolated environment and may be deferred.

## 3. Carried-forward questions

* A (serial enrichment): E2 with instrumentation on in a separate block: compare `procfs_child` sum vs listener
  busy time vs rmem growth; do not optimize procfs before identity impact is understood.
* B (burst coverage): E2/E3 distinguish short availability windows (misses with no transport evidence) from
  backlog (rmem/Drops growth) and kernel loss (ENOBUFS/gaps).
* C (C vs D gap): re-test inside E8-style counterbalanced blocks, original vs revised layout, instr off, ≥5 reps.
* D (S4): keep paced/lock-step probes; record any starvation; no deadlock claim.

## 4. Batch 2 additions (implemented architecture; still planning only)

* **Preflight 3, redefined:** a clean baseline must show `sequence.generation.discontinuities == 0` **with ACKs
  included** (Batch 2 correction). Record whether ACKs carry a real CPU on the Kali build.
* **E3, extra measurements:** record per-run deltas of `epochs.transport`, `reconciliation.*` and
  `transport.socket.drops`, and check that `Drops` increments ≥ ENOBUFS episodes (upstream sends one ENOBUFS per
  congestion episode).
* **E5/E6 now validate implemented behaviour:**
  * retirement counts match ground truth (absent / reused);
  * 0 merges and 0 fabricated exits;
  * `exit_before_tracked_fork` appears on cross-CPU reordering.
* **E7:** measure reconciliation latency (polls until `complete`) at realistic track counts.
* **Runner:** the Phase 3D.5 orchestration script refuses this tree (historical manifest), so a Phase 3D.6 runner is
  required.

## 5. Final 3D.6H native preparation (2026-11-30)

The Phase 3D.5 experiment definition and its historical source manifest remain unchanged. Phase 3D.6 uses the dedicated runner `scripts/native_validation/phase3d6_native_validation.sh`, plan builder, native preflight, and aggregator. See `docs/PHASE3D6_NATIVE_RUNBOOK.md` for exact Kali transfer, run, evidence export, and Windows checksum commands. No native experiment was executed during preparation.

The prepared full plan uses seed `20261130`, five repetitions per comparative cell, a maximum of 100 child processes, and a 3,600-second campaign ceiling. Its seeded randomization shuffles native and synthetic blocks separately to prevent synthetic pressure from contaminating native timing. It plans 33 native invocations, 19 deterministic synthetic campaigns, two preflight commands and one regression command (55 commands total; estimated 7,785 native process creations). Planned commands are bounded by per-child timeouts and environment resource gates. Failed and invalid runs remain in evidence.

| Family | Prepared gate / measurements | Current entry criterion |
|---|---|---|
| E1 | Low-pressure lifecycle capture and baseline diagnostics | Native PID namespace, CN_PROC and FORK/EXIT preflight pass |
| E2 | Bounded burst/concurrency; receive memory, socket drops, ENOBUFS, queue pressure, metadata availability | Resource gate passes; sequence gaps remain advisory |
| E3 | Requested receive buffers 4,096 / 65,536 / 262,144 bytes; effective values and ground-truth losses | No global settings changed; distinguish injected, transport, and delivery loss |
| E4 | Isolated synthetic queue capacities 1 / 16 / 256 | Must not alter production capacity or conflate queue and transport loss |
| E5 | Synthetic missing lifecycle matrix with known and silent loss | Explicit test harness only; no production fault switch or fabricated events |
| E6 | Synthetic PID reuse plus native observe-only PID reuse | No PID-limit changes; native reuse absent is reported unobserved |
| E7 | Bounded native churn and synthetic resource/repeated-loss probes | Preserve unresolved state and apply duration/resource caps |
| E8 | Instrumentation off/on | Same workload, seeded order, at least five repetitions per cell |

The preflight records the full environment and compares it to Kali Rolling, kernel `6.16.8+kali-amd64`, Python `3.14.7`, two CPUs and approximately 4.79 GiB. Differences are reported with comparability impact. Unsupported measurements remain unavailable, not zero. Sequence discontinuities are advisory, not confirmed transport loss. Full native correctness, kernel behavior, and architecture choice remain pending the owner Kali session.

The native aggregate separates exact and conditional attribution, injected and natural loss evidence, delivery gaps, reconciliation, unresolved work, resources, and source integrity. It never infers a dedicated ingestion worker. The worker decision remains open until native evidence demonstrates transport loss, sustained receive backlog/socket pressure, slow recovery attributable to synchronous handling, or an unacceptable enrichment/reception tradeoff. Deferred enrichment's effect on short-lived-process metadata must be evaluated before proposing decoupling.
