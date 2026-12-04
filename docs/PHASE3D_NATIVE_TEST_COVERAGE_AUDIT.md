# Phase 3D.1: Native Linux CN_PROC Test Coverage Audit

**Date:** 2026-11-25.
**Scope:** inspection and audit only. No production code, tests, configuration or results were changed, and no Git
operation was performed. This file is the only artefact created.

**Labels used:**

| Label | Meaning |
|---|---|
| IMPLEMENTED | Code exists |
| UNIT-TESTED | Synthetic or fake events, fake `/proc` or socket |
| LIVE-KERNEL TESTED | Real CN_PROC subscription and real kernel events, on the Kali VM |
| END-TO-END TESTED | Kernel → … → Detection or Incident, exercised together |
| NOT YET VERIFIED | No test or experiment demonstrates it |

---

## 1. Environment and baseline

| Item | Value | Source |
|---|---|---|
| Native VM | VirtualBox VM `kali-linux-2025.4-virtualbox-amd64` (Debian 64-bit, 2 vCPU, 2 GB), **running** | `VBoxManage list runningvms` / `showvminfo` (verified from the host) |
| Project in the VM | VirtualBox shared folder `Sentinel` → `D:\skills\Sentinel`, so the VM runs **the same files** audited here | `showvminfo` (verified) |
| VM network | nic1 `intnet`, nic2 `nat` | `showvminfo` (verified) |
| Kernel / Python | `6.16.8+kali-amd64` / 3.14.7 | User-reported |
| Self-test | `availability()`: CN_PROC available, PID namespace compatible, self-test child matched FORK and EXIT | User-reported |
| Native suite | **341 passed, 0 failed, 0 skipped**, 111.73 s | User-reported |

**Where this audit ran.** This Claude Code session runs on the **Windows host**, not inside the VM, and has no guest
credentials. Guest command execution was therefore **not possible**, and **no test was executed for this audit**,
including the native live test. The kernel, Python and test figures above are the user's reported results; they are
not re-observed here.

**What the counts imply.** The WSL2 run was 340 passed + 1 skipped. On Kali the same 341 tests were 341 passed and
0 skipped, so the previously skipped `test_live_end_to_end_short_lived_capture_native_only` **ran and passed** on the
VM, and `test_live_self_test_never_publishes_wrong_identities` took its RUNNING branch.

**Exact command for the requested individual verbose run** (inside the VM, project root):

```bash
python -m pytest -vv -rs tests/test_process_events.py -k "live" -p no:cacheprovider
```

## 2. Tests actually executed

| Test | Executed? |
|---|---|
| For this audit | **None** (no guest access from this session) |
| Kali full suite | 341 passed / 0 skipped (user-reported; includes the 2 live CN_PROC tests below) |
| Earlier, in WSL2 | 340 passed / 1 skipped (Phase 3C) |

## 3. Live-kernel versus synthetic coverage

`tests/test_process_events.py` contains **55 tests** (47 functions, one parametrised ×9). Only **2** touch the real
kernel.

| Test | Kernel | Ran on Kali | What it asserts | What it does NOT verify |
|---|---|---|---|---|
| `test_live_self_test_never_publishes_wrong_identities` | **Real**: real `ConnectorSocket`, real `/bin/sh -c 'exit 37'` self-test | Yes (RUNNING branch, inferred from 0 skips) | On Kali, only `status == RUNNING and namespace_compatible`; the "publishes nothing" assertion applies only to the UNAVAILABLE branch (WSL2) | Any event content; any emitted observation (no `poll()` on the RUNNING branch); enrichment; identity |
| `test_live_end_to_end_short_lived_capture_native_only` | **Real**: subscription, self-test, **listener thread**, real `/proc` enrichment, 20 real `/bin/true` children | Yes (passed, inferred from 0 skips) | For 20 children (spawned in a loop, then each `wait()`ed, so reaped promptly): the set of pids with a `proc.exec` **equals** the spawned set, the set with a `proc.exit` equals it, and no observation for those pids has a name other than `None` or `"true"` | **Enrichment success**: `name=None` is accepted, so 0% enrichment would still pass. **Exe** not checked. **starttime / identity** not checked. **ppid / parent_name** not checked. **No duplicates** not checked (sets, not counts). Normalizer, USEF, Context and Detection not involved. No poller, so no cross-source de-duplication. No loss, reconnect or queue pressure. Latency not measured. Only 20 processes, effectively sequential bursts. |

**All other CN_PROC tests use synthetic data:**
* encoded or recorded netlink bytes fed to `decode()` or `ingest()`;
* a `FakeSocket` (scripted `recv`) with a `FakeChild` self-test;
* a fake `/proc` tree under `tmp_path`.

Several of these **do run the real listener thread**, but against the fake socket: ENOBUFS, reconnect, listener
resilience and shutdown.

**Live-kernel tests for the polling collector** (not CN_PROC):
* `test_collectors.py::test_real_process_collector_sees_child`;
* `test_process_collector_reliability.py::test_real_zombie_produces_no_false_creation_and_single_exit` and
  `::test_real_many_zombies_zero_false_creations`.

## 4. Event pipeline verification

`CN_PROC → ConnectorSocket.recv → decode() → ProcessEventCollector.ingest/_handle → _enrich (ProcessCollector.inspect on real /proc) → _queue → poll(): registry.claim → RawObservation → Normalizer → USEF → Context Graph → Detection → Incident`

| Stage / property | Implemented | Unit-tested | Live-kernel tested (Kali) | Notes |
|---|---|---|---|---|
| Subscription (`bind` group 1, `PROC_CN_MCAST_LISTEN`) | Yes | (fake) | **Yes** | Both live tests |
| Namespace self-test (FORK parent = self, child = local PID, EXIT status 37) | Yes | Yes (compatible, mismatch, no events, EPERM) | **Yes** (compatible) | WSL2 mismatch path live-tested in Phase 3C |
| Decoding: lengths, connector id, types | Yes | Yes (9 malformed cases, recorded WSL2 payload) | **Implicitly**: live events were decoded into creations and exits | No live test asserts decoded field values |
| PID vs TGID (threads ignored) | Yes | Yes (synthetic thread fork/exit) | **No**: `/bin/true` creates no threads | |
| FORK → pending track; EXEC → creation with new image | Yes | Yes | **Partially**: creation observed for 20/20, but whether it came from the EXEC path (`enrichment=complete`) or the `exec_unavailable`/`fork_only` paths was not asserted | |
| EXIT → `proc.exit` | Yes | Yes | **Yes** (set equality, 20/20) | Exit code and signal not asserted live |
| Enrichment from real `/proc` (name, exe, starttime, ppid) | Yes | Yes (fake `/proc`) | **Not verified**: test permits `name=None` and ignores the other fields | Phase 3C measured enrichment only in WSL2 with a harness, not the production path |
| Identity `(pid, starttime)` | Yes | Yes | **Not verified live** | |
| Parent attribution (Phase 3A rule) | Yes | Yes | **Not verified live** | |
| Ordering | Yes, per datagram | Yes (multi-event synthetic datagram) | **No** | **Risk R1:** the kernel sends one event per datagram, so the per-datagram sort never reorders |
| Registry claim inside the collector | Yes | Yes | Registry present in the live test, but **no second source**, so suppression is not exercised | |
| De-duplication against polling | Yes | Yes (5 tests, fake `/proc`) | **No** | |
| Bounded queue / drop-as-loss | Yes | Yes | **No** | |
| ENOBUFS → DEGRADED → RUNNING; diagnostics | Yes | Yes (fake socket + real thread) | **No** (no real overflow induced) | |
| Reconnect after socket failure | Yes | Yes (fake) | **No** | |
| Polling fallback when unavailable | Yes | Yes (runtime with fake mismatch) | **WSL2 only**: live mismatch plus nothing published | On Kali the source is available, so fallback is not exercised |
| Shutdown / socket cleanup | Yes | Yes (fake: thread joined, socket closed) | **Partially**: live tests call `stop()` in `finally`; cleanup not asserted | |
| Normalizer (`PROCESS_CREATED`/`EXITED` + new metadata) | Yes | Yes (synthetic observations) | **No**: live tests stop at `RawObservation` | |
| Runtime wiring (`build_collectors`, order, shared registry) | Yes | Yes (construction only, not started) | **No** | |
| USEF → Context Graph → Detection → Incident | Existing | Existing pipeline tests (not CN_PROC-sourced) | **No** | |

## 5. Verified capabilities (on Kali, by the live tests as reported)

1. **LIVE-KERNEL TESTED:** CN_PROC subscription works as the test user on `6.16.8+kali-amd64`, and the namespace
   self-test passes, so the collector enters RUNNING.
2. **LIVE-KERNEL TESTED:** for 20 promptly-reaped `/bin/true` processes, the collector (listener thread, decoding,
   state machine, queue, `poll()`) emitted at least one `proc.exec` and at least one `proc.exit` per pid, and never a
   wrong process name.
3. **UNIT-TESTED only:** everything else in section 4 marked "No" or "Not verified".

Nothing is END-TO-END TESTED for CN_PROC.

## 6. Unverified capabilities (Phase 3D gaps)

| Capability | Established? | Why not |
|---|---|---|
| Reliable detection of ~1 ms processes | **No**. Shown only that 20/20 `/bin/true` produced creation and exit observations. "Detection" in the Sentinel sense (rules) not exercised; n = 20, one run | Needs ≥ 200 per lifetime, repeated trials, plus the rule path |
| Reliable exe enrichment for short-lived processes | **No**. The live test accepts `name=None` and ignores exe | Needs a per-field enrichment measurement on the production path |
| Identity / parent correctness live | **No** | Not asserted |
| High-concurrency capture | **No**. 20 sequential spawns | Needs bounded concurrent batches with event and ENOBUFS accounting |
| Detection rules on short-lived processes (SEN-003, SEN-006) | **No** | No CN_PROC-sourced runtime test |
| Incident creation from short-lived events | **No** | Same |
| Behaviour during real connector loss | **No** (fake ENOBUFS only) | Needs induced overflow (small `receive_buffer_bytes` plus a burst) |
| Reconnection / polling fallback on native | **No** (fake socket; WSL2 fallback only) | Socket failure is hard to induce safely; fallback requires an incompatible environment |
| Duplicate suppression against the live poller | **No** | No live test runs both collectors |
| Hybrid CPU / memory overhead | **No** | No measurement on Kali |

## 7. Bugs and risks found by inspection (not yet demonstrated by a failing test)

No defect was **demonstrated**; all suite tests pass. Code inspection found these risks:

* **R1, ordering: design gap (VERIFIED fact, unverified impact).**
  * The recorded kernel payloads (`tests/data/cn_proc_wsl2_recorded.json`) are **3 datagrams of 76 bytes with 1
    event each**.
  * `ingest()` sorts events by timestamp only *within* a datagram, so in practice it never reorders.
  * Cross-datagram disorder (possible across CPUs) is handled only indirectly, by the late-fork-after-exit and
    stale-track rules. An EXEC delivered after its EXIT would take the unknown-tgid path at EXEC time.
  * The docs should not claim timestamp ordering until this is fixed or measured.
* **R2, enrichment under the lock.** `ingest()` holds `self._lock` while `_handle()` performs up to three `/proc`
  reads per process (fork, exec, exit). Under heavy churn this:
  * slows the listener, raising the risk of ENOBUFS;
  * blocks `poll()` in the runtime thread.

  Not measured.
* **R3, unbounded uncreated tracks.** Tracks whose FORK enrichment failed (`fork_info=None`) and that never receive
  EXEC or EXIT (lost events) are never promoted and are not pruned by the TTL rule, which applies to created tracks
  only. They are bounded only by `max_tracks` (100,000). This is a slow leak after loss.
* **R4, timestamp-less events.** If a FORK or a prior EXIT for the same tgid lacks a timestamp, the
  late-fork-after-exit rule treats the FORK as late and **drops a genuine reused-PID process**. This is reachable
  only with invalid timestamps, which are counted in `decode_problems`.
* **R5, hybrid without a poller.** Configuration allows `process_events.enabled: true` with `process.enabled: false`.
  Loss "reconciliation" then does nothing, although the warning text says the poller reconciles.
* **R6, weak live assertion.** `test_live_end_to_end_short_lived_capture_native_only` would pass with 0% enrichment
  (`name=None` allowed), with duplicate creations (set comparison), and with wrong starttimes. Its name overstates
  what it proves.
* **R7, `exit_signal` naming.** The emitted `exit_signal` is the *terminating* signal decoded from the wait status,
  while the kernel field of the same name (the signal sent to the parent) is discarded. Documented in code; a
  consumer could still confuse them.

## 8. Recommended next experiment (Phase 3D.2)

Run on the Kali VM, as an ordinary user, with new result directories only.

1. **Production-path enrichment and recall by lifetime.** Start the real `ProcessEventCollector` (not the Phase 3C
   harness) alongside a polling `ProcessCollector` sharing one registry.
   * Spawn the compiled sleeper at ~1, 5, 10, 50, 100, 500 ms and 2 s, with ≥ 200 per lifetime and 3 repetitions.
   * Children are reaped immediately.
   * Ground truth: local pid, the harness's `os.getpid()` as ppid, sleeper path and comm, plus the starttime read via
     `waitid(WNOWAIT)` in a separate identity-checking pass.
   * Report separately per lifetime and mode (polling-only, events-only, hybrid):
     * kernel capture (fork, exec, exit counters);
     * creation and exit observations;
     * `enrichment` label distribution;
     * name, exe, starttime and parent correctness;
     * duplicates (counts, not sets);
     * missing events;
     * event-to-observation latency.
2. **Bounded concurrency.** Batches of 10, 50 and 100 simultaneous children (cap below the VM's 2 vCPU capacity),
   recording ENOBUFS, `queue_dropped`, enrichment failures, duplicates and the listener CPU. Repeat with a small
   `receive_buffer_bytes` to induce and verify loss handling (R2, loss path).
3. **Then** the detection path (SEN-003/SEN-006 via `SentinelRuntime` with `process_events.enabled`), and the paired
   CPU/RSS comparison of polling-only vs hybrid.

R1 and R3 should be decided (fix or document) before the formal benchmark. Any fix would be a separate, approved
change with regression tests.
