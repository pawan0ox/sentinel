# Phase 3B: Event-Driven Process Telemetry Feasibility Audit

**Date:** 2026-11-24.
**Scope:** audit and technology selection only. No production code, tests, configuration or existing
documentation was changed, nothing was installed, no privileges were used, and no eBPF program was loaded. All
probes ran as an unprivileged user (uid 1000, no capabilities). The probe scripts lived in the session scratchpad and
are reproduced in Appendix A.

**Labels used:**

| Label | Meaning |
|---|---|
| VERIFIED | Observed directly in this environment |
| PARTIALLY VERIFIED | Some aspects observed, others inferred |
| NOT AVAILABLE | Checked and absent or blocked |
| NOT TESTED | Deliberately not exercised (privilege or no-install rules) |
| UNKNOWN | Cannot be determined here |

**Short-lived process capture is not solved by this phase.**

---

## 1. Executive summary

* **The `/proc` poller cannot capture short-lived processes, and cannot be tuned to.**
  * Runtime default interval 0.5 s; the Phase 2 benchmark used 0.25 s.
  * Short-lived process recall was **0.000 in all 150 Phase 2 runs**.
  * A `/bin/true` process lives about 1 ms, which is shorter than one snapshot (about 1.2 ms in Phase 3A).
* **CN_PROC (proc connector) works here without privileges.** On this kernel (6.6.87.2-WSL2), an unprivileged
  pure-Python netlink listener received fork, exec and exit for **5,000 of 5,000** processes of about 1 ms each, at
  about 2,700 processes/s:
  * zero buffer overruns;
  * per-process ordering correct (fork first, exit last);
  * about 8 µs of Python CPU per event (VERIFIED).
* **CN_PROC has two structural weaknesses.**
  1. **Global PIDs.** It reports PIDs of the **initial PID namespace**. Inside WSL2 the distribution runs in a nested
     PID namespace, and `NSpid` exposes only one level, so event PIDs **cannot be mapped** to the PIDs visible in
     `/proc`. For example, our process was global tgid 7164 and local PID 339 (VERIFIED). The same applies inside
     containers.
  2. **No names.** Exec events carry only pid/tgid: no executable, command line or start time. Sentinel's rules need
     `process_name`, `exe` and ancestry, so each event must be enriched from `/proc` in a race with process exit.
* **eBPF tracepoints would remove both weaknesses but cannot be verified here.**
  * They capture the filename, comm and parent in kernel, and resolve the namespace PID with
    `bpf_get_ns_current_pid_tgid`.
  * The kernel is capable: `CONFIG_BPF_SYSCALL=y`, `CONFIG_DEBUG_INFO_BTF=y`, `/sys/kernel/btf/vmlinux` present,
    `libbpf.so.1` present.
  * Blockers: tracefs is root-only, `kernel.unprivileged_bpf_disabled=2`, no capabilities, and no clang, bpftool,
    bpftrace or BCC.
  * Loading requires root or CAP_BPF + CAP_PERFMON, plus a build toolchain or a prebuilt CO-RE object. **NOT TESTED.**
* **Recommendation: Option C, hybrid.**
  * Add an event-driven process source behind one adapter, keep `/proc` polling for enrichment, reconciliation and
    fallback, and never fabricate transitions.
  * Implement **CN_PROC first**: pure Python, no dependencies, verified working unprivileged.
  * It must **self-test its PID namespace** and disable itself (reporting `UNAVAILABLE`) when PIDs cannot be mapped,
    which will be the case in this WSL2 environment.
  * Plan **eBPF as a second backend** for privileged native deployments.
  * Validation of both backends **requires a native Linux VM**; WSL2 can only test the namespace-mismatch fallback path.

## 2. Existing ProcessCollector architecture (inspected)

| Aspect | Implementation (file:line) |
|---|---|
| Polling | `SentinelRuntime._loop` calls `run_once()` every `collectors.poll_interval_seconds` (default **0.5 s**, `config.py:44`). Each collector's `poll()` output is normalized and published to USEF, then `fabric.dispatch()` (`runtime.py:118-140`). |
| Snapshot | `ProcessCollector.snapshot()` iterates `/proc/[0-9]*`. `inspect()` reads `stat`, `status`, `cmdline` and `readlink exe`. Readable processes are keyed by `(pid, starttime)`. |
| Identity | `ProcInfo.key = (pid, starttime)`, where starttime is clock ticks since boot (stat field 22). The Context Graph node key is `process:{pid}:{starttime}` (`context/engine.py:92`). PID reuse becomes a new node, and the old node gets `exited_at`. |
| Creation | Key present now and absent in the previous snapshot: `proc.exec` → `PROCESS_CREATED`. The first snapshot is `proc.baseline` → `PROCESS_OBSERVED`. |
| Exec transition | Same key, changed `comm`, or two readable and different `exe` paths, on a non-zombie: `proc.exec` with `exec_transition=True` and `previous_name`. The Context Graph appends to `exec_history`. |
| Exit | Key absent now: `proc.exit` → `PROCESS_EXITED`. The graph sets `exited_at`. |
| Privilege | `priv.elevated_child`, `priv.setuid_exec`, `priv.cred_change` derived from the snapshot diff. |
| Normalization | `normalize._proc_common`: `pid`, `ppid`, `uid`, `process_name`, plus metadata keys `cmdline`, `exe`, `starttime`, `start_time`, `euid`, `ruid`, `egid`, `rgid`, `parent_name`, `exec_transition`, `previous_name`, `state`, `self`. `target` is `exe` or `name`. |
| Downstream needs | `SEN-003` (`rules.py:150`) triggers on `PROCESS_CREATED` and needs `process_name` and `ctx.ancestry(pid)`, i.e. correct `ppid` links. `SEN-006` (`rules.py:260`) needs `metadata.exe`. The graph needs `pid`, `ppid`, `starttime` and `uid`. |
| Duplicates | Prevented by the snapshot diff: each key produces at most one exec and one exit. There is no cross-source deduplication today, because there is only one process source. |

## 3. Phase 3A improvements and remaining limitations

**Fixed in Phase 3A:**
* Zombie false exec transitions: measured 200 → 0.
* Transient or malformed `/proc` reads no longer fabricate an exit followed by a re-creation.
* Reads are classified as vanished, permission-denied or malformed.
* Parent attribution rejects candidates that started after the child.

**Remaining:**
* Processes that start and exit between polls are invisible.
* Polling latency for anything visible is up to one interval.
* A PID reused while its entry is unreadable keeps the old identity until the entry becomes readable.

## 4. WSL2 kernel and environment findings

| # | Finding | Command / method | Observed | Label |
|---|---|---|---|---|
| E1 | Kernel | `uname -a`, `/proc/version` | `6.6.87.2-microsoft-standard-WSL2 #1 SMP PREEMPT_DYNAMIC Thu Jun 5 18:30:46 UTC 2025`, gcc 11.2.0 | VERIFIED |
| E2 | Distro | `/etc/os-release` | Ubuntu 26.04 LTS, systemd as PID 1 of the distro | VERIFIED |
| E3 | User privileges | `id`; `/proc/self/status` Cap*; `capsh --decode` | uid 1000 (member of `sudo`, not used); CapEff/CapPrm = 0 | VERIFIED |
| E4 | Kernel config | `zcat /proc/config.gz` | `CONFIG_CONNECTOR=y`, `CONFIG_PROC_EVENTS=y`, `CONFIG_BPF=y`, `CONFIG_BPF_SYSCALL=y`, `CONFIG_BPF_JIT=y`, `CONFIG_BPF_EVENTS=y`, `CONFIG_BPF_LSM=y`, `CONFIG_BPF_UNPRIV_DEFAULT_OFF=y`, `CONFIG_DEBUG_INFO_BTF=y`, `CONFIG_DEBUG_INFO_BTF_MODULES=y`, `CONFIG_FTRACE=y`, `CONFIG_TRACEPOINTS=y`, `CONFIG_KPROBES=y`, `CONFIG_PERF_EVENTS=y`, `CONFIG_CGROUP_BPF=y`, `CONFIG_AUDIT=y` | VERIFIED |
| E5 | BTF | `ls -l /sys/kernel/btf/vmlinux` | present, 6,050,732 bytes, world-readable | VERIFIED |
| E6 | tracefs / debugfs | `/proc/mounts`; `ls -ld` | tracefs at `/sys/kernel/tracing` and debugfs at `/sys/kernel/debug`, both `drwx------ root` | VERIFIED |
| E7 | Tracepoint formats | `cat /sys/kernel/tracing/events/sched/sched_process_{fork,exec,exit}/format` | **Permission denied** (format contents not inspectable unprivileged) | NOT AVAILABLE (unprivileged) |
| E8 | BPF sysctls | `/proc/sys/...` | `unprivileged_bpf_disabled=2` (unprivileged `bpf()` disabled, admin-changeable), `bpf_jit_enable=1`, `perf_event_paranoid=2`, `kptr_restrict=1`, `yama.ptrace_scope=1`, `pid_max=4194304` | VERIFIED |
| E9 | Tools | `command -v` | **absent:** bpftool, bpftrace, clang, llc, pahole, perf, strace, auditctl, rustc, cargo; **present:** gcc, cc, python3 3.14.4 | VERIFIED |
| E10 | Libraries | `ldconfig -p`; `importlib.util.find_spec` | `libbpf.so.1` present; Python `bcc`, `pyroute2`, `cffi` absent; `ctypes` present; `socket.AF_NETLINK` present (`socket.NETLINK_CONNECTOR` constant absent, value 11 used) | VERIFIED |
| E11 | cn_proc in kernel | `/proc/kallsyms` names; `/proc/net/connector` | `proc_fork_connector`, `proc_exec_connector`, `proc_exit_connector`, `cn_proc_mcast_ctl` present; `/proc/net/connector` lists `cn_proc 1:1` | VERIFIED |
| E12 | PID namespace | `readlink /proc/self/ns/pid`; `NSpid` in `/proc/<pid>/status` | `pid:[4026532225]`; `NSpid` shows **one** level (e.g. `[663]`), so the parent namespace is not visible from the distro | VERIFIED |
| E13 | CN_PROC unprivileged | probe A1 (bind group 1 + `PROC_CN_MCAST_LISTEN`) | bind ok, listen ok, events received | VERIFIED |
| E14 | CN_PROC PIDs are global | probe A1/A3 | events reference tgid 7164 for our process, whose local PID is 339 | VERIFIED |

## 5. proc connector (CN_PROC) investigation

| Question | Finding | Label |
|---|---|---|
| Facilities present | `CONFIG_CONNECTOR=y`, `CONFIG_PROC_EVENTS=y`, cn_proc registered (E4, E11) | VERIFIED |
| Permission | Unprivileged bind and subscribe succeed on 6.6.87.2 (E13). Older kernels restricted listening (CAP_NET_ADMIN); the exact version boundary must be checked on target kernels. | VERIFIED here / UNKNOWN for other kernels |
| Fork/exec/exit received | Yes. In the 3 churn trials (200, 2,000, 5,000 `/bin/true` children), fork = exec = exit = N exactly | VERIFIED |
| Event contents | Header: `what`, `cpu`, `timestamp_ns`. FORK: parent pid/tgid, child pid/tgid. EXEC: pid/tgid **only**. EXIT: pid/tgid, exit_code, exit_signal, parent pid/tgid. COMM (prctl rename): pid/tgid plus 16-byte comm. UID/GID/SID/PTRACE events also exist. Decoded in probe A1. | VERIFIED (FORK/EXEC/EXIT decoded; UID/GID not exercised) |
| Start time / identity | **No start time in any event.** Only `timestamp_ns` (kernel monotonic clock at the event). Identity must be built as (pid, starttime) by reading `/proc/<pid>/stat` on fork or exec (racy for short-lived processes), or approximated as (pid, fork timestamp). Matching with poll starttime needs tolerance: CLK_TCK=100 gives 10 ms ticks, and the clocks differ (monotonic vs boottime) across suspend. | VERIFIED (layout) / design inference |
| PID namespaces | PIDs are from the **initial** namespace. Inside WSL2 (E12, E14) and containers they do not match `/proc`, and there is no mapping from inside. A native host agent in the initial namespace is unaffected. | VERIFIED (mismatch) / inferred (native) |
| Loss / buffering | Multicast netlink; when the socket buffer (default 212,992 B) overflows, `recv` raises **ENOBUFS**: an explicit loss signal with no count. A non-reading probe produced ENOBUFS (probe A2); a concurrent reader thread had 0 ENOBUFS at 15,049 events (probe A3). SO_RCVBUF can be raised to the `rmem_max` limit. | VERIFIED |
| Ordering | Per-process order fork, then exec, then exit was correct for all 7,200 processes in A3. Global ordering across CPUs is not guaranteed by netlink (events carry `cpu` and `timestamp_ns` for re-ordering). | PARTIALLY VERIFIED |
| Python practicality | Pure stdlib (`socket`, `struct`, `threading`), about 120 lines in the probe. Decode cost **7.8–9.1 µs/event**: 0.118 s CPU for 15,049 events. | VERIFIED |
| WSL2 reliability | Reception works, but the **PIDs are unusable for enrichment and correlation** here. | VERIFIED |
| Native Linux suitability | Available on mainstream distribution kernels (`CONFIG_PROC_EVENTS` is commonly enabled). Permission depends on kernel version. | UNKNOWN until tested on a native VM |
| Enrichment race | Exec events have no name or exe, so Sentinel must read `/proc/<pid>/{stat,status,cmdline,exe}` immediately. For about 1 ms processes the entry may already be gone (or a zombie, with exe unreadable). The success rate could not be measured here because of the namespace mismatch. | NOT TESTED (blocked by E14) |

## 6. eBPF tracepoint investigation

| Question | Finding | Label |
|---|---|---|
| Kernel support | BPF syscall, JIT, BPF events, tracepoints, BTF and BTF modules all enabled (E4, E5) | VERIFIED |
| Tracepoints `sched_process_fork/exec/exit` | The tracefs event directories exist but are root-only, so formats could not be read (E6, E7). These tracepoints are standard on 6.6; **their presence and format here are not verified.** | NOT AVAILABLE (unprivileged) / UNKNOWN |
| Permission to load | `unprivileged_bpf_disabled=2` and CapEff=0 (E3, E8). Loading tracing programs needs root, or CAP_BPF + CAP_PERFMON (plus read access to tracefs for tracepoint IDs, or BTF raw tracepoints). | VERIFIED (blocked) |
| Toolchain | No clang, llc, bpftool, bpftrace or BCC (E9). libbpf.so.1 is present (E10), so a **prebuilt CO-RE object** plus libbpf (via ctypes or a small loader) is a possible route with no compiler at run time. | VERIFIED (absent/present) |
| Data available | Standard tracepoint fields: fork has parent and child comm/pid; exec has filename, pid, old_pid; exit has comm, pid, prio. With BTF CO-RE, a program can read `task->real_parent->tgid`, `task->start_time` (exact identity match with `/proc` starttime after unit conversion), uid/gid, and the namespace PID via `bpf_get_ns_current_pid_tgid`. | UNKNOWN here (documentation-based; not verified) |
| PID/TGID | Kernel `pid` is a thread ID and `tgid` a process ID. Programs must filter thread events (`pid != tgid`) and emit the tgid. | Design inference |
| Buffering / loss | The BPF ring buffer (5.8+) reports reservation failures, which a program can count in a map, giving explicit loss counts. The perf buffer provides lost-sample callbacks. | UNKNOWN here |
| Ordering | The ring buffer is a single MPSC buffer, ordered by commit; the perf buffer is per-CPU and needs merging by timestamp. | UNKNOWN here |
| Python integration | BCC (absent, heavy: needs LLVM at run time); libbpf via ctypes with a prebuilt object (light, more code); a small native loader. | Assessment |
| Deployment | Needs root or capabilities, BTF (common on modern distributions, verified here), a kernel of at least 5.8 for the ring buffer, and possibly LSM or lockdown policies. | Inferred |
| WSL2 | The kernel is capable, but this session cannot verify loading without elevating, which this phase forbids. | NOT TESTED |

## 7. `/proc` polling assessment

| Question | Evidence |
|---|---|
| Interval | Runtime default 0.5 s (`config.py:44`); Phase 2 used 0.25 s |
| Blind spots | Any process whose whole lifetime falls between two polls. Phase 2: **0/40 short-lived processes per run, in all 150 runs** (recall 0.000). Processes shorter than the interval are visible only by chance (for example as unreaped zombies). |
| CPU overhead | Phase 3A: snapshot of 26 processes, median 1.22–1.25 ms. Phase 2 (all three collectors, 250 ms interval): about 8 ms CPU per cycle. This host currently has 77 processes. Cost scales linearly with process count. |
| Snapshot latency | About 1.2 ms for 26 processes; not atomic (processes read one by one). |
| Churn | Diffs are exact for processes alive at both polls. Under churn, the miss rate rises with the fraction of lifetimes shorter than the interval. |
| Shorter interval | Not a solution. A process of about 1 ms needs about 1 ms polling, but one snapshot alone takes about 1.2 ms. At 50 ms, CPU would rise about 10× and still miss sub-50 ms processes. |
| Reconciliation role | **Yes.** Polling provides authoritative (pid, starttime) identity, enrichment (cmdline, exe, uids), detection of processes the event source missed (during loss or reconnection), and exit confirmation. |
| Keep enabled with an event source | **Yes**, at the existing interval, as the reconciler and fallback. |

## 8. Technical comparison

| Criterion | proc connector | eBPF tracepoints | `/proc` polling |
|---|---|---|---|
| Short-lived process capture | **Existence: yes** (5,000/5,000, VERIFIED). Names and exe: racy enrichment (NOT TESTED) | Yes, with in-kernel filename and comm (UNKNOWN here) | No (recall 0.000, VERIFIED) |
| Fork visibility | Yes, parent and child tgid (VERIFIED) | Yes (UNKNOWN here) | Only if alive at a poll |
| Exec visibility | Yes, pid/tgid only (VERIFIED) | Yes, with filename (UNKNOWN here) | Only by comm/exe change across polls |
| Exit visibility | Yes, with exit code and signal (VERIFIED) | Yes (UNKNOWN here) | Yes, delayed up to one interval |
| Identity reliability | pid plus timestamp; starttime only via racy `/proc` read; **global PIDs break mapping in nested namespaces** (VERIFIED) | `task->start_time` plus namespace PID in kernel: exact (UNKNOWN here) | (pid, starttime), exact (VERIFIED) |
| Loss detection | ENOBUFS signal, no count (VERIFIED) | Ring-buffer drop counters (UNKNOWN here) | Not applicable (stateless resnapshot); misses are silent |
| Ordering | Per-process correct in test; cross-CPU unordered (PARTIALLY VERIFIED) | Ring buffer: commit order (UNKNOWN here) | Snapshot-diff order only |
| CPU overhead | About 8 µs/event in Python (VERIFIED) | Lower per event (inferred); load-time cost | About 1.2 ms per snapshot, independent of event rate |
| Python integration | Stdlib only (VERIFIED) | ctypes plus libbpf plus prebuilt object, or BCC (heavy) | Existing |
| Required privileges | None on 6.6.87.2 (VERIFIED); may need CAP_NET_ADMIN on older kernels | root or CAP_BPF + CAP_PERFMON | None |
| Kernel dependencies | CONFIG_PROC_EVENTS | BPF syscall, BTF, ring buffer (5.8+) | procfs |
| WSL2 compatibility | Receives events, but **PIDs unmappable** (VERIFIED) | Unknown; needs elevation to test | Full (VERIFIED) |
| Native portability | High (common kernel option) (inferred) | Medium (privileges, BTF, LSM, lockdown) | Universal |
| Operational complexity | Low | High (build, CO-RE object, capabilities, verifier) | Lowest |
| Suitability as fallback | Medium | Low (often unavailable) | **Best** |

## 9. Python versus Rust assessment

| | Pure Python (CN_PROC) | Python plus native library (libbpf via ctypes) | Small Rust component |
|---|---|---|---|
| Complexity | Low: netlink + struct (prototype about 120 lines) | Medium: ctypes bindings plus a prebuilt BPF object and build pipeline | High: new toolchain (rustc/cargo absent here), FFI or IPC boundary, packaging |
| Runtime overhead | About 8 µs/event measured, i.e. about 2% of one core at 2,700 processes/s (8,000 events/s) | Kernel-side filtering lowers user-space work | Lower per event, but **not needed** at measured rates |
| Dependencies | None | libbpf (present here) plus a CO-RE object | Rust toolchain at build time; binary artefacts per architecture |
| Maintenance and deployment | Same as Sentinel | BPF object versioning against kernels (CO-RE mitigates) | Two languages, cross-compilation, release engineering |
| Kernel access | Netlink is fully accessible from Python | libbpf is the standard path | aya or libbpf-rs: good, but the same kernel requirements |
| Safety | Python memory-safe; only parsing risk | ctypes errors can crash the process | Memory-safe, but adds a process or FFI boundary |

**Conclusion.** Python decoding cost is measured and small relative to the existing collectors. Rust gives **no
measurable advantage** for a CN_PROC source. A native component may be justified **later, only for the eBPF loader**,
and the first candidate is libbpf through ctypes with a prebuilt CO-RE object, not Rust. **Do not rewrite Sentinel in
Rust.**

## 10. Recommended integration architecture

```
CN_PROC listener thread ──(raw lifecycle records, global ns-checked PIDs)──┐
(eBPF backend later, same record format)                                    │
                                                                            v
                        ProcessEventAdapter (enrich from /proc, dedup, loss & gap tracking)
                                                                            │  RawObservation("proc.exec"/"proc.exit"/...)
/proc ProcessCollector (existing, reconciler + fallback) ───────────────────┤
                                                                            v
                        Normalizer (unchanged translators) → USEF → Context Graph → Detection → Incidents
```

* **Separate collector, not an extension of ProcessCollector.**
  * Proposed name: `ProcessEventCollector` (`name="process_events"`), with its own health status.
  * It shares the `ProcInfo` and `inspect()` code by import, and is registered in `runtime.build_collectors` behind a
    new config switch (off by default).
  * Its `poll()` drains a bounded queue filled by the listener thread, which fits the existing `run_once()` model with
    no runtime redesign.
* **Schema: no change needed.** Emit the existing kinds `proc.exec` and `proc.exit` with the same data keys.
* **Mapping:**

  | Kernel event | Sentinel event |
  |---|---|
  | FORK | Recorded internally (identity, ppid); `PROCESS_CREATED` only if no EXEC follows within a short window, i.e. fork-only children |
  | EXEC | `proc.exec` → `PROCESS_CREATED`, or an exec transition (`exec_transition=True`) if the (pid, starttime) is already known |
  | EXIT | `proc.exit` → `PROCESS_EXITED`, with `exit_code` added as metadata via the existing translator. Note: `_proc_common` whitelists metadata keys, so `exit_code` would be dropped unless added; this is a one-line, backward-compatible change for the implementation phase. |

* **Identity.**
  * Read `/proc/<pid>/stat` at fork or exec to obtain the starttime.
  * If the process is already gone, use the event `timestamp_ns` converted to ticks, marked
    `metadata.identity="approx_timestamp"`.
  * The Context Graph key stays `process:{pid}:{starttime}`.
* **Deduplication across sources.**
  * The adapter keeps a short-TTL set of emitted (pid, starttime) creations and exits.
  * The poller's `proc.exec`/`proc.exit` for keys already emitted by the event source are suppressed. Implementation:
    the poller consults a shared "seen" registry, or the adapter owns both and arbitrates. Starttime matching uses a
    one-tick tolerance only when the identity is approximate.
* **Out-of-order events.**
  * Buffer per tgid for one dispatch cycle and order by `timestamp_ns`.
  * An exit before an exec for the same tgid means emit the exec (if enriched) and then the exit; never invent an exec
    without kernel evidence.
* **Disconnect and recovery.**
  * On socket error or ENOBUFS, mark health `DEGRADED`, record `events_lost_signals`, resubscribe, and force an
    immediate `/proc` reconciliation snapshot.
  * Processes alive then are reconciled; processes that lived only during the gap are reported as **unknown loss**,
    never fabricated.
* **Namespace self-test at start.**
  * Fork a child and check that the FORK event's child tgid equals `Popen.pid`.
  * On mismatch (WSL2 here, containers), set `UNAVAILABLE` with the reason "event PIDs from a different PID namespace"
    and leave polling in charge.
* **No fabrication.** Enrichment failures produce events with `exe`/`name` set to None plus
  `metadata.enrichment="unavailable"`. A zombie or vanished process never yields an exec transition, reusing the
  Phase 3A rules.
* **Compatibility.** Same kinds, same keys and same `EventType`s, so USEF consumers and rules work unchanged.
  `SEN-006` simply does not fire when exe is unknown; that should be documented.

## 11. Proposed validation matrix (for the implementation phase; not executed)

Environment: a native Linux VM (kernel ≥ 6.6 plus one older LTS kernel), run unprivileged and as root. WSL2 only for
the namespace-mismatch fallback.

| Scenario | Method | Acceptance criterion |
|---|---|---|
| Rapid create/exit | N = 10,000 `/bin/true` at max rate | Existence recall ≥ 99.9% with 0 ENOBUFS at default buffer, or every loss reported; polling baseline recorded alongside (expected ≈ 0%) |
| Enrichment race | Same, measuring exe/name availability | Report the rate. Pass = no wrong names (0 misattributions); unavailable ones flagged, never guessed |
| Fork tracking | Fork-without-exec children (Python `os.fork`) | 100% fork-only children reported with correct ppid |
| Exec transitions | fork → exec chain, `exec` in shell | Transition events with correct `previous_name`; no duplicates |
| Normal exit | Exit codes 0, 1, and signal kill | Exit events with correct code and signal; exactly one per process |
| Zombies | Unreaped children | 0 false creations or transitions; exit emitted exactly once, at reap time or at kernel exit with documented semantics |
| PID reuse | Small `pid_max` in a disposable VM, or a namespace test | Distinct (pid, starttime) nodes; 0 cross-links |
| Parent exits before child observed | Double-fork daemonise | Child ppid correct at fork time; graph ancestry intact |
| Concurrent creation | 16 parallel spawners | Recall as above; per-tgid order correct |
| High churn | 5 min at sustained max rate | Bounded memory; CPU recorded; loss signals counted |
| Interruption and reconnect | Close socket or kill listener thread mid-run | Health DEGRADED, then RUNNING; reconciliation within one poll; gap reported |
| Event loss | Tiny SO_RCVBUF plus burst | ENOBUFS → loss counter > 0, health DEGRADED, reconciliation run; no fabricated events |
| Poll/event overlap | Both sources enabled | 0 duplicate `PROCESS_CREATED`/`EXITED` per (pid, starttime) |
| Out of order | Injected, reordered records (unit tests) | Correct emitted order; no invented exec |
| Context Graph consistency | Compare graph with ground truth | All edges correct; 0 links to dead or reused PIDs |
| USEF delivery | Existing accounting invariant | delivered = published × subscribers; 0 errors |
| Overhead | Paired blocks (Phase 2F harness pattern), polling-only vs hybrid | CPU and RSS reported with paired ratios; hybrid adds ≤ 5% of a core at 1,000 processes/s (to be confirmed by measurement) |

**Comparison with polling.** Reuse the Phase 2 paired design: same generator schedule, blocks running polling-only
and hybrid back-to-back, calibration, and the independent verifier. Report short-lived recall, enrichment rate,
duplicates and CPU.

## 12. Risks and unresolved questions

1. **Enrichment race rate on native Linux is unknown.** It determines how useful CN_PROC is for the name- and
   exe-based rules SEN-003 and SEN-006. This is the main argument for eBPF later.
2. **The kernel version at which unprivileged CN_PROC listening became possible is unverified**; older targets may
   need CAP_NET_ADMIN.
3. **Containers and WSL2:** global PIDs make CN_PROC unusable without namespace translation (VERIFIED in WSL2).
4. **Clock domains:** `timestamp_ns` (monotonic) vs `/proc` starttime (boottime ticks) diverge after suspend; WSL2 VMs
   suspend.
5. **ENOBUFS gives no count of lost events**, so loss magnitude is unknown, which motivates immediate reconciliation.
6. **eBPF:** tracepoint presence and format, loadability and verifier acceptance on target kernels are all NOT TESTED.
   Secure-boot lockdown or LSM policy may block it.
7. **The runtime loop is single-threaded and polls every 0.5 s.** A listener thread with a bounded queue keeps that
   model, but queue sizing under bursts needs measurement.

## 13. Recommendation

**Option C: hybrid event-driven source plus `/proc` reconciliation.**

* **First backend: CN_PROC.**
  * The only event-driven mechanism verified to work in this environment without privileges or new dependencies.
  * Captured 100% of 1 ms processes, decodes cheaply in Python, and its loss signal is explicit.
* **Hybrid, not CN_PROC alone.**
  * The poller remains the authority for identity and enrichment, the reconciler after loss, and the fallback where
    CN_PROC's global PIDs cannot be mapped (VERIFIED for WSL2).
* **Not Option B now.**
  * eBPF needs root or capabilities and a toolchain or prebuilt object, none of which could be verified here.
  * It should be added later as an alternative backend behind the same adapter, once a native VM test shows the
    CN_PROC enrichment race is unacceptable.
* **Not Option D.** An event-driven source is demonstrably feasible.

**Must be tested later on a native Linux VM:**
* unprivileged CN_PROC on the target kernels;
* namespace self-test success;
* enrichment success rate;
* loss behaviour at high churn;
* for eBPF: tracepoint formats, loading with CAP_BPF + CAP_PERFMON, ring-buffer loss counters.

## 14. Phased plan for the next approved phase

| Phase | Content | Exit criterion |
|---|---|---|
| 3C-1 | `ProcessEventCollector` (CN_PROC, pure Python): listener thread, bounded queue, decode, namespace self-test, health/loss counters; config switch off by default | Unit tests with recorded netlink payloads; self-test reports UNAVAILABLE on WSL2 |
| 3C-2 | Adapter: enrichment via existing `inspect()`, (pid, starttime) identity, cross-source dedup registry, out-of-order buffering, reconnect plus forced reconciliation | Matrix rows: zombie, PID reuse, overlap, out-of-order, loss (unit plus injected) |
| 3C-3 | Native Linux VM validation (unprivileged and root, two kernels) | Section 11 acceptance criteria |
| 3C-4 | Paired overhead and recall benchmark vs polling-only (Phase 2F harness pattern; new results directory) | Verified report |
| 3D (optional) | eBPF backend (libbpf via ctypes plus prebuilt CO-RE object) behind the same adapter | Only if the 3C-3 enrichment rate is insufficient |

---

## Appendix A: probes (all unprivileged, read-only, run from the session scratchpad)

* **A0 `probe3b.sh`:** uname, os-release, capabilities, `/proc/config.gz` grep, BTF, tracefs and debugfs, tracepoint
  format reads, BPF sysctls, tool and library presence, `/proc/kallsyms` names, `/proc/net/connector`, PID
  namespace. Results: section 4.
* **A1 `cnproc_probe.py`:** opens `AF_NETLINK/NETLINK_CONNECTOR(11)`, binds group `CN_IDX_PROC`, sends
  `PROC_CN_MCAST_LISTEN`, spawns 20 `/bin/true`, decodes FORK/EXEC/EXIT/COMM, then `PROC_CN_MCAST_IGNORE`.
  Result: 93 events received; the PIDs did not match local PIDs (global namespace).
* **A2 `cnproc_churn.py`:** `NSpid` check (single level); non-reading burst produces `ENOBUFS`.
* **A3 `cnproc_churn2.py`:** concurrent reader thread; N = 200 / 2,000 / 5,000. Fork = exec = exit = N, ENOBUFS 0,
  per-process order correct, reader CPU 0.006 / 0.049 / 0.118 s (7.8–9.1 µs/event), spawn rate about 2,640–2,700/s,
  inferred global tgid 7164 vs local PID 339.
