# Threat Model (v0.1)

## Scope
Sentinel monitors one Linux endpoint (developed on WSL2) and runs as an **unprivileged user**. It detects
suspicious behaviour in five categories: process, file, network, privilege and device. It is a research prototype
and not a hardened security product.

## What Sentinel is designed to notice

| Category | Behaviour | Telemetry | Rule(s) | Evidence strength |
|----------|-----------|-----------|---------|-------------------|
| Process | Service process spawning a shell or admin tool (web-shell pattern) | procfs ancestry | SEN-003 | observed / inferred |
| Process | Execution from writable or temporary locations; deleted binaries | `/proc/<pid>/exe` | SEN-006 | observed |
| File | Mass modification / renaming (ransomware-like) | inotify | SEN-004 | observed changes, **unknown actor** |
| File | Sensitive file change after a privilege gain | inotify + procfs | SEN-002 | temporal unless the file event has a PID |
| Network | Shell or interpreter with an outbound external connection (reverse shell / C2 indicator) | `/proc/net` + fd inode | SEN-005 | observed |
| Privilege | Unexpected process gains euid 0; setuid execution; credential change | procfs `Uid:` | SEN-007, SEN-002 | observed |
| Device | USB device followed by shell activity and an outbound connection | sysfs + procfs + `/proc/net` | SEN-001 | USB→shell temporal or inferred |

## Out of scope / known blind spots (an attacker can exploit these)
- **Short-lived activity.** Processes and connections that finish within one poll interval (0.25–0.5 s) can be
  missed entirely. *Mitigation planned:* eBPF / proc connector.
- **File attribution.** inotify cannot say who changed a file, so SEN-004 and SEN-002 cannot name the actor from
  the file event itself.
- **Rootkits and kernel-level tampering.** Sentinel trusts procfs and sysfs. A kernel-level attacker can hide from them.
- **Name-based heuristics.** The lists of shells, servers and admin tools match on `comm`. Renaming a binary evades
  them (the lab simulation shows the reverse: a copy of `sh` named `nginx`). `exe` paths partly compensate.
- **Unprivileged visibility.** Without root, other users' `/proc/<pid>/fd` and `exe` are unreadable, so socket
  attribution and untrusted-location checks are partial for their processes.
- **Memory-based attacks** (injection, fileless execution), container escape, kernel exploits: no telemetry.
- **Evasion of time windows.** Spreading the steps of SEN-001 or SEN-002 beyond their windows defeats them.

## Threats to Sentinel itself

| Threat | Current control | Gap |
|--------|-----------------|-----|
| Tampering with the SQLite database | Stored under the user's home directory, outside the repo | Same user can modify it; no integrity protection |
| Killing the Sentinel process | — | No watchdog (planned systemd unit on native Linux) |
| Flooding USEF to hide activity | Bounded buffer; low-priority events evicted first; drops counted and shown in the dashboard | A determined flood can still cause loss |
| Malformed telemetry | pydantic validation; translation failures counted, never guessed | — |
| A faulty consumer or plugin | Per-subscriber error isolation and quarantine | Runs in the same process (no sandbox) |
| API abuse | Binds to 127.0.0.1; mutations need `SENTINEL_API_TOKEN` (constant-time compare); disabled if unset; validated bodies | No TLS; no per-user authentication |
| Response misfire (BLOCK hits the wrong process) | Audit mode by default; enforce mode: identity = (pid, starttime) verified after opening a pidfd, signal sent via pidfd (reuse-proof); guards for PID 1, protected PIDs, own lineage, root, allow-list; SIGSTOP is reversible | Only the anchor process is suspended; descendants continue |

## Safety principles for testing
All tests and simulations generate harmless local activity only:
- localhost sockets;
- files under the test tmp dir or `/tmp/sentinel-lab`;
- a copy of `/bin/sh` named `nginx` running `id`;
- a `sleep` process suspended in enforce-mode tests.

No external systems are contacted, no malware is executed and no privileges are used.
