# Phase 4 final acceptance report

**Phase 4 is accepted within its controlled fixture and native integration scope.** Independent review of the corrective native Kali smoke verified all 14 mandatory gates. The original failed smoke remains part of the research record. The contextual profile is opt-in and audit-only. The default profile retains the seven Phase 3 rules.

## Source and evidence

| Item | Verified record |
|---|---|
| Accepted Phase 3 anchor | `47020e0db92677eac4e42250c471d92d58ce6868`, owner-reported |
| Corrective Phase 4 candidate | `scripts/native_validation/phase4_native_smoke_corrective_candidate_20261203.sha256`, 173 entries |
| Candidate SHA-256 | `0a13d3cb49a321ff3f04815d0bb8140656c9bba02c49d68a6a1d4664c71c78b1` |
| Native session | `/home/kali/sentinel-validation/phase4-corrected-20261203T054144Z-U3s9m9` |
| Export | `Sentinel_evidence/phase4-corrected-20261203T054144Z-U3s9m9/phase4-native-smoke.tar.gz` |
| Archive SHA-256 and size | `2ccfdbe2cc6eb7e5f9493108520792a4a163134a77d27d83f0f61aac6fad360a`, 681,485 bytes |
| Transfer and backup | 174 transfer paths, including the manifest; 167 backed-up paths and seven previously absent. Backup hashes, source share and before/after source lists verified. |
| Exit statuses | Native smoke 0, post-run integrity 0 and owner gate review 0 |

The archive verified against the exported `SHA256SUMS`. Independent extraction rejected unsafe or duplicate members and found 207 unique entries. An independent SQLite reader verified the archived database. Its WAL was empty. The underlying per-gate values and SQLite evidence agreed with `smoke.json`, the native log and the gate review. [Checksums and reproducibility](../benchmark-results/phase4-final-acceptance-20261203/README.md)

## Mandatory gates

| Gate | Independently verified basis |
|---|---|
| `native_environment` | Kali native Linux on ext4, kernel `6.16.8+kali-amd64`, Python 3.14.7, four online CPUs, UID 1000, approximately 5.9 GiB RAM, zero swap usage at preparation |
| `source_before` | Candidate digest and all 173 successful source checks recorded before execution |
| `cn_proc_self_test` | Compatible namespace with the test child matching FORK and EXIT, connector running |
| `network_baseline` | A completed runtime loop, healthy network collector, readable IPv4 TCP table and baseline emission disabled |
| `owned_service_workload` | Test-owned service PID 15214 exited zero and produced the expected shell receipt |
| `persisted_sen_103` | One matching detection and one persisted incident in SQLite |
| `exact_parent_child_evidence` | Parent 15214/starttime 142079 and child 15231/starttime 142279. The child's PPID and parent starttime match the parent receipt. Both have continuity generation 0. |
| `owned_tcp_visible_in_procfs` | Both owned IPv4 endpoint tuples match established kernel rows by inode |
| `new_loopback_observation` | Two genuine non-baseline SQLite connection receipts match the owned tuples and inodes within the observed interval |
| `sqlite_readback` | Independent integrity check, event and incident linkage, detection and policy readback |
| `audit_no_executed_response` | Audit `LOG` completed, with zero executed containment actions |
| `clean_shutdown` | Collector, fabric and storage pending counts ended at zero. Zero shutdown timeouts. |
| `source_after` | Same 173 file checks and candidate digest, with exit 0 |
| `coherent_report` | Gate evidence, row counts, flags and exits reconciled. Final shutdown and runtime accounting agree with SQLite. |

## Native network, detection and delivery

Baseline readiness took 51.585 ms. The network collector had completed its first poll in the first complete runtime loop before socket creation. The kernel snapshot observed `127.0.0.1:58506 → 127.0.0.1:43883` on inode **36775** and the reverse endpoint on inode **36776**. Both were stored as new connection records after the second poll. The probe completed in 117.085 ms. Event IDs were `3a3cf69585ad465c8e540be7ed4dbf04` and `d727b8f95c384bf08de582e249a0b579`. Both carried `fd_inode` attribution. The final collector detail records that 129 processes were uninspectable. The observation supports a controlled loopback integration claim and supplies no general exact network-process identity guarantee.

Incident `d80d6c3951fc426a` was anchored to `process:15231:142279` with detection `8472880bce124d72bb944ba033414a90`. The ordered supporting receipts were service event `b880a0d5131e479687ab06c621f3098a` then shell event `1ce6490fadbc4972b7b94628b28fca16`. Both were native CN_PROC process creations and present in the SQLite incident linkage. Rule severity was high. The incident score was 20.0 in the normal band, with observed evidence and confidence 1.0. The audit policy completed its `LOG` decision. No containment executed.

| Native metric | Result |
|---|---:|
| Runtime loops | 45 |
| Connector / process polling observations | 98 / 210 |
| Network / USB / file observations | 3 / 2 / 0 |
| Network breakdown | 2 connection receipts and 1 listener |
| Normalized / admitted / dispatched / complete fan-outs / stored events | 313 at each stage |
| SQLite incidents / detections / linked events / policy decisions | 1 / 1 / 2 / 1 |
| Context nodes / edges / uncertain lifecycle receipts | 250 / 183 / 8 |
| Runtime, collector, rule, subscriber and storage errors | 0 reported |
| Drops, partial or failed fan-outs, and pending work after shutdown | 0 reported |

The connector reported zero ENOBUFS, truncation, socket failure, queue overflow and advisory sequence discontinuities in this session. The disconnected final socket snapshot provided no socket drop counter. The number of lost notifications remains unavailable. Zero reported loss in one short smoke does not establish general lossless collection. [Independent machine-readable acceptance](../benchmark-results/phase4-final-acceptance-20261203/independent-acceptance.json)

## Corrective history and test provenance

The original native session `phase4-20261203T051844Z-V2poUs` retains exit 2 and its failed acceptance. Its archive SHA-256 is `61f5c1bfc6f6db792ccc6ea3e324a4ea8c8619e9b148ebf65fdb28d147dcaa68`. It proved one correct SEN-103 detection and recorded zero network observations. Controlled reproduction demonstrated that sockets open before the first baseline snapshot could be suppressed. The precise ordering of socket creation and the initial snapshot in that historical run remains unknown. The old gate also rejected an executed audit `LOG`. The correction synchronizes readiness with a completed runtime loop, matches fresh persisted endpoints and separates audit bookkeeping from containment.

The corrective focused WSL suite passed 100 tests. Ten isolated asynchronous WSL cases each persisted both endpoints. Full corrective WSL collected 864 tests, with 863 passed, zero failures, one CN_PROC namespace skip and one existing Starlette TestClient warning, in 169.72 seconds. The accepted Phase 4 dashboard retained its build, renderer checks and read-only browser verification for both legacy and contextual incident displays. The corrective batch and closure required no dashboard changes. [Correction and WSL verification](../benchmark-results/phase4-native-smoke-correction-20261203/VERIFICATION.md) · [Dashboard verification](../benchmark-results/phase4-context-20261203/CANDIDATE.md)

## Controlled research conclusion

The original dataset, labels, configurations and performance records were verified. Counts and metrics below were recomputed from recorded predictions across 72 development and 210 held-out scenarios, including 30 ambiguous held-out cases reported separately.

| Metric | Phase 3 | Phase 4 audit pilot |
|---|---:|---:|
| True positives / true negatives | 92 / 4 | 78 / 78 |
| False positives / false negatives | 74 / 10 | 0 / 24 |
| Precision | 55.42% | 100.00% |
| Recall | 90.20% | 76.47% |
| F1 | 68.66% | 86.67% |
| Median throughput, receipts/s | 18,146 | 23,907 |
| Median logical detection delay | 2.76 s | 9.12 s |
| Ambiguous with alerts / total ambiguous | 27 / 30 | 0 / 30 |

The hypothesis is **partially supported within the controlled experimental scope**. The pilot had fewer false positives and a higher F1 on these fixtures, with lower recall and a longer wait for corroboration. Native integration verified SEN-103 and new loopback collection. The fixture precision, throughput and delay values do not estimate real-world detection accuracy or performance. No statistical significance claim follows. [Research summary](../benchmark-results/phase4-final-acceptance-20261203/research-and-lineage.json)

## Remaining scope and next decision

Five other contextual hypotheses still have controlled rather than fully attributed native evidence. Native SEN-105, physical USB insertion/removal, complete live file/USB/network identity linkage, broad deployment and sustained-load behaviour remain unverified. Keep the profile audit-only and opt-in. Phase 5 planning starts with consented audit evidence, predeclared benign and ambiguous cases, measured live attribution gaps, and resource and safety thresholds. Approve that scope and its privacy/evidence safeguards before implementation.

All 173 native-tested files verify using the current paths and seven saved pre-closure documentation copies. Production and smoke code remained unchanged during closure. The owner reviews the merged 132-path allowlist before any commit. [Release review](PHASE4_FINAL_RELEASE_REVIEW.md) · [Dashboard commands](PHASE4_DEVELOPMENT_CHECKPOINT.md#dashboard-demonstrations)
