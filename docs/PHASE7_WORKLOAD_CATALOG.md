# Phase 7 workload catalogue

The live workload uses ordinary-user code, owned files and loopback sockets. It generates no exploit or malware activity and makes no response requests. An independent process driver launches Python children of two requested dwell classes, records their PID/starttime breadcrumbs and reaps them. Each active round also runs a harmless shell command, owned binary file creation/copy/rename and tar readback, a small local SQLite transaction, deterministic arithmetic and a bounded loopback exchange. A clean comparison checks the same round checksums and class counts within each block.

| Level | Short / long children | Maximum simultaneous timed children | File bytes | SQLite rows | Arithmetic terms |
| --- | ---: | ---: | ---: | ---: | ---: |
| Idle | 0 / 0 | 0 | 0 | 0 | 0 |
| Light | 6 / 2 | 2 | 32,768 | 32 | 40,000 |
| Moderate | 16 / 8 | 4 | 131,072 | 128 | 160,000 |
| Elevated | 32 / 12 | 4 | 262,144 | 256 | 400,000 |

Idle waits for two seconds and tests observation overhead in the absence of an owned workload. Short and long dwell requests are 4 ms and 400 ms, and process wall lifetime includes Python startup and scheduling. Only the timed Python children have lifecycle ground truth. The owned shell process and API client traffic are workload components. Each sustained segment schedules one moderate round every five seconds. The required native run is two 600-second segments with a single safe restart. Any optional longer soak requires a separate declared budget.

The Phase 7 holdout uses accepted event constructors with new seeds, authored case families, independent dispositions and additional context transforms. Detection has six families and 144 cases. It mixes complete evidence, delayed or duplicated delivery, omitted stages, routine administration, authorization absent from telemetry, unrelated identities, partial attribution and continuity cuts. Policy has 80 paired constructed incident snapshots across ten dispositions, including authorized maintenance, stale episodes, missing evidence, ambiguous owners and replayed receipts. Prior Phase 4/5 cohorts remain historical. A modelled suspicious label describes an experimental scenario, not a live actor's intent.

All generated identifiers in the published synthetic corpora are fixtures. Live logs, event databases and ground-truth PID values stay private. Published live results contain aggregated capture counts, elapsed/CPU time, RSS, bounded queues and equivalent config identifiers. [Protocol](../scripts/phase7/protocol.json)
