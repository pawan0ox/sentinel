# Phase 3D.5 native comparison: phase3d5-native-comparison-20261129T181930Z

Experiment status: **complete**. No architectural conclusion is drawn automatically.

| Config | Planned | Valid | Source hashes consistent |
|---|---|---|---|
| A | 3 | 3 | True |
| B | 3 | 3 | True |
| C | 3 | 3 | True |
| D | 3 | 3 | True |

## Per batch (median [min-max] over valid runs; methodology 3d4f.3)

| Config | Mode | Batch | Exact creation | Full metadata | Generated |
|---|---|---|---|---|---|
| A | events | batch10 | 50 [49-50] n=3 | 47 [47-49] n=3 | 50 [50-50] n=3 |
| A | events | batch100 | 189 [106-195] n=3 | 143 [59-158] n=3 | 500 [500-500] n=3 |
| A | events | batch50 | 110 [86-144] n=3 | 93 [65-115] n=3 | 250 [250-250] n=3 |
| A | hybrid | batch10 | 47 [45-50] n=3 | 43 [42-49] n=3 | 50 [50-50] n=3 |
| A | hybrid | batch100 | 193 [108-235] n=3 | 125 [53-139] n=3 | 500 [500-500] n=3 |
| A | hybrid | batch50 | 97 [93-137] n=3 | 74 [67-105] n=3 | 250 [250-250] n=3 |
| B | events | batch10 | 50 [49-50] n=3 | 49 [45-50] n=3 | 50 [50-50] n=3 |
| B | events | batch100 | 203 [156-238] n=3 | 160 [108-192] n=3 | 500 [500-500] n=3 |
| B | events | batch50 | 128 [111-150] n=3 | 104 [85-121] n=3 | 250 [250-250] n=3 |
| B | hybrid | batch10 | 50 [48-50] n=3 | 48 [47-50] n=3 | 50 [50-50] n=3 |
| B | hybrid | batch100 | 203 [164-219] n=3 | 112 [109-173] n=3 | 500 [500-500] n=3 |
| B | hybrid | batch50 | 123 [54-147] n=3 | 102 [25-133] n=3 | 250 [250-250] n=3 |
| C | events | batch10 | 50 [50-50] n=3 | 50 [50-50] n=3 | 50 [50-50] n=3 |
| C | events | batch100 | 204 [130-227] n=3 | 168 [83-168] n=3 | 500 [500-500] n=3 |
| C | events | batch50 | 128 [109-138] n=3 | 104 [83-108] n=3 | 250 [250-250] n=3 |
| C | hybrid | batch10 | 50 [46-50] n=3 | 48 [44-50] n=3 | 50 [50-50] n=3 |
| C | hybrid | batch100 | 182 [156-265] n=3 | 120 [93-200] n=3 | 500 [500-500] n=3 |
| C | hybrid | batch50 | 145 [141-170] n=3 | 115 [81-136] n=3 | 250 [250-250] n=3 |
| D | events | batch10 | 50 [50-50] n=3 | 49 [49-50] n=3 | 50 [50-50] n=3 |
| D | events | batch100 | 253 [227-294] n=3 | 193 [159-266] n=3 | 500 [500-500] n=3 |
| D | events | batch50 | 126 [122-150] n=3 | 103 [96-115] n=3 | 250 [250-250] n=3 |
| D | hybrid | batch10 | 50 [50-50] n=3 | 49 [49-50] n=3 | 50 [50-50] n=3 |
| D | hybrid | batch100 | 262 [145-273] n=3 | 218 [62-232] n=3 | 500 [500-500] n=3 |
| D | hybrid | batch50 | 95 [90-138] n=3 | 66 [55-108] n=3 | 250 [250-250] n=3 |

## Collector-wide timing (ns; median [min-max] of per-run values)

| Config | Mode | Metric | Value |
|---|---|---|---|
| A | events | receipt_to_processing_start.p95_ns | 3.277e+04 [3.277e+04-3.277e+04] n=3 |
| A | events | procfs_child.mean_ns | 1.611e+05 [1.455e+05-1.714e+05] n=3 |
| A | events | handle_exec.mean_ns | 2.037e+05 [1.867e+05-2.325e+05] n=3 |
| A | events | ingest_lock_hold.p95_ns | 5.243e+05 [5.243e+05-5.243e+05] n=3 |
| A | events | poll_total.p95_ns | 8.389e+06 [8.389e+06-1.058e+07] n=3 |
| A | events | queue_residence.p95_ns | 5.012e+08 [5.01e+08-5.05e+08] n=3 |
| A | events | loss_events | 0 [0-0] n=3 |
| A | events | queue_dropped | 0 [0-0] n=3 |
| A | events | queue_high_water | 216 [216-216] n=3 |
| A | events | harness_cpu_s | 0.5097 [0.5097-0.5161] n=3 |
| A | events | maxrss_kb_after | 4.605e+04 [4.599e+04-4.606e+04] n=3 |
| A | hybrid | receipt_to_processing_start.p95_ns | 3.277e+04 [3.277e+04-3.277e+04] n=3 |
| A | hybrid | procfs_child.mean_ns | 1.683e+05 [1.652e+05-2.054e+05] n=3 |
| A | hybrid | handle_exec.mean_ns | 2.409e+05 [2.1e+05-2.541e+05] n=3 |
| A | hybrid | ingest_lock_hold.p95_ns | 1.049e+06 [5.243e+05-1.049e+06] n=3 |
| A | hybrid | poll_total.p95_ns | 9.635e+06 [8.389e+06-1.1e+07] n=3 |
| A | hybrid | queue_residence.p95_ns | 5.369e+08 [5.369e+08-5.813e+08] n=3 |
| A | hybrid | loss_events | 0 [0-0] n=3 |
| A | hybrid | queue_dropped | 0 [0-0] n=3 |
| A | hybrid | queue_high_water | 216 [193-216] n=3 |
| A | hybrid | harness_cpu_s | 0.8035 [0.7746-0.8273] n=3 |
| A | hybrid | maxrss_kb_after | 5.143e+04 [5.143e+04-5.15e+04] n=3 |
| B | events | receipt_to_processing_start.p95_ns | 3.277e+04 [3.277e+04-3.277e+04] n=3 |
| B | events | procfs_child.mean_ns | 1.572e+05 [1.567e+05-1.726e+05] n=3 |
| B | events | handle_exec.mean_ns | 2.077e+05 [1.99e+05-2.557e+05] n=3 |
| B | events | ingest_lock_hold.p95_ns | 5.243e+05 [5.243e+05-5.243e+05] n=3 |
| B | events | poll_total.p95_ns | 9.475e+06 [8.389e+06-1.109e+07] n=3 |
| B | events | queue_residence.p95_ns | 5.01e+08 [5.001e+08-5.042e+08] n=3 |
| B | events | loss_events | 0 [0-0] n=3 |
| B | events | queue_dropped | 0 [0-0] n=3 |
| B | events | queue_high_water | 216 [200-216] n=3 |
| B | events | harness_cpu_s | 0.5035 [0.5005-0.5147] n=3 |
| B | events | maxrss_kb_after | 4.614e+04 [4.596e+04-4.682e+04] n=3 |
| B | hybrid | receipt_to_processing_start.p95_ns | 3.277e+04 [3.277e+04-3.277e+04] n=3 |
| B | hybrid | procfs_child.mean_ns | 1.833e+05 [1.671e+05-1.847e+05] n=3 |
| B | hybrid | handle_exec.mean_ns | 2.76e+05 [2.45e+05-2.922e+05] n=3 |
| B | hybrid | ingest_lock_hold.p95_ns | 1.049e+06 [5.243e+05-1.049e+06] n=3 |
| B | hybrid | poll_total.p95_ns | 9.368e+06 [8.389e+06-1.01e+07] n=3 |
| B | hybrid | queue_residence.p95_ns | 5.855e+08 [5.369e+08-5.956e+08] n=3 |
| B | hybrid | loss_events | 0 [0-0] n=3 |
| B | hybrid | queue_dropped | 0 [0-0] n=3 |
| B | hybrid | queue_high_water | 215 [195-216] n=3 |
| B | hybrid | harness_cpu_s | 0.8315 [0.8044-0.8649] n=3 |
| B | hybrid | maxrss_kb_after | 5.151e+04 [5.147e+04-5.219e+04] n=3 |
| C | events | receipt_to_processing_start.p95_ns | null |
| C | events | procfs_child.mean_ns | null |
| C | events | handle_exec.mean_ns | null |
| C | events | ingest_lock_hold.p95_ns | null |
| C | events | poll_total.p95_ns | null |
| C | events | queue_residence.p95_ns | null |
| C | events | loss_events | 0 [0-0] n=3 |
| C | events | queue_dropped | 0 [0-0] n=3 |
| C | events | queue_high_water | null |
| C | events | harness_cpu_s | 0.4757 [0.4733-0.4856] n=3 |
| C | events | maxrss_kb_after | 4.618e+04 [4.613e+04-4.622e+04] n=3 |
| C | hybrid | receipt_to_processing_start.p95_ns | null |
| C | hybrid | procfs_child.mean_ns | null |
| C | hybrid | handle_exec.mean_ns | null |
| C | hybrid | ingest_lock_hold.p95_ns | null |
| C | hybrid | poll_total.p95_ns | null |
| C | hybrid | queue_residence.p95_ns | null |
| C | hybrid | loss_events | 0 [0-0] n=3 |
| C | hybrid | queue_dropped | 0 [0-0] n=3 |
| C | hybrid | queue_high_water | null |
| C | hybrid | harness_cpu_s | 0.7784 [0.7754-0.8207] n=3 |
| C | hybrid | maxrss_kb_after | 5.121e+04 [5.118e+04-5.125e+04] n=3 |
| D | events | receipt_to_processing_start.p95_ns | null |
| D | events | procfs_child.mean_ns | null |
| D | events | handle_exec.mean_ns | null |
| D | events | ingest_lock_hold.p95_ns | null |
| D | events | poll_total.p95_ns | null |
| D | events | queue_residence.p95_ns | null |
| D | events | loss_events | 0 [0-0] n=3 |
| D | events | queue_dropped | 0 [0-0] n=3 |
| D | events | queue_high_water | null |
| D | events | harness_cpu_s | 0.4842 [0.4814-0.4886] n=3 |
| D | events | maxrss_kb_after | 4.599e+04 [4.581e+04-4.605e+04] n=3 |
| D | hybrid | receipt_to_processing_start.p95_ns | null |
| D | hybrid | procfs_child.mean_ns | null |
| D | hybrid | handle_exec.mean_ns | null |
| D | hybrid | ingest_lock_hold.p95_ns | null |
| D | hybrid | poll_total.p95_ns | null |
| D | hybrid | queue_residence.p95_ns | null |
| D | hybrid | loss_events | 0 [0-0] n=3 |
| D | hybrid | queue_dropped | 0 [0-0] n=3 |
| D | hybrid | queue_high_water | null |
| D | hybrid | harness_cpu_s | 0.8019 [0.7583-0.8139] n=3 |
| D | hybrid | maxrss_kb_after | 5.111e+04 [5.106e+04-5.13e+04] n=3 |
