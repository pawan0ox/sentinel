# Phase 7 integrated performance

The WSL2 campaign ran 80 independent timed workers across four profiles, four intensities and five randomized blocks. Workload-only is the baseline. Polling uses the accepted legacy detector and policy. Contextual polling adds the opt-in contextual detector and evidence policy. Managed polling adds the actual authenticated loopback API. Only polling-based configurations were eligible on WSL2. The two extra 60-second segments were a separate restart experiment.

## Workload duration and worker cost

Each pair shares the workload block seed and verified operation checksum. Active duration starts before launching the workload worker and ends after reaping it. Warm-up, drain and shutdown are measured separately or excluded as declared. Worker CPU includes the runner and Sentinel threads. The child CPU measure covers the workload. RSS is the maximum sample from each trial. All table entries are cell medians with five runs per entry.

| Intensity | Workload-alone duration | Polling | Contextual polling | Managed polling | Managed paired % vs alone | Managed worker CPU | Managed sampled RSS |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Idle | 2.171 s | 2.223 s | 2.176 s | 2.226 s | +2.51% | 0.052 s | 62.1 MiB |
| Light | 0.668 s | 0.669 s | 0.669 s | 0.671 s | +0.42% | 0.028 s | 62.1 MiB |
| Moderate | 1.118 s | 1.120 s | 1.169 s | 1.170 s | +0.20% | 0.034 s | 62.2 MiB |
| Elevated | 1.669 s | 1.672 s | 1.671 s | 1.672 s | −0.01% | 0.042 s | 62.1 MiB |

Paired percentages are medians of the five within-block percentages. They therefore differ from ratios of table medians. For moderate and elevated profiles the managed worker incurred median paired CPU differences of **+13.86 ms** and **+13.26 ms** versus the API-free contextual profile. Their paired wall-time medians were **−0.41 ms** and **+2.27 ms**. Clock and scheduling variation exceeded these wall differences. Against workload alone, exploratory bounds for the median paired delay were −247.6 to +53.1 ms at moderate load and −144.7 to +19.4 ms at elevated load. The median managed child CPU was 0.295 s at moderate load and 0.481 s at elevated load. Sampler CPU across individual timed workers ranged from 0.8 to 7.2 ms and is included in the worker total.

The maximum sampled RSS across managed trials was 62.45 MiB. The predeclared 50% median wall-overhead and 256 MiB RSS limits were satisfied on WSL2, with a positive moderate paired median. This supports H5 in the measured WSL regime. The four-configuration design separates the API increment from the contextual profile, but the measured increments include concurrent scheduling, real collector work and the evaluation harness. General latency improvement, fleet overhead and sustained native overhead remain unestablished.

## Throughput, latency and storage

Managed moderate and elevated profiles normalized a median of **17.09** and **17.95** receipts per active second. These are observed rates under this workload rather than maximum throughput. The median per-trial median authenticated loopback request time was **5.24 ms** at moderate and **6.46 ms** at elevated load. Each short managed trial includes an authenticated sweep through four endpoint shapes. The longer segments refresh every 15 seconds. The API timing includes localhost HTTP, authentication, query and serialization, and excludes browser rendering.

Median managed peak database plus sidecar size was **354,136** and **432,416 bytes** at moderate and elevated load. Median runtime shutdown durations were about **14 ms** in both managed cells after the predeclared drain. Individual SQLite transaction latency and kernel-to-receipt latency were unavailable. Persistence, process coverage and historical efficiency use different denominators. [Machine-readable results](../benchmark-results/phase7-development-20261203/wsl-summary.json) · [Figure](../benchmark-results/phase7-development-20261203/figures/wsl-system-resources.svg)

## Historical efficiency comparison

The Phase 1 batch-100 archive retained 75 valid attempts. Independent/USEF CPU ratios rose from **0.874×** at one consumer to **2.427×**, **3.416×** and **4.499×** at four, eight and sixteen consumers. The Phase 2 verifier passed 17 checks over 156 preserved attempts. At four and eight consumers, independent/shared-direct was **2.507×** and **4.029×**, and independent/USEF was **2.568×** and **4.109×**. USEF/direct was **0.973×** and **1.016×**. The two shared versions cut redundant collection under these archived workloads. The incremental CPU effect of adding USEF to already shared collection was small and changed direction across the two cells. H1 is supported for shared collection in the historical scope. The ratios concern scoped monitor CPU and cannot be applied to full-system speed. [Recomputed historical evidence](../benchmark-results/phase7-development-20261203/historical-recomputed.json)

## Native Kali closure

Five matched blocks per intensity ran on four CPUs using local ext4. Each cell below is a median from five independent trials. Worker CPU includes harness and sampler time, which the machine-readable result also reports separately. Workload CPU covers the reaped children. RSS is the per-trial maximum sampled RSS. Active receipt rates measure the collected workload, whose observation yield varies by profile.

| Intensity | Profile | Wall s | Paired wall vs alone | Worker CPU ms | Workload CPU ms | RSS MiB | Receipts/s | Peak SQLite + sidecars bytes | Shutdown s |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| Moderate | Workload only | 1.032 | 0% | 7.5 | 299.8 | 45.95 | — | — | — |
| Moderate | Polling | 1.024 | −0.71% | 46.3 | 293.8 | 47.95 | 24.42 | 572,496 | 0.007 |
| Moderate | Events | 1.032 | +1.12% | 34.6 | 306.9 | 47.29 | 63.00 | 403,576 | 0.139 |
| Moderate | Hybrid | 1.066 | +1.25% | 67.2 | 301.7 | 48.34 | 67.55 | 663,136 | 0.168 |
| Moderate | Contextual hybrid | 1.032 | −1.29% | 69.7 | 308.8 | 47.68 | 68.83 | 663,136 | 0.059 |
| Moderate | Managed hybrid | 1.024 | −2.13% | 80.5 | 299.2 | 66.27 | 69.32 | 720,816 | 0.216 |
| Elevated | Workload only | 1.541 | 0% | 7.8 | 507.2 | 46.02 | — | — | — |
| Elevated | Polling | 1.535 | −0.94% | 68.1 | 498.8 | 48.08 | 25.10 | 675,496 | 0.002 |
| Elevated | Events | 1.551 | +0.0003% | 51.5 | 508.6 | 47.57 | 68.34 | 547,776 | 0.133 |
| Elevated | Hybrid | 1.561 | +0.73% | 106.6 | 511.8 | 48.85 | 78.16 | 840,296 | 0.132 |
| Elevated | Contextual hybrid | 1.536 | +0.16% | 104.8 | 506.2 | 46.76 | 76.58 | 832,056 | 0.099 |
| Elevated | Managed hybrid | 1.535 | −0.57% | 120.4 | 501.4 | 66.63 | 80.75 | 860,896 | 0.009 |

The managed median per-trial median authenticated request time was **2.89 ms** moderate and **2.91 ms** elevated. Its paired worker CPU increase over API-free contextual hybrid was **9.88 and 22.94 ms**. The maximum sampled managed RSS in timed trials was **66.82 MiB**. Maximum sampled queue depths across monitored timed trials were connector 48, fabric 20 and storage zero. Maximum sampled runtime loop duration was 29.40 ms across those timed trials. Loop time is a sampled iteration measure. Per-event processing, kernel-to-receipt and individual SQLite transaction latency were unavailable. Exploratory paired wall bounds span zero at both managed loads. [Independent numeric report](../benchmark-results/phase7-final-acceptance-20261203/recomputed.json) · [Resource figure](../benchmark-results/phase7-final-acceptance-20261203/figures/native-resources.svg)
