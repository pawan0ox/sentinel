# Phase 7 statistical analysis

## Units and pairing

A live repetition is an independent worker instance with a new workload directory. The same block seed and intensity produce identical operation checksums across the compared profiles. Profile order is shuffled within each block. The unit for overhead is one paired block per intensity. Pooled event counts describe workload yield. They do not increase the number of independent timings. Workload profiles start with separate databases. The sustained test intentionally reopens one database between segments, so those segments form one restart experiment.

The aggregator rejects unexpected, duplicate or mismatched completed rows and exposes incomplete inventories. It verifies trial config and the workload checksum for each pair. Missing series have null measures; empty classification denominators yield null rates. Failed trials retain status and supervisor condition. The plan and input options are frozen before evaluation.

## Reporting

For each cell the machine-readable output includes median, mean, minimum, maximum and median absolute deviation. Absolute paired delay is elapsed time minus the block-matched workload-alone duration. Percentage delay uses that matched duration as its denominator. The seeded 4,000-draw bootstrap resamples complete blocks and places the 2.5th and 97.5th percentile around the median paired difference. With five blocks, those bounds are descriptive and exploratory. Wall time depends on scheduling, memory pressure, filesystem state and the shared WSL host. No significance or power claim is made.

For detection, the unit is a labelled scenario. A positive is any incident-producing detection in that scenario; repeated detections affect separate counts. Ambiguous cases lack binary ground truth, so they stay outside every binary metric. For policy, the unit is one labelled recommendation case. The strongest-tier false-intervention denominator is the number of cases independently labelled observe or review. The recommendation experiment cannot compare authorization quality because the accepted legacy model lacked the equivalent workflow. Scenario families and their frozen variations share structures, so the descriptive comparisons do not imply population-level precision or recall.

The charts display trial dots and cell medians, the controlled classification percentages and counts, and the observed sustained samples. The campaign protocol and machine-readable tables support independent recalculation. Historical benchmarks retain their original environments, units and methodology. [Protocol](PHASE7_EXPERIMENTAL_METHODOLOGY.md) · [Evidence](../benchmark-results/phase7-development-20261203/README.md)
