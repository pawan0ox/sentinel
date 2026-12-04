# USEF Comparative Performance Evaluation

Status: experiment implemented and executed on 2026-11-16 (results below). Scripts:
`scripts/bench_comparative.py` (experiment), `scripts/bench_charts.py` (charts),
tests in `tests/test_bench_comparative.py`.

## 1. Research question

> Does a shared event-processing architecture reduce resource consumption and processing overhead
> compared with multiple independent event-processing pipelines when handling the same endpoint
> security events?

Secondary questions:
1. How does performance change as the number of consumers increases?
2. Does shared distribution reduce duplicate event construction?
3. What is the impact on CPU and memory?
4. What is the processing latency?
5. Is delivery reliable under load?

## 2. Hypotheses (stated before measurement)

- **H1:** A shared fabric removes the (k − 1) duplicate translation/validation steps per logical event. Its CPU
  time should therefore grow more slowly with consumer count *k* than independent pipelines.
- **H0 / alternative:** the fabric's own distribution cost (buffering, priority queues, stage dispatch,
  per-subscriber filter checks, error isolation) may equal or exceed the saved construction cost, particularly at
  small *k*. The experiment was designed so that a neutral or negative result is reported as such.

## 3. Architectures compared

| | A: Independent pipelines | B: Shared USEF | C: Shared, no fabric (reference only) |
|---|---|---|---|
| Event construction (`Normalizer.translate` → pydantic `SecurityEvent`) | once **per consumer** (k per logical event) | **once** per logical event | once per logical event |
| Distribution | direct call | real `sentinel.fabric.EventFabric`: publish → buffered priority queues → stage dispatch → filter → handler, with error isolation | plain `for` loop over consumers |
| Consumer work | identical `Consumer.handle` | identical | identical |
| Failure isolation | `try/except` per delivery | fabric's per-subscriber isolation (`quarantine_after=0`, so never disabled) | `try/except` per delivery |

C is not a candidate architecture. It exists to **decompose** the result:
- **A − C** ≈ cost of duplicated construction.
- **B − C** ≈ cost of the fabric's distribution machinery.

### What is *not* compared (scope)

- **Collection.** Real independent agents would each poll procfs and inotify themselves; that duplicated
  collection cost is **excluded from all approaches**. Every approach consumes the same pre-generated
  `RawObservation` objects (the exact type Sentinel's collectors emit). The experiment therefore evaluates the
  **event-processing architecture, not a whole endpoint monitoring system**, and it understates the potential
  advantage of collect-once.
- **Detection, incident and storage logic** are not involved. Consumer work is a fixed synthetic workload, so that
  the work is identical across approaches and the result is not tied to one rule set.
- **Concurrency.** Everything runs single-threaded in one Python process per run. Real independent agents run as
  separate processes in parallel on multiple cores. This experiment measures total work, not wall-clock speed on a
  multicore machine.

## 4. Benchmark design

### Input
`generate_observations(n, seed=1337)` produces a deterministic, seeded stream:
- 50% `proc.exec`;
- 30% `fs.event` (create, modify, delete, rename, attrib);
- 20% `sock.connect`.

All fields are realistic but synthetic. Nothing touches the real system or the network. Logical event *i* carries
timestamp `T0 + i µs`, which identifies it in every approach independently of the per-construction random
`event_id`.

### Consumer work (identical in all approaches)
`Consumer.handle(event)` does the following for each delivery:
1. decodes the logical index;
2. increments a per-(event, consumer) delivery counter;
3. counts events per type;
4. computes a CRC32 over `type|pid|uid|process_name|target`, folded into an **order-independent digest**;
5. performs a watched-name check;
6. records a latency sample for every 10th logical event.

All buffers are preallocated before measurement. Equality of the digests and per-type counts across A, B and C is
checked by the tests and in every recorded run. This proves that the same logical input received the same
processing.

### Run protocol
- **Isolation:** each (approach, events, consumers, batch, repetition) runs in a **fresh subprocess**.
- **Inside each run:**
  1. a warm-up of 2,000 events with the same approach (imports, pydantic validators, code paths);
  2. setup (input generation, buffer allocation), which is **not measured**;
  3. `gc.collect()`;
  4. the measured section;
  5. the delivery-invariant check.
- **Order:** approaches are interleaved within each repetition, and the order is rotated per repetition so that no
  approach always runs first.
- **Repetitions:** 5 per configuration. **Medians** are reported, with min–max ranges kept in `aggregated.json`.
  There is no best-run selection.
- **Validity:** a run is invalid if any delivery is missing, duplicated or failed, if the fabric dropped any event,
  or if any translation failed. Invalid runs are excluded from medians, reported, and make the script exit non-zero.

### Delivery modes
- `batch_size = 1` (**streaming**, primary): each logical event is processed as it arrives. For B this is
  `publish` + `dispatch()` per event, the most adverse case for the fabric's per-dispatch overhead.
- `batch_size = 100` (secondary): models a poll cycle delivering 100 observations at once (Sentinel's runtime polls
  in batches). For B this is one `publish_many` + one `dispatch()` per batch.

## 5. Variables

| Variable | Values |
|---|---|
| Consumers *k* | 1, 2, 4, 8, 16 |
| Logical events *n* | 10,000; 50,000; 100,000 (streaming); 50,000 (batch 100) |
| Repetitions | 5 |
| Seed | 1337 |

## 6. Metrics (exact definitions)

| Metric | Definition |
|---|---|
| Throughput | **logical** source events ÷ measured wall time. Total consumer deliveries per second are reported separately (`throughput_deliveries_ps`); the two are never mixed |
| Latency | from `perf_counter_ns()` when the logical event (or its batch) is handed to the approach's entry point (before translation) until the consumer finishes `handle` for that event. Sampled on every 10th logical event for **every** consumer. Mean, P50, P95, P99 and max are reported |
| CPU | `time.process_time()` delta over the measured section: user + system CPU of the run's process |
| Memory | `/proc/self/status` **VmHWM − VmRSS** taken just before the measured section, i.e. peak resident-set growth during the run in KB. This is *process RSS* (not Python allocations). It includes allocator behaviour and is coarse (page granularity; the Python allocator reuses freed arenas) |
| Delivery reliability | expected = n × k; actual = Σ deliveries; missing = (event, consumer) pairs with 0 deliveries; duplicate = deliveries beyond the first; failed = handler exceptions + translation failures |
| Constructions | number of `SecurityEvent` objects built (n × k for A, n for B and C) |

## 7. Running it

```bash
# inside WSL, from the repository root
~/.venvs/sentinel/bin/python scripts/bench_comparative.py \
    --events 10000 50000 100000 --consumers 1 2 4 8 16 --repetitions 5 --batch-sizes 1 \
    --out benchmark-results/reference-2026-11-16-stream --charts
~/.venvs/sentinel/bin/python scripts/bench_comparative.py \
    --events 50000 --consumers 1 2 4 8 16 --repetitions 5 --batch-sizes 100 \
    --out benchmark-results/reference-2026-11-16-batch100 --charts
# quick check (~15 s)
~/.venvs/sentinel/bin/python scripts/bench_comparative.py --events 2000 --consumers 1 4 --repetitions 2
```

Each output directory contains `metadata.json` (environment and parameters), `raw_runs.json` (every run),
`aggregated.json`/`.csv` (medians and ranges), `comparisons.json`/`.csv` (A/B ratios and the A−C, B−C
decomposition) and `charts/*.svg`. Runs without `--out` go to `benchmark-results/run-<timestamp>/`, which is
git-ignored. The two `reference-*` directories are small (about 0.5 MB) and are left un-ignored as the evidence
behind this document.

## 8. Results (measured facts)

**Environment:** WSL2 (kernel 6.6.87.2-microsoft-standard-WSL2), Ubuntu 26.04, CPython 3.14.4,
13th Gen Intel Core i5-13450HX, 16 logical CPUs. Each run was single-threaded.

**Runs:** 225 streaming runs (429 s) plus 75 batch-100 runs (122 s). **300 of 300 were valid.** In the streaming runs, the median min–max
spread of wall time across the 5 repetitions was 4.1% (worst case 13%).

**Sources:** `benchmark-results/reference-2026-11-16-stream/` and `benchmark-results/reference-2026-11-16-batch100/`.

### 8.1 Equivalence checks (every run)
- The content digests of all three approaches were identical in **15 of 15** streaming configurations: same
  logical input, same consumer processing.
- Constructions were exactly n×k for independent pipelines and n for the shared approaches, in every run.

### 8.2 Streaming (batch size 1), 100,000 logical events — medians of 5

| k | Approach | Logical events/s | Deliveries/s | Wall = CPU (s) | P50 µs | P95 µs | P99 µs |
|---:|---|---:|---:|---:|---:|---:|---:|
| 1 | Independent (A) | 160,092 | 160,092 | 0.625 | 6.0 | 6.8 | 11.3 |
| 1 | **USEF (B)** | 91,241 | 91,241 | 1.096 | 9.6 | 11.6 | 20.6 |
| 1 | Shared-direct (C) | 153,042 | 153,042 | 0.653 | 6.3 | 7.3 | 12.1 |
| 2 | A | 84,339 | 168,679 | 1.186 | 9.7 | 12.8 | 19.5 |
| 2 | **B** | 82,382 | 164,764 | 1.214 | 10.4 | 13.0 | 21.7 |
| 2 | C | 133,926 | 267,851 | 0.747 | 6.7 | 8.2 | 13.2 |
| 4 | A | 42,497 | 169,987 | 2.353 | 15.0 | 25.1 | 34.6 |
| 4 | **B** | 69,121 | 276,484 | 1.447 | 12.1 | 15.1 | 24.3 |
| 4 | C | 108,533 | 434,131 | 0.921 | 7.9 | 10.0 | 15.6 |
| 8 | A | 22,125 | 177,001 | 4.520 | 25.6 | 47.8 | 56.6 |
| 8 | **B** | 52,469 | 419,751 | 1.906 | 15.1 | 19.8 | 29.3 |
| 8 | C | 79,889 | 639,109 | 1.252 | 10.0 | 13.6 | 20.1 |
| 16 | A | 11,074 | 177,177 | 9.031 | 49.3 | 93.4 | 107.4 |
| 16 | **B** | 36,631 | 586,091 | 2.730 | 20.2 | 28.1 | 36.5 |
| 16 | C | 52,671 | 842,741 | 1.899 | 13.9 | 20.4 | 28.6 |

Notes on the table:
- All values are medians from `aggregated.json`. Deliveries/s = total consumer deliveries per second, measured
  separately from logical events/s.
- CPU ≈ wall in every run (utilisation ≈ 1.0, single-threaded).
- Maximum latencies at k=16: A 544 µs, B 302 µs, C 208 µs. These are single outliers, likely GC or scheduling.

### 8.3 Independent ÷ USEF ratios (> 1.0 favours USEF), all event volumes

| k | 10k wall | 50k wall | 100k wall | 100k CPU | 100k P95 | Batch 100 (50k) wall | Batch 100 P95 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 0.58 | 0.57 | 0.57 | 0.57 | 0.58 | 0.87 | 0.78 |
| 2 | 0.96 | 0.97 | 0.98 | 0.98 | 0.99 | 1.49 | 1.38 |
| 4 | 1.58 | 1.58 | 1.63 | 1.63 | 1.66 | 2.41 | 2.32 |
| 8 | 2.43 | 2.40 | 2.37 | 2.37 | 2.42 | 3.41 | 3.38 |
| 16 | 3.29 | 3.29 | 3.31 | 3.31 | 3.32 | 4.50 | 4.51 |

The ratios are essentially independent of event volume, which indicates per-event costs with no volume-dependent
effects.

### 8.4 Decomposition against the reference C (wall seconds)

| k | 100k streaming: A − C (duplicated construction) | 100k streaming: B − C (fabric distribution) | 50k batch 100: A − C | 50k batch 100: B − C |
|---:|---:|---:|---:|---:|
| 1 | −0.029 | +0.443 | +0.008 | +0.050 |
| 2 | +0.439 | +0.467 | +0.249 | +0.059 |
| 4 | +1.432 | +0.525 | +0.749 | +0.072 |
| 8 | +3.268 | +0.654 | +1.730 | +0.101 |
| 16 | +7.132 | +0.831 | +3.734 | +0.117 |

### 8.5 Delivery reliability

| | Streaming (225 runs) | Batch 100 (75 runs) |
|---|---:|---:|
| Expected deliveries (Σ n×k) | 74,400,000 | 23,250,000 |
| Actual | 74,400,000 | 23,250,000 |
| Missing / duplicate / failed | 0 / 0 / 0 | 0 / 0 / 0 |
| Fabric drops / translation failures | 0 / 0 | 0 / 0 |

The fault-injection tests (`tests/test_bench_comparative.py`) confirm that the accounting does detect skipped,
duplicated and failed deliveries in all three approaches. A zero here is therefore a measurement, not an
unchecked default.

### 8.6 Memory
Peak RSS growth during the measured section was **0 KB or one 128 KB allocator step in every configuration, for all
approaches** (batch 100: 0–384 KB). Baseline RSS (45–115 MB) is dominated by the pre-generated input and the
preallocated accounting buffers, which are identical across approaches. **No memory difference between the
architectures was measurable with this design.**

### 8.7 Charts
`charts/{throughput,cpu,memory,latency_p95}_n<events>_b<batch>.svg` in each reference directory, rendered from
`aggregated.json`. Hover a marker for its value.

## 9. Limitations and potential bias

1. **Collection is excluded.** Independent agents would each poll procfs and inotify as well. Including that would
   *increase* A's cost, so this experiment likely **understates** the shared architecture's advantage for whole
   systems. It says nothing about whole-system overhead.
2. **Single-threaded, single process.** Real independent agents run in parallel on separate cores. A's *wall-clock*
   penalty would shrink on a multicore host, although its total CPU would not. The CPU comparison is the more
   transferable result; the wall and latency comparisons hold for a single-core-equivalent runtime only.
3. **Synthetic consumer work** (about 1 µs per delivery) is light. Heavier consumers, such as real detection rules,
   would dilute both the construction saving and the fabric overhead, so ratios would move towards 1.0.
4. **Construction cost is Sentinel-specific.** Translation plus pydantic validation costs about 4.8 µs per event
   here. A pipeline with cheaper event objects would gain less from sharing.
5. **The memory metric was not discriminating** (transient events, coarse RSS). Memory effects of long-lived
   per-pipeline state (each agent keeping its own process table or context) were not modelled.
6. **WSL2 virtualisation** adds timer and scheduling noise (visible in max latencies). Absolute numbers are
   environment-specific; ratios are more robust.
7. **Latency in batch mode** reflects intra-batch scheduling as well as per-event cost. Independent pipelines
   interleave translate-then-handle per event, while the shared approaches translate the whole batch first, so A's
   P50 at k=1 (286 µs) is lower than B's (604 µs). Batch-mode latency should be compared across *k*, not read as a
   pure architecture effect.
8. **No inferential statistics.** Medians of 5 repetitions with min–max ranges are reported. Because the
   differences at k ≥ 4 (≥ 1.58×) are far larger than the observed run-to-run spread (median 4%), they are robust
   in this environment, but no significance test was performed. The k=2 streaming result (0.96–0.98) is within
   noise and should be read as **no difference**.

## 10. Interpretation

These are inferences from the measurements above, not additional measurements.

- **H1 is supported for k ≥ 4 (streaming) and k ≥ 2 (batch 100) at the event-processing level.** USEF used
  1.6–3.3× less CPU than independent pipelines in streaming, and 1.5–4.5× less when batched.
- **H0 holds for small k.** With **one consumer, USEF is slower** (0.57× in streaming, 0.87× batched): there is
  nothing to share, and the fabric's machinery is pure overhead. At **k = 2 streaming there is no measurable
  difference**.
- **Mechanism (from 8.4).** A − C grows linearly at about 4.75 µs per duplicated construction (7.13 s ÷ 1.5 M
  extra constructions at k=16). That is the cost USEF removes. B − C has a fixed part of about 4.4 µs per logical
  event in streaming (about 1.0 µs batched) and a small per-delivery part of about 0.26 µs (about 0.09 µs batched).
  A simple linear model from these slopes predicts break-even at k ≈ 2 for streaming and between 1 and 2 for
  batch 100. Both match the measurements.
- **The fabric is not free.** At k=16 it still costs about 44% more wall time than a plain loop (B 2.73 s vs
  C 1.90 s, streaming). That is the price of buffering, priority queues, stage ordering, causal delivery and error
  isolation. Batching amortises most of it (B − C falls from 0.443 s to 0.050 s per comparable event count).
  Sentinel's runtime already dispatches per poll batch, so the batch-100 results are closer to how Sentinel
  actually runs.
- **Latency.** In streaming, USEF's P95 is higher than independent pipelines at k=1 (11.6 vs 6.8 µs), equal at
  k=2, and lower from k=4 (15.1 vs 25.1 µs; 28.1 vs 93.4 µs at k=16). This is because independent pipelines make
  the last consumer wait for k translations.
- **Reliability.** The real fabric delivered every one of 97.65 M expected deliveries (74.4 M streaming + 23.25 M batched) exactly once, with no drops,
  under sustained single-threaded load.
- **Scope of the claim.** These results show that sharing event construction pays off once several consumers
  process the same stream, *in the event-processing layer of this Python implementation*. They are not evidence
  about production EDR performance or whole-system overhead.

## 11. Future experiments

1. **Include collection:** k independent procfs/inotify pollers vs one shared collector. This would test the full
   "collect once" claim.
2. **Multi-process baseline:** k independent agents as separate OS processes on separate cores; compare total CPU
   and host-level CPU utilisation, not just wall time.
3. **Real consumers:** use Sentinel's Context and Detection engines as consumers, instead of the synthetic workload.
4. **Memory with long-lived state:** each independent pipeline maintaining its own process table and context graph,
   measured with `tracemalloc` and RSS.
5. **Fabric optimisation study:** profile the fixed per-dispatch cost of about 4.4 µs (lock acquisition, stage
   grouping, snapshot lists) and re-measure. Any change must keep the causal-ordering and accounting tests passing.
6. **Statistics:** more repetitions, bootstrap confidence intervals for the ratios, and a native-Linux host to remove
   the WSL2 confound.
