# TPAD: Self-Supervised Temporal Provenance Anomaly Detection

Status: design agreed; implementation in progress.

## Goal and boundary

TPAD is an optional research detection module integrated with Sentinel's existing
USEF and Shared Security Context Engine (SSCE). It is not a replacement for the
existing detection engine, collectors, or ContextGraph. It must not introduce a
second OS telemetry collection path.

## Agreed architecture

1. Linux collectors publish normalized `SecurityEvent` objects through USEF.
2. TPAD subscribes after the Context Engine (proposed stage 15, after stage 10
   and before detection stage 20). The subscriber only performs bounded queue
   admission; it must not build graphs or run inference on the USEF dispatch path.
3. A single TPAD worker owns TPAD's queue consumer, temporal event history,
   temporal graph construction, window scheduling, and model inference state.
4. TPAD reads Sentinel context through a safe immutable snapshot API. It never
   mutates the shared ContextGraph and must not iterate the live graph while the
   Context Engine is changing it.
5. TPAD constructs a whole-system provenance view with process-centred temporal
   subgraphs. It uses 60-second windows with a 10-second stride.
6. A GraphSAGE-based encoder-decoder learns benign patterns using both graph
   reconstruction and next-window temporal prediction. The normalized losses
   are combined as `A = alpha * Lr + beta * Lt`; weights and threshold are
   calibrated on held-out benign validation data.
7. Outputs include an anomaly score and evidence: time range, process identity,
   relevant nodes/relationships, branch errors, data-quality indicators, and an
   evidence subgraph. Anomaly score and evidence confidence remain separate.

## Event history and coalescing contract

- The temporal buffer is separate from the ContextGraph because ContextGraph
  intentionally deduplicates `(src, dst, relation)` edges.
- Repeated `FILE_ACCESSED` events may be coalesced only for the same process
  identity, target, and 10-second stride bucket.
- Each aggregate retains `first_ts`, `last_ts`, `count`, `delta_t_ema`,
  `first_seq`, and `last_seq`.
- A process lifecycle transition, network connection/listen, privilege change,
  or another event from the same process closes its active access group.
  Process creation closes groups for both the parent and child PID.
- Coalescing does not cross 10-second stride buckets. This makes aggregates
  composable into overlapping 60-second windows without assigning an entire
  aggregate to multiple windows.
- `FILE_ACCESSED` is not presumed low-signal: Sentinel's access events are
  generated for watched/sensitive paths. Shedding is opt-in through an explicit
  `tpad_low_signal` classification.
- On temporal-buffer capacity pressure, coalesce first, then evict the oldest
  explicitly low-signal aggregate. If no such aggregate exists, reject the
  incoming event and account for it. Never silently discard evidence.
- Queue overflow, temporal-buffer shedding, and coalescing are distinct metrics.

## Concurrency and loss accounting

- USEF's subscriber is a short, bounded admission step. It must not wait for
  model inference or graph processing. A standard bounded thread-safe queue may
  briefly synchronize internally; it is not described as lock-free.
- The TPAD worker is the sole owner of mutable TPAD state.
- ContextGraph access is read-only through an immutable snapshot produced under
  the Context Engine's synchronization boundary.
- Track `events_coalesced`, `events_shed`, `queue_dropped`, queue depth/high-water,
  capacity rejection, and degraded-window counts as TPAD-specific telemetry.
- A degraded window lowers evidence confidence/completeness, not the anomaly
  score by itself. Missing data must not make suspicious observed activity look
  less anomalous.

## Training and calibration

- Offline training on reviewed benign data, followed by controlled retraining.
- Live suspicious events are not automatically trusted as training examples.
- Initial threshold: 99th percentile of benign validation anomaly scores; report
  false-positive rate on held-out benign data and recalibrate as data changes.

## Current implementation status

Implemented components:

- Bounded temporal event buffer with causal-aware FILE_ACCESSED coalescing,
  explicit low-signal shedding, sequence markers, and diagnostics.
- USEF ingress worker and Sentinel runtime lifecycle integration.
- Detached, read-only ContextGraph snapshots.
- Temporal graph builder with 60-second windows and 10-second stride. Windows
  are half-open and emitted only when the event-time watermark reaches the end
  boundary. The current scheduler assumes no arbitrarily late events; explicit
  lateness handling remains future work.
- Deterministic system-level and process-level numerical feature extraction.
  Feature vectors include event-type/category counts, coalescing statistics,
  activity rates, inter-aggregate timing, graph node/edge counts, and edge
  confidence counts. Raw identifiers remain in evidence and are not model
  features.
- Training-only feature normalization using population z-scores, safe handling
  of constant columns, finite-value/schema validation, configurable clipping,
  and JSON-compatible state export/import. Fit separate normalizers for
  system-level and process-level vectors. Fit only on reviewed-benign training
  samples; reuse the fitted state unchanged for validation and inference.
- Framework-neutral GraphSAGE model input construction. Each window is
  converted into a deterministic numeric node-feature matrix, directed edge
  index, and edge-feature matrix. Node features encode node kind, graph degree,
  edge-confidence counts, window-local privilege/file operation counts, and
  process-attributed event category/type counts. Mutable cumulative ContextGraph
  attributes are not used as model features. Edge features encode a fixed relationship
  vocabulary, confidence, and event-time offset. Raw node keys are retained
  only as evidence mappings and are not model features. Unknown relationships
  fail closed rather than silently changing the training schema.

Feature extraction, normalization, graph model-input construction, and the
edge-aware GraphSAGE encoder are preprocessing/model-foundation stages, not a
trained anomaly detector. The two-layer encoder performs directed incoming
message aggregation using source-node and edge features. Its output is a
per-node latent embedding; framework-neutral graph inputs are converted to
PyTorch tensors through an explicit adapter. PyTorch is an optional `tpad`
extra and is not required by the base Sentinel runtime.

GraphSAGE encoder unit tests cover output shapes, isolated and empty graphs,
edge-feature influence, directionality, backpropagation, and invalid inputs.
The first decoder component is implemented: a node-feature reconstruction MLP maps each GraphSAGE latent embedding back to the input node-feature width. Its output layer is linear so the training objective can compare reconstructed numeric features without silently clipping predictions. The decoder supports empty graphs and validates shape, dtype, device, and finite inputs. A directed edge-relation decoder is also implemented. It accepts explicit candidate source/destination node pairs and returns one logit vector over the fixed relationship vocabulary per pair. Candidate pairs are supplied by the caller so a later training objective can combine observed edges with controlled non-edge samples; this decoder does not silently enumerate all possible node pairs. An edge-attribute decoder is now implemented alongside the relation decoder. It predicts confidence-class logits and a raw event-time-offset regression value for each explicitly supplied directed edge pair. Confidence uses categorical logits; time offset remains an unconstrained regression output in seconds relative to the window start, with scaling and loss selection deferred to the training objective. Both outputs support empty edge sets and validate input shape, dtype, device, index bounds, and finite embeddings. A multi-branch reconstruction objective is now implemented. It combines node-feature reconstruction, directed edge-relation classification, edge-confidence classification, and edge-time-offset regression with explicit configurable branch weights. Node indicator columns use binary cross entropy with logits; numeric node columns use Smooth L1 on residuals scaled by per-feature values supplied by the training pipeline. Edge class branches use cross entropy, and event-time offsets use Smooth L1 after scaling by a configured time range. Empty node/edge batches contribute zero for their corresponding branch. Scales are supplied externally and must be fitted only on reviewed-benign training data. Model training, anomaly scoring, window-quality/degradation scoring, and dashboard integration remain future work. The temporal graph projection now
excludes nodes first observed at or after the window end, excludes edges at or
after the window end, and derives node recency and privilege/file operation
counts only from window-valid observations. It does not use mutable cumulative
ContextGraph attributes such as current operation counters or placeholder state.
This prevents those current-state values and post-window graph structure from
leaking into historical model inputs. Historical values that cannot be recovered
from timestamped evidence are deliberately omitted rather than inferred.



The edge-attribute decoder is configured with the confidence vocabulary size
(currently three classes: observed, inferred, and temporal). Callers should keep
that output width aligned with `CONFIDENCES` in
`sentinel/tpad/model_input.py`. Its time-offset head predicts raw seconds
relative to the temporal window start; it does not apply clipping or a
non-negativity constraint. The eventual training objective must define target
scaling, masking, and regression loss explicitly.


### Reconstruction objective (Stage 4.3.4)

`sentinel/tpad/losses.py` provides `GraphReconstructionLoss`, which returns
the weighted total and each unweighted component:

- Node indicators: binary cross entropy with logits. The caller supplies a
  boolean feature mask derived from the node feature schema.
- Numeric node features: Smooth L1 on prediction residuals divided by a
  per-feature scale. The caller supplies scales fitted on reviewed-benign
  training data only; validation and live data must reuse those fixed scales.
- Edge relation and confidence: cross entropy over the corresponding class
  labels.
- Edge time offset: Smooth L1 on residuals divided by the configured time
  scale (60 seconds by default, matching the current window duration).

The four component weights are explicit constructor parameters. Component
losses are returned separately for observability; the total is their weighted
sum. Missing optional edge branches and empty candidate-edge batches contribute
zero rather than NaN. This objective does not fit normalization statistics,
choose candidate non-edges, or define temporal prediction loss; those belong
to later training/data-pipeline stages.


### Decoder integration validation (Stage 4.3.5)

`tests/test_tpad_model_integration.py` exercises the complete implemented
reconstruction path using a real non-empty temporal graph assembled from
Sentinel ContextEngine and TemporalEventBuffer inputs:

1. GraphInputBuilder creates framework-neutral node and edge features.
2. The tensor adapter converts them for PyTorch.
3. Edge-aware GraphSAGE produces node embeddings.
4. Node, edge-relation, and edge-attribute decoders produce reconstruction
   outputs.
5. GraphReconstructionLoss compares those outputs with the graph input targets.
6. Backpropagation is checked across the encoder and all decoder branches.

A second integration test covers an empty temporal graph and verifies finite,
zero reconstruction loss outputs. Unit-scale numeric node scales are used only
as a deterministic integration-test fixture; production training must pass
per-feature scales fitted on reviewed-benign training data. These tests validate
the reconstruction path, not model training quality, anomaly detection
performance, or temporal next-window prediction.
