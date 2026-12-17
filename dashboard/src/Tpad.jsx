import React, { useEffect, useState } from 'react'
import { api } from './api.js'
import experiment from './tpad-experiment.json'

const fmt = value => value == null ? '—' : Number(value).toLocaleString()
const pct = (part, whole) => whole > 0 ? Math.round(part / whole * 100) : 0

const Pill = ({ kind = 'neutral', children }) =>
  <span className={'pill tone-' + kind}>{children ?? kind.replaceAll('_', ' ')}</span>
const Details = ({ entries }) =>
  <dl className="details">{entries.map(([key, val]) =>
    <div key={key}><dt>{key}</dt><dd>{val == null ? '—' : val}</dd></div>)}</dl>
const Table = ({ headers, children }) =>
  <div className="scroll-table"><table><thead><tr>{headers.map(header =>
    <th key={header} scope="col">{header}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
const Metric = ({ label, value, note }) => <div className="tpad-stat"><span>{label}</span><strong>{value}</strong><small>{note}</small></div>

function LossChart() {
  const values = experiment.epochs
  const max = Math.max(...values.map(row => Math.max(row[1], row[2])))
  const points = key => values.map((row, i) => {
    const x = 34 + i * (600 / (values.length - 1))
    const y = 145 - (row[key] / max) * 118
    return (i ? 'L' : 'M') + x.toFixed(1) + ' ' + y.toFixed(1)
  }).join(' ')
  return <svg className="tpad-chart" viewBox="0 0 660 178" role="img" aria-label="Training and validation loss across 30 epochs">
    {[28,67,106,145].map(y => <g key={y}><line x1="34" x2="636" y1={y} y2={y} stroke="#2b394a" strokeDasharray="3 5"/><text x="5" y={y+3}>{(max*(145-y)/118).toExponential(0)}</text></g>)}
    <path d={points(1)} fill="none" stroke="#5be4b6" strokeWidth="2.5" strokeLinejoin="round"/>
    <path d={points(2)} fill="none" stroke="#9bc6ff" strokeWidth="2.5" strokeLinejoin="round"/>
    <text x="34" y="169">Epoch 1</text><text x="590" y="169">30</text>
    <line x1={34+(experiment.best_epoch-1)*(600/29)} x2={34+(experiment.best_epoch-1)*(600/29)} y1="18" y2="145" stroke="#f2c879" strokeDasharray="4 4"/>
    <text x={Math.min(560,34+(experiment.best_epoch-1)*(600/29)-24)} y="13">Best · 26</text>
  </svg>
}

export function Tpad({ token }) {
  const [runtime, setRuntime] = useState(null)
  const [error, setError] = useState('')
  const [updated, setUpdated] = useState(null)
  useEffect(() => {
    let active = true
    let timer
    const load = async () => {
      try {
        const result = await api('/status', {}, token)
        if (active) { setRuntime(result); setError(''); setUpdated(new Date()) }
      } catch (err) {
        if (active) setError(err.message || 'TPAD runtime status unavailable')
      } finally {
        if (active) timer = setTimeout(load, 10000)
      }
    }
    void load()
    return () => { active = false; clearTimeout(timer) }
  }, [token])
  const worker = runtime?.tpad || {}
  const recorder = runtime?.tpad_dataset || {}
  const rec = recorder.diagnostics || {}
  const workerOn = worker.worker_running === 1
  const processed = worker.events_processed || 0
  const enqueued = worker.events_enqueued || 0
  const recorderLoss = (rec.queue_dropped || 0) + (rec.write_errors || 0) + (rec.invalid_events || 0) + (rec.shutdown_discarded || 0)
  return <>
    <div className="page-title"><div><h1>TPAD analytics</h1><p>Temporal Provenance Anomaly Detection · runtime telemetry, collection integrity, and model-development evidence.</p></div>
      <span className="pill tone-audit">Research / development</span></div>
    <section className="tpad-hero"><div><div className="tpad-kicker">Sentinel intelligence layer</div><h2>Understand behaviour across time and provenance.</h2>
      <p>TPAD consumes normalized Sentinel events through USEF, maintains a bounded temporal event buffer on a single worker, and is being developed toward graph reconstruction and next-window prediction.</p></div>
      <span className={'pill ' + (workerOn ? 'tone-running' : 'tone-stale')}>{workerOn ? 'Worker online' : 'Worker inactive'}</span></section>

    <div className="tpad-grid">
      <Metric label="Events processed" value={fmt(processed)} note="TPAD worker counter"/>
      <Metric label="Queue occupancy" value={fmt(worker.queue_depth) + ' / ' + fmt(worker.queue_capacity)} note="Bounded ingress queue"/>
      <Metric label="Queue drops" value={fmt(worker.queue_dropped)} note="Worker admission failures"/>
      <Metric label="Processing errors" value={fmt(worker.processing_errors)} note="Worker-side errors"/>
    </div>
    {error && <div className="notice warning">Runtime telemetry unavailable: {error}. The development experiment below is a saved report snapshot.</div>}
    <div className="tpad-two">
      <section className="panel"><div className="panel-title"><h2>Live TPAD worker</h2><span className="subtle">Auto-refresh · 10 seconds</span></div>
        <ul className="tpad-list">
          <li><span>Worker state</span><b>{workerOn ? 'Running' : runtime ? 'Stopped' : 'Unavailable'}</b></li>
          <li><span>Events enqueued</span><b>{fmt(enqueued)}</b></li>
          <li><span>Events processed</span><b>{fmt(processed)}</b></li>
          <li><span>Shutdown discarded</span><b>{fmt(worker.shutdown_discarded)}</b></li>
          <li><span>Queue capacity</span><b>{fmt(worker.queue_capacity)}</b></li>
          <li><span>Last dashboard refresh</span><b>{updated ? updated.toLocaleTimeString() : '—'}</b></li>
        </ul>
        <p className="subtle">Worker counters are runtime telemetry, not anomaly detections. A running worker does not imply that model inference is active.</p>
      </section>
      <section className="panel"><div className="panel-title"><h2>Dataset recorder</h2><span className={'pill ' + (recorder.enabled ? 'tone-running' : 'tone-stale')}>{recorder.enabled ? 'Configured' : 'Disabled'}</span></div>
        <ul className="tpad-list">
          <li><span>Events written</span><b>{fmt(rec.written)}</b></li>
          <li><span>Events enqueued</span><b>{fmt(rec.enqueued)}</b></li>
          <li><span>Queue depth / capacity</span><b>{fmt(rec.queue_depth)} / {fmt(rec.queue_capacity)}</b></li>
          <li><span>Queue drops</span><b>{fmt(rec.queue_dropped)}</b></li>
          <li><span>Write errors</span><b>{fmt(rec.write_errors)}</b></li>
          <li><span>Recorder integrity flags</span><b>{fmt(recorderLoss)}</b></li>
        </ul>
        <p className="subtle">Recording is opt-in. Collection does not label events benign; review and provenance checks remain separate.</p>
      </section>
    </div>

    <section className="panel"><div className="panel-title"><h2>TPAD processing architecture</h2><span className="subtle">Current implementation path</span></div>
      <div className="tpad-flow">
        <article><b>01 · USEF ingress</b><small>Normalized SecurityEvent delivery from Sentinel collectors.</small></article>
        <article><b>02 · Bounded queue</b><small>Non-blocking admission with queue-drop accounting.</small></article>
        <article><b>03 · Single worker</b><small>One consumer owns the temporal event buffer and ingestion sequence.</small></article>
        <article><b>04 · Temporal windows</b><small>60-second windows with a 10-second stride in the development pipeline.</small></article>
      </div>
      <p className="tpad-note good">Design target: hybrid process/system provenance graph with temporal prediction and graph reconstruction. Runtime inference and calibrated alerting are not yet represented as active dashboard telemetry.</p>
    </section>

    <section className="panel"><div className="panel-title"><h2>Model development experiment</h2><span className="pill tone-temporal">Saved experiment · {experiment.epochs_completed} epochs</span></div>
      <div className="tpad-grid">
        <Metric label="Best epoch" value={experiment.best_epoch} note="Early-stopping checkpoint selection"/>
        <Metric label="Best validation loss" value={experiment.best_validation_loss.toExponential(3)} note="Temporal-system objective"/>
        <Metric label="Training duration" value={experiment.elapsed_seconds.toFixed(2) + ' s'} note="CPU experiment"/>
        <Metric label="Parameters" value={fmt(experiment.model_parameters)} note="GraphSAGE + decoders + temporal predictor"/>
      </div>
      <div className="tpad-two">
        <div><LossChart/><div className="tpad-legend"><span><i/>Training loss</span><span><i className="validation"/>Validation loss</span></div></div>
        <div><h3>Experiment configuration</h3><Details entries={[
          ['Mode', experiment.mode], ['Training samples', experiment.train_samples_used + ' / ' + experiment.train_samples_available],
          ['Validation samples', experiment.validation_samples_used + ' / ' + experiment.validation_samples_available],
          ['Test samples available', experiment.test_samples_available], ['Epochs', experiment.epochs_completed],
          ['Best epoch', experiment.best_epoch], ['Device', experiment.device], ['Random seed', experiment.seed],
          ['Window / stride', '60 s / 10 s'], ['Graph schema', experiment.graph_schema.node_features + ' node / ' + experiment.graph_schema.edge_features + ' edge'],
        ]}/></div>
      </div>
      <div className="tpad-note">Interpretation: this run optimized temporal-system prediction only. Node, edge, and process target counts were zero; graph reconstruction and edge objectives therefore contributed no training signal. No held-out test split was available.</div>
    </section>

    <div className="tpad-two">
      <section className="panel"><h2>Objective coverage</h2><Table headers={['Objective','Targets / status']}>
        <tr><td>Temporal system prediction</td><td><Pill kind="running">Active · 30 targets</Pill></td></tr>
        <tr><td>Graph node reconstruction</td><td><Pill kind="stale">No targets</Pill></td></tr>
        <tr><td>Graph edge relation</td><td><Pill kind="stale">No targets</Pill></td></tr>
        <tr><td>Graph edge confidence</td><td><Pill kind="stale">No targets</Pill></td></tr>
        <tr><td>Graph edge time</td><td><Pill kind="stale">No targets</Pill></td></tr>
        <tr><td>Temporal process prediction</td><td><Pill kind="stale">No targets</Pill></td></tr>
      </Table></section>
      <section className="panel"><h2>Development readiness</h2>
        <ul className="tpad-list">
          <li><span>USEF worker and bounded queue</span><Pill kind="running">Implemented</Pill></li>
          <li><span>Temporal event buffer</span><Pill kind="running">Implemented</Pill></li>
          <li><span>Reviewed dataset pipeline</span><Pill kind="running">Implemented</Pill></li>
          <li><span>Temporal-system training</span><Pill kind="running">Experiment run</Pill></li>
          <li><span>Graph supervision coverage</span><Pill kind="warning">Needs validation</Pill></li>
          <li><span>Calibrated anomaly evaluation</span><Pill kind="stale">Not established</Pill></li>
          <li><span>Live model inference integration</span><Pill kind="stale">Not established</Pill></li>
        </ul>
      </section>
    </div>
    <p className="subtle">Experiment report date: {experiment.run_date} · Checkpoint: <code>{experiment.checkpoint}</code> · Metrics: <code>{experiment.metrics_report}</code></p>
  </>
}
