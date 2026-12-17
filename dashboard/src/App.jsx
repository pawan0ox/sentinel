import React, { useEffect, useState } from 'react'
import { Tpad } from './Tpad.jsx'
import { api } from './api.js'
import { BehaviourEvidence } from './BehaviourEvidence.js'
import { ResponseReview } from './ResponseReview.js'

const routes = [
  ['', 'Overview', 'tiles'], ['events', 'Live events', 'pulse'], ['incidents', 'Incidents', 'shield'],
  ['process', 'Process investigation', 'tree'], ['policy', 'Policy & response', 'file'],
  ['health', 'Runtime health', 'heart'], ['tpad', 'TPAD analytics', 'tree'], ['configuration', 'Configuration', 'settings'],
]
const icons = {
  tiles: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  pulse: 'M2 12h4l3-7 4 14 3-7h6', shield: 'M12 22s8-4 8-11V5l-8-3-8 3v6c0 7 8 11 8 11zM9 12l2 2 4-4',
  tree: 'M4 3h6v6H4zM14 15h6v6h-6zM4 15h6v6H4zM7 9v6m0-3h10v3',
  file: 'M5 3h10l4 4v14H5zM14 3v5h5M8 12h8m-8 4h8', heart: 'M4 7c3-3 6-2 8 0 2-2 5-3 8 0 4 5-8 13-8 13S0 12 4 7zM4 12h4l2-3 2 5 2-2h5',
  settings: 'M4 6h16M4 12h16M4 18h16M9 4v4m6 2v4m-6 2v4',
}
const num = new Intl.NumberFormat('en-US')
const value = x => x == null ? 'Unavailable' : typeof x === 'number' ? num.format(x) : x
const time = stamp => stamp ? new Date(stamp).toLocaleTimeString([], { hour12: false }) : 'Unavailable'
const titleCase = text => text?.replaceAll('_', ' ') ?? 'Unknown'

// Map the backend's canonical scoring bands into three presentation levels.
// This is display-only: it does not alter scoring, detections, or policy.
function threatClassification(score) {
  if (!score || typeof score.total !== 'number' || !Number.isFinite(score.total)) {
    return { label: 'UNRATED', kind: 'risk-unknown' }
  }
  switch (score.band) {
    case 'normal': return { label: 'LOW', kind: 'risk-low' }
    case 'suspicious': return { label: 'MEDIUM', kind: 'risk-medium' }
    case 'high_risk':
    case 'critical': return { label: 'HIGH', kind: 'risk-high' }
    default: return { label: 'UNRATED', kind: 'risk-unknown' }
  }
}
function ThreatLevel({ score }) {
  const risk = threatClassification(score)
  return <Pill kind={risk.kind}>{risk.label}</Pill>
}
const linkIncident = id => '#/incident/' + encodeURIComponent(id)
const exactKey = /^process:([1-9][0-9]*):([0-9]+)$/
const eventKinds = ['process.created', 'process.observed', 'process.exited', 'privilege.change', 'file.created', 'file.modified',
  'file.deleted', 'file.renamed', 'file.attrib', 'file.accessed', 'network.connection', 'network.listen',
  'device.usb.connected', 'device.usb.disconnected', 'device.usb.observed']

function Icon({ name }) {
  return <svg viewBox="0 0 24 24" width="20" height="20" aria-hidden="true"><path d={icons[name]} fill="none" stroke="currentColor" strokeWidth="1.6" strokeLinecap="round" strokeLinejoin="round" /></svg>
}

function useRoute() {
  const current = () => (window.location.hash || '#/').slice(2).split('/')
  const [route, setRoute] = useState(current)
  useEffect(() => {
    const update = () => setRoute(current())
    window.addEventListener('hashchange', update)
    return () => window.removeEventListener('hashchange', update)
  }, [])
  return route
}

function useData(token, paths, interval = 0) {
  const key = paths.join('|')
  const [state, setState] = useState({ key: null, data: null, error: null })
  const [revision, refresh] = useState(0)
  useEffect(() => {
    if (!key) return
    let stopped = false
    let timer
    const request = new AbortController()
    async function load() {
      try {
        const data = await Promise.all(key.split('|').map(path => api(path, { signal: request.signal }, token)))
        if (!stopped) setState({ key, data, error: null })
      } catch (error) {
        if (!stopped) setState(previous => ({ key,
          data: previous.key === key && ![401, 403].includes(error.status) ? previous.data : null, error }))
      } finally {
        if (!stopped && interval) timer = setTimeout(load, interval)
      }
    }
    void load()
    return () => { stopped = true; request.abort(); clearTimeout(timer) }
  }, [key, token, interval, revision])
  return { ...(state.key === key ? state : { data: null, error: null }), refresh: () => refresh(v => v + 1) }
}

const Pill = ({ kind, children }) => <span className={'pill tone-' + (kind || 'neutral')}>{children ?? titleCase(kind)}</span>
const Panel = ({ title, action, children, className = '' }) => <section className={'panel ' + className}>
  {(title || action) && <div className="panel-title"><h2>{title}</h2>{action}</div>}{children}</section>
const Empty = ({ children }) => <p className="empty">{children}</p>
const PageTitle = ({ title, description, action }) => <div className="page-title"><div><h1>{title}</h1>{description && <p>{description}</p>}</div>{action}</div>
const Table = ({ headers, children }) => <div className="scroll-table" tabIndex={0} role="region" aria-label={headers.join(', ')}>
  <table><thead><tr>{headers.map(header => <th key={header} scope="col">{header}</th>)}</tr></thead><tbody>{children}</tbody></table></div>
const Details = ({ entries }) => <dl className="details">{entries.map(([key, val]) => <div key={key}><dt>{key}</dt><dd>{value(val)}</dd></div>)}</dl>

function Load({ query, children }) {
  return <>
    {query.error && <div className="notice error" role="alert">{query.data ? 'Refresh failed. Showing the last response. ' : ''}{query.error.message}
      <button className="quiet" onClick={query.refresh}>Retry</button></div>}
    {query.data ? children(query.data) : !query.error && <p className="empty" role="status">Loading…</p>}
  </>
}

function identityOf(event) {
  const m = event.metadata || {}
  const process = event.category === 'process' || event.event_type === 'privilege.change'
  if (!(event.pid > 0) || !Number.isSafeInteger(m.starttime) || m.starttime < 0 ||
      ![undefined, null, 'pid+starttime', 'exact'].includes(m.identity) ||
      ![undefined, null, 'pid+starttime', 'exact'].includes(m.identity_attribution) ||
      (!process && m.attribution !== 'identity_verified')) return null
  return 'process:' + event.pid + ':' + m.starttime
}

function Identity({ identity, label }) {
  const parts = exactKey.exec(identity || '')
  return parts ? <a className="identity" href={'#/process/' + parts[1] + '/' + parts[2]}>{label || parts.slice(1).join(':')}</a> : <span className="muted">{label || 'Unavailable'}</span>
}

function IncidentsTable({ rows }) {
  if (!rows.length) return <Empty>No incidents in this view.</Empty>
  return <Table headers={['Incident', 'Threat level', 'Threat score', 'Status', 'Updated']}>
    {rows.map(row => <tr key={row.incident_id}>
      <td><a className="row-title" href={linkIncident(row.incident_id)}>{row.title}</a><small>{row.rule_ids.join(' · ')}</small></td>
      <td><ThreatLevel score={row.score} /></td>
      <td className="metric">{row.score?.total == null ? 'Unavailable' : Number(row.score.total).toFixed(1)}</td>
      <td><Pill kind={row.status} /></td><td>{time(row.updated_at)}</td>
    </tr>)}
  </Table>
}

function Overview({ token }) {
  const q = useData(token, ['/status', '/workspace', '/incidents?limit=6', '/decisions?limit=5'], 15000)
  const [sample, setSample] = useState(null)
  const status = q.data?.[0]
  useEffect(() => {
    if (!status?.running || typeof status.normalizer?.translated !== 'number') return
    const next = { startedAt: status.started_at, count: status.normalizer.translated, at: performance.now() }
    setSample(previous => {
      const last = previous?.next
      const rate = last && last.startedAt === next.startedAt && next.count >= last.count && next.at > last.at
        ? (next.count - last.count) / ((next.at - last.at) / 1000) : null
      return { next, rate }
    })
  }, [status])
  return <>
    <PageTitle title="Operations overview" description="Monitor endpoint activity, review recent detections, and inspect delivery health."
      action={<button className="quiet" onClick={q.refresh}>Refresh</button>} />
    <Load query={q}>{([s, w, incidents, decisions]) => {
      const active = Object.values(w.active_by_severity)
      const total = active.reduce((a, b) => a + b, 0)
      const collectorErrors = s.collectors?.some(c => c.errors > 0 || c.status === 'degraded')
      return <>
        {(s.stale || !s.running) && <div className="notice warning" role="status">{w.session === 'synthetic' ? 'Synthetic demonstration. These observations are modelled and no collectors are active.' : 'Runtime inactive. Displaying retained information.'}</div>}
        <div className="summary-metrics">
          {[
            ['Stored events', s.storage?.events, 'Retained in SQLite', 'pulse'],
            ['Active incidents', total, 'Excludes resolved incidents', 'shield'],
            ['Recent event rate', s.running && sample?.rate != null ? sample.rate.toFixed(1) + ' /s' : null, 'Sampled normalized events', 'pulse'],
            ['Simulation records', Object.values(w.workflows).reduce((a, b) => a + b, 0), 'Persisted workflow states', 'file'],
          ].map(([caption, metric, detail, icon]) => <section className="stat" key={caption}><div><span>{caption}</span><Icon name={icon} /></div>
            <strong>{value(metric)}</strong><small>{detail}</small></section>)}
        </div>
        <div className="split primary-split">
          <Panel title="Collector status" action={<a href="#/health">Runtime health →</a>}>
            <p className="subtle">{s.running ? w.profile : 'Retained collector snapshot'}{collectorErrors ? ' · attention needed' : ''}</p>
            {!s.collectors?.length ? <Empty>Collector status unavailable.</Empty> : <ul className="collector-list">
              {s.collectors.map(c => <li key={c.name}><div><strong>{collectorName(c.name)}</strong><small>{value(c.observations)} observations</small></div>
                <Pill kind={collectorState(c, s)} /></li>)}</ul>}
          </Panel>
          <Panel title="Active incidents by risk band">
            {total === 0 ? <Empty>No active incidents in the store.</Empty> : <div className="severity-bars">
              {Object.entries(w.active_by_severity).map(([band, count]) => <div key={band} className="severity-line">
                <span>{titleCase(band)}</span><progress className={'progress-' + band} value={count} max={total} aria-label={band + ' active incidents'} /><strong>{count}</strong>
              </div>)}
            </div>}
            <Details entries={[['Fabric pending', s.fabric?.pending], ['Storage pending', s.storage?.delivery?.pending],
              ['Monitoring started', s.started_at ? new Date(s.started_at).toLocaleString() : null],
              ['Monitoring duration', s.running && s.started_at ? Math.floor((Date.now() - Date.parse(s.started_at)) / 60000) + ' min' : null],
              ['Policy mode', s.policy?.mode], ['Shutdown', titleCase(s.shutdown?.state)]]} />
          </Panel>
        </div>
        <Panel title="Recent incidents" action={<a href="#/incidents">All incidents →</a>}><IncidentsTable rows={incidents} /></Panel>
        <div className="split">
          <Panel title="Recent detections">{w.recent_detections.length ? <ul className="ledger">{w.recent_detections.map(d => <li key={d.incident_id + d.timestamp + d.rule_id}>
            <a href={linkIncident(d.incident_id)}>{d.rule_id}</a><Pill kind={d.severity} /><span>{time(d.timestamp)}</span></li>)}</ul> : <Empty>No retained detections.</Empty>}</Panel>
          <Panel title="Recent recommendations" action={<a href="#/policy">Policy history →</a>}>
            {decisions.length ? <ul className="ledger">{decisions.map(d => <li key={d.decision_id}><a href={linkIncident(d.incident_id)}>{titleCase(d.evidence_review?.recommendation ?? d.action)}</a>
              <span>{time(d.timestamp)}</span></li>)}</ul> : <Empty>No policy decisions recorded.</Empty>}
          </Panel>
        </div>
      </>
    }}</Load>
  </>
}

function EventTable({ rows, timeline = false }) {
  if (!rows.length) return <Empty>No matching observations.</Empty>
  return <Table headers={['Receipt time', 'Event', 'Process identity', 'Source', timeline ? 'Kernel time (ns since boot)' : 'Target']}>
    {rows.map(event => {
      const exact = identityOf(event)
      return <tr key={event.event_id}>
        <td><time dateTime={event.timestamp} title={event.timestamp}>{time(event.timestamp)}</time>{timeline && <small className="mono">{event.event_id}</small>}</td>
        <td className="mono">{event.event_type}</td>
        <td>{event.process_name && <strong>{event.process_name} </strong>}{exact ? <Identity identity={exact} /> :
          <span className="muted">{event.pid != null ? 'PID ' + event.pid + ' · uncertain' : 'Unattributed'}</span>}</td>
        <td>{collectorName(event.source)}</td>
        <td className="mono">{value(timeline ? event.metadata?.kernel_timestamp_ns : event.target)}</td>
      </tr>
    })}
  </Table>
}

function Events({ token }) {
  const [filters, setFilters] = useState('')
  const [pages, setPages] = useState([''])
  const cursor = pages.at(-1)
  const q = useData(token, ['/event-page?limit=50' + filters + (cursor ? '&cursor=' + encodeURIComponent(cursor) : '')], cursor ? 0 : 12000)
  function apply(submit) {
    submit.preventDefault()
    const fields = new FormData(submit.currentTarget)
    const params = new URLSearchParams()
    for (const [name, v] of fields) if (v) params.set(name, name === 'since' || name === 'until' ? new Date(v).toISOString() : v)
    setFilters(params.size ? '&' + params.toString() : '')
    setPages([''])
  }
  return <>
    <PageTitle title="Live events" description="Explore retained observations by receipt time, source, type, or exact process identity." />
    <Panel title="Event filters">
      <form className="filters" onSubmit={apply}>
        <label>Event type<select name="event_type"><option value="">All types</option>{eventKinds.map(kind => <option key={kind}>{kind}</option>)}</select></label>
        <label>Collector<select name="source"><option value="">All collectors</option>{Object.entries(collectorLabels).map(([key, label]) => <option key={key} value={key}>{label}</option>)}</select></label>
        <label>PID<input name="pid" inputMode="numeric" pattern="[0-9]+" /></label>
        <label>Starttime ticks<input name="starttime" inputMode="numeric" pattern="[0-9]+" /></label>
        <label>From<input type="datetime-local" name="since" /></label><label>To<input type="datetime-local" name="until" /></label>
        <button type="submit">Apply filters</button>
      </form>
    </Panel>
    <Panel title="Event receipts" action={<button className="quiet" onClick={q.refresh}>Refresh</button>}>
      <Load query={q}>{([page]) => <><EventTable rows={page.items} /><div className="pager"><span>Page {pages.length} · {page.items.length} receipts</span>
        <button className="quiet" disabled={pages.length === 1} onClick={() => setPages(pages.slice(0, -1))}>Previous</button>
        <button className="quiet" disabled={!page.next_cursor} onClick={() => setPages([...pages, page.next_cursor])}>Next</button>
      </div></>}</Load>
    </Panel>
  </>
}

function Incidents({ token }) {
  const [status, setStatus] = useState('')
  const q = useData(token, ['/incidents?limit=100' + (status ? '&status=' + status : '')], 12000)
  return <>
    <PageTitle title="Incidents" description="Review retained detections and their evidence." />
    <Panel title="Incident queue" action={<label>Status<select value={status} onChange={e => setStatus(e.target.value)}><option value="">All statuses</option>
      {['observed', 'suspicious', 'confirmed', 'contained', 'resolved'].map(s => <option key={s}>{s}</option>)}</select></label>}>
      <Load query={q}>{([rows]) => <IncidentsTable rows={rows} />}</Load>
    </Panel>
  </>
}

function Graph({ graph, root }) {
  if (!graph?.nodes?.length) return <Empty>Relationship graph unavailable for this identity. Retained receipts remain below.</Empty>
  const nodes = new Map(graph.nodes.map(node => [node.key, node]))
  const anchor = nodes.get(root) || graph.nodes[0]
  const visible = graph.edges.filter(edge => edge.src === anchor.key || edge.dst === anchor.key).slice(0, 12)
  return <div className="network-view">
    <div className="graph-root"><Icon name="tree" /><strong>{anchor.label}</strong><code>{root}</code></div>
    {visible.length ? <ul className="graph-edges">{visible.map((edge, n) => {
      const outgoing = edge.src === anchor.key
      const node = nodes.get(outgoing ? edge.dst : edge.src)
      return <li key={n}><span className="relation-line" aria-hidden="true"><span /></span><div className="edge-label">
        <span>{outgoing ? '→ ' : '← '}{titleCase(edge.relation)}</span><Pill kind={edge.confidence} /></div>
        <div className="graph-node"><strong>{node?.label ?? 'Unavailable'}</strong>
          {node?.kind === 'process' ? <Identity identity={node.key} /> : <small>{titleCase(node?.kind)}</small>}
          {edge.event_id && <small className="mono">Receipt {edge.event_id}</small>}
        </div></li>
    })}</ul> : <Empty>No retained adjacent relationships.</Empty>}
    {(graph.truncated || visible.length < graph.edges.length) && <p className="subtle">Showing {visible.length} retained edges in this bounded view.</p>}
  </div>
}

function Decisions({ rows }) {
  if (!rows.length) return <Empty>No policy decisions recorded.</Empty>
  return <Table headers={['Decision time', 'Incident', 'Recommendation', 'Action', 'Host outcome']}>
    {rows.map(row => <tr key={row.decision_id}>
      <td>{time(row.timestamp)}</td><td><a href={linkIncident(row.incident_id)} className="mono">{row.incident_id}</a></td>
      <td>{titleCase(row.evidence_review?.recommendation)}</td><td><Pill kind={row.mode}>{row.action} · {row.mode}</Pill></td>
      <td>{row.action === 'BLOCK' && row.executed ? 'Host action recorded' : row.outcome || 'Unavailable'}</td>
    </tr>)}
  </Table>
}

function ReviewForm({ incident, token, done, managed, canReview }) {
  const [message, setMessage] = useState('')
  const allowed = (incident.allowed_transitions || []).filter(s => s !== 'contained')
  if (!canReview || !allowed.length) return null
  async function submit(e) {
    e.preventDefault()
    const form = e.currentTarget
    const fields = Object.fromEntries(new FormData(form))
    const headers = { 'Content-Type': 'application/json' }
    if (!managed) {
      headers['X-Sentinel-Token'] = fields.credential
      delete fields.credential
    }
    try {
      await api('/incidents/' + encodeURIComponent(incident.incident_id) + '/transition',
        { method: 'POST', headers, body: JSON.stringify(fields) }, token)
      setMessage('Incident review recorded.')
      form.reset()
      done()
    } catch (err) { setMessage(err.message) }
    finally { if (!managed) form.elements.credential.value = '' }
  }
  return <form className="filters" onSubmit={submit}>
    <label>Review status<select name="to">{allowed.map(s => <option key={s}>{s}</option>)}</select></label>
    {!managed && <><label>Legacy review label<input name="actor" required /></label><label>Legacy mutation key<input name="credential" type="password" required autoComplete="off" /></label></>}
    <label className="wide">Review reason<input name="reason" required minLength={3} maxLength={1000} /></label>
    <button>Record review</button>{message && <span role="status">{message}</span>}
  </form>
}

function Incident({ id, token, managed }) {
  const q = useData(token, ['/incidents/' + encodeURIComponent(id), '/workspace'], 15000)
  return <><a className="back" href="#/incidents">← Incidents</a>
    <Load query={q}>{([i, workspace]) => <>
      <PageTitle title={i.title} description={'Incident ' + i.incident_id} action={<Pill kind={i.status} />} />
      <div className="split">
        <Panel title="Incident assessment">
          <div className="risk-assessment">
            <div><span className="subtle">Threat classification</span><ThreatLevel score={i.score} /></div>
            <div className="risk-score">
              <span className="subtle">Threat score</span>
              <strong className="metric">{i.score?.total == null ? 'Unavailable' : Number(i.score.total).toFixed(1)}</strong>
              <small>Evidence-based score · backend band: {titleCase(i.score?.band)}</small>
            </div>
          </div>
          <Details entries={[['Rule severity', i.detections?.[0]?.severity], ['Evidence confidence', i.confidence == null ? null : i.confidence.toFixed(2)],
            ['Exact anchor', <Identity identity={i.anchor_key} />], ['User ID', i.uid]]} />
          <p className="subtle">LOW maps to the normal scoring band, MEDIUM to suspicious, and HIGH to high-risk or critical. The display mapping does not change the scorer or policy thresholds. Confidence describes supporting evidence; it is not the threat score.</p>
        </Panel>
        <Panel title="Context and evidence"><Graph graph={i.context_graph} root={i.anchor_key} /></Panel>
      </div>
      <ResponseReview decisions={i.decisions} workflow={i.response_workflow} />
      <Panel title="Supporting observations">
        <p className="subtle">Observation receipts and available kernel timestamps. Order does not establish causation.</p>
        {i.evidence_truncated && <p className="notice warning">This view contains a bounded subset of the evidence.</p>}
        <EventTable rows={i.events} timeline />
      </Panel>
      <Panel title="Detection evidence">{i.detections.map(d => <article className="detection" key={d.detection_id}>
        <div className="ledger-heading"><code>{d.rule_id}</code><strong>{d.title}</strong><Pill kind={d.severity} /></div>
        <p>{d.explanation}</p><p className="subtle">Detection time {time(d.timestamp)} · Evidence confidence {d.confidence?.toFixed(2)}</p>
        <BehaviourEvidence context={d.behavioural_context} />
      </article>)}</Panel>
      <Panel title="Policy decisions"><Decisions rows={i.decisions} /></Panel>
      <Panel title="Review history">
        <ReviewForm incident={i} token={token} done={q.refresh} managed={managed} canReview={workspace.can_review} />
        {i.history?.length ? <ul className="ledger">{i.history.map((entry, n) => <li key={n}><span>{time(entry.at)} · {entry.actor}</span>
          <strong>{entry.from ?? 'New'} → {entry.to}</strong>{!managed && entry.reason && <small>{entry.reason}</small>}</li>)}</ul> : <Empty>No review history.</Empty>}
      </Panel>
    </>}</Load></>
}

function Process({ token, pid, start }) {
  const q = useData(token, pid && start ? ['/investigate/' + encodeURIComponent(pid) + '/' + encodeURIComponent(start)] : [])
  function lookup(e) {
    e.preventDefault()
    const fields = new FormData(e.currentTarget)
    window.location.hash = '#/process/' + fields.get('pid') + '/' + fields.get('start')
  }
  return <>
    <PageTitle title="Process investigation" description="Inspect retained observations for a PID and exact starttime." />
    <Panel title="Identity lookup"><form className="filters" onSubmit={lookup}>
      <label>PID<input name="pid" inputMode="numeric" pattern="[0-9]+" defaultValue={pid} required /></label>
      <label>Starttime ticks<input name="start" inputMode="numeric" pattern="[0-9]+" defaultValue={start} required /></label>
      <button>Inspect identity</button></form></Panel>
    {pid && start && <Load query={q}>{([detail]) => {
      const recent = detail.events.find(event => event.category === 'process') || detail.events[0]
      return <>
        <div className="split"><Panel title="Observed process"><Details entries={[
          ['Exact identity', detail.identity], ['Name', recent?.process_name], ['Parent PID', recent?.ppid],
          ['Parent starttime ticks', recent?.metadata?.parent_starttime], ['Executable', recent?.metadata?.exe],
          ['UID', recent?.uid], ['Effective UID', recent?.metadata?.euid], ['Continuity generation', recent?.metadata?.continuity_generation],
        ]} /></Panel><Panel title="Observed relationships"><Graph graph={detail.graph} root={detail.identity} /></Panel></div>
        <Panel title="Retained process receipts"><EventTable rows={detail.events} timeline /></Panel>
        <Panel title="Recent related incidents">{detail.recent_related_incidents.length ?
          <ul className="ledger">{detail.recent_related_incidents.map(i => <li key={i.incident_id}><a href={linkIncident(i.incident_id)}>{i.title}</a>
            <Pill kind={i.status} /></li>)}</ul> : <Empty>No incident among the latest 100 is anchored to this exact identity.</Empty>}</Panel>
      </>
    }}</Load>}
  </>
}

function Policy({ token }) {
  const q = useData(token, ['/decisions?limit=60', '/workspace'], 15000)
  const catalog = useData(token, ['/rules'])
  return <>
    <PageTitle title="Policy & response" description="Review audit recommendations and recorded simulation outcomes." />
    <Load query={q}>{([decisions, w]) => <>
      <Panel title="Simulation workflow states"><Details entries={Object.entries(w.workflows).map(([s, count]) => [titleCase(s), count])} />
        {!Object.keys(w.workflows).length && <Empty>No simulation workflows recorded.</Empty>}</Panel>
      <Panel title="Decision history"><Decisions rows={decisions} /></Panel>
    </>}</Load>
    <Panel title="Detection rule catalog"><Load query={catalog}>{([rules]) =>
      <Table headers={['Rule', 'Title', 'Severity', 'Evidence condition']}>{rules.map(rule => <tr key={rule.rule_id}>
        <td>{rule.rule_id}</td><td>{rule.title}</td><td><Pill kind={rule.severity} /></td><td>{rule.description}</td>
      </tr>)}</Table>}</Load></Panel>
  </>
}

const collectorLabels = { process_events: 'Process connector', process: 'Process polling', file: 'File monitor', network: 'Network telemetry', usb: 'USB discovery' }
const collectorName = key => collectorLabels[key] || key || 'Unavailable'
function collectorState(collector, status) {
  if (status.stale && collector.status !== 'unavailable') return 'stale'
  if (!collector.status) return 'unknown'
  if (collector.status !== 'running') return collector.status
  if (collector.errors > 0) return 'degraded'
  return status.running && collector.last_poll && Date.now() - Date.parse(collector.last_poll) < 30000 ? 'running' : 'unknown'
}

function Health({ token }) {
  const q = useData(token, ['/status'], 12000)
  return <>
    <PageTitle title="Runtime health" description="Inspect collection, delivery, reconciliation, and persistence." action={<button className="quiet" onClick={q.refresh}>Refresh</button>} />
    <Load query={q}>{([s]) => {
      const c = s.collectors?.find(entry => entry.name === 'process_events')
      const d = c?.diagnostics
      return <>
        {(s.stale || !s.running) && <div className="notice warning" role="status">Runtime inactive. Health readings are retained or unavailable.</div>}
        <Panel title="Collector diagnostics"><Table headers={['Collector', 'Status', 'Polls', 'Observations', 'Errors', 'Last poll']}>
          {s.collectors?.map(entry => <tr key={entry.name}><td>{collectorName(entry.name)}</td><td><Pill kind={collectorState(entry, s)} /></td>
            <td>{value(entry.polls)}</td><td>{value(entry.observations)}</td><td>{value(entry.errors)}</td><td>{time(entry.last_poll)}</td></tr>)}
        </Table></Panel>
        <div className="split">
          <Panel title="Process connector and continuity"><Details entries={[
            ['Collection mode', d?.namespace_compatible === true && d?.connected === true ? 'Native connector and polling' :
              s.running && s.collectors?.some(x => x.name === 'process' && x.status === 'running') ? 'Polling fallback' : null],
            ['Namespace compatible', d?.namespace_compatible == null ? null : d.namespace_compatible ? 'Yes' : 'No'],
            ['Socket state', d?.transport?.socket?.status], ['Socket drops', d?.transport?.socket?.drops],
            ['Known dropped observations', d?.loss?.known_dropped_observations], ['Exact lost notifications', d?.loss?.lost_notification_count],
            ['ENOBUFS indications', d?.transport?.enobufs], ['Advisory sequence discontinuities', d?.sequence?.discontinuities],
            ['Queue depth', d?.queue?.depth], ['Queue capacity', d?.queue?.capacity],
            ['Current-state reconciliation', titleCase(d?.reconciliation?.outcome)],
            ['Transport boundaries', d?.epochs?.transport], ['Delivery boundaries', d?.epochs?.delivery],
          ]} /></Panel>
          <Panel title="Delivery and persistence"><Details entries={[
            ['Runtime loops', s.loops], ['Runtime loop latency (ms)', s.loops > 0 ? s.last_loop_ms : null], ['Runtime errors', s.loop_errors],
            ['Normalized', s.normalizer?.translated], ['Fabric pending', s.fabric?.pending], ['Fabric dropped', s.fabric?.dropped],
            ['Publication failures', s.delivery?.publication_failed], ['Complete fan-outs', s.fabric?.fanout?.complete],
            ['Partial fan-outs', s.fabric?.fanout?.partial], ['Storage pending', s.storage?.delivery?.pending],
            ['Storage flush errors', s.storage?.delivery?.flush_errors], ['Shutdown state', titleCase(s.shutdown?.state)],
          ]} /></Panel>
        </div>
      </>
    }}</Load>
  </>
}

function Configuration({ token, health }) {
  const q = useData(token, ['/workspace'])
  return <><PageTitle title="Configuration" description="Current local workspace and operator access." />
    <Load query={q}>{([w]) => <Panel title="Application settings"><Details entries={[
      ['Sentinel version', health?.version], ['Session', w.session], ['Policy profile', w.profile],
      ['Operator', w.operator], ['Capability', w.role], ['Incident reviews', w.can_review ? 'Allowed' : 'Unavailable'],
      ['Telemetry export', 'Local only'],
    ]} /><p className="subtle">Use local deployment commands to change credentials or settings.</p></Panel>}</Load></>
}

function Login({ setToken }) {
  const [failure, setFailure] = useState('')
  const [busy, setBusy] = useState(false)
  async function verify(e) {
    e.preventDefault()
    const form = e.currentTarget
    const credential = form.elements.credential.value
    setBusy(true)
    setFailure('')
    try {
      await api('/workspace', {}, credential)
      setToken(credential)
    } catch (error) { setFailure(error.message) }
    finally { setBusy(false); form.reset() }
  }
  return <div className="login"><Panel title="Sign in to Sentinel">
    <p>Enter your local operator credential to access the workspace.</p>
    <form onSubmit={verify}><label>Operator credential<input type="password" name="credential" required maxLength={43} autoComplete="off" /></label>
      <button disabled={busy}>{busy ? 'Verifying…' : 'Sign in'}</button></form>
    {failure && <p className="notice error" role="alert">{failure}</p>}
  </Panel></div>
}

export default function App() {
  const [route, arg1, arg2] = useRoute()
  const [token, setToken] = useState('')
  const session = useData('', ['/health'])
  const health = session.data?.[0]
  const secured = health?.managed === true
  const active = route === 'incident' ? 'incidents' : route
  const ready = health && (!secured || token)
  return <div className="shell">
    <aside className="sidebar">
      <a className="wordmark" href="#/" aria-label="Sentinel overview"><span><Icon name="shield" /></span><div>Sentinel<small>Security console</small></div></a>
      {ready && <nav aria-label="Workspace">{routes.map(([r, label, icon]) =>
        <a key={r} aria-current={active === r ? 'page' : undefined} href={'#/' + r}><Icon name={icon} /><span>{label}</span></a>)}</nav>}
      <div className="sidebar-foot">Local endpoint workspace</div>
    </aside>
    <div className="workspace">
      <header className="topbar"><div><span className="top-context">Workspace</span><span aria-hidden="true" className="slash">/</span>
        <strong>{routes.find(([r]) => r === active)?.[1] || 'Investigation'}</strong></div>
        <div>{health && <Pill kind={health.session === 'synthetic' ? 'warning' : 'audit'}>{health.session === 'synthetic' ? 'Synthetic demo' : health.session}</Pill>}
          {token && <button className="quiet" onClick={() => setToken('')}>Sign out</button>}</div></header>
      <main id="workspace-main">
        {session.error && <Load query={session}>{() => null}</Load>}
        {!health && !session.error && <Empty>Connecting to Sentinel…</Empty>}
        {health && secured && !token && <Login setToken={setToken} />}
        {ready && ({
          '': <Overview token={token} />, events: <Events token={token} />, incidents: <Incidents token={token} />,
          incident: arg1 ? <Incident key={arg1} id={arg1} token={token} managed={secured} /> : <Empty>Select an incident.</Empty>,
          process: <Process key={String(arg1) + ':' + arg2} token={token} pid={arg1} start={arg2} />,
          policy: <Policy token={token} />, health: <Health token={token} />, tpad: <Tpad token={token} />,
          configuration: <Configuration token={token} health={health} />,
        }[route] || <Empty>View unavailable.</Empty>)}
      </main>
    </div>
  </div>
}
