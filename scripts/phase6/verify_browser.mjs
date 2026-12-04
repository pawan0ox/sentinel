// Own both loopback servers and use only synthetic UI screenshots.
import { spawn, execFileSync } from 'node:child_process'
import { mkdirSync, readFileSync, writeFileSync, mkdtempSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import assert from 'node:assert/strict'

const [python, chrome, output] = process.argv.slice(2)
if (!python || !chrome || !output) throw Error('usage: node scripts/phase6/verify_browser.mjs PYTHON CHROME FRESH_OUTPUT')
mkdirSync(output)
const work = mkdtempSync(join(tmpdir(), 'sentinel-browser-'))
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms))
const checks = [], failures = [], children = []
const report = { checks, failures, screenshots: [], browsers: {}, deployment: {} }
function pass(name, predicate) {
  assert.ok(predicate, name)
  checks.push(name)
}
async function waitFor(get, label, deadline = 10000) {
  const until = performance.now() + deadline
  while (performance.now() < until) {
    const result = await get()
    if (result) return result
    await sleep(80)
  }
  throw Error('Timed out: ' + label)
}
function own(program, args, extra = {}) {
  const child = spawn(program, args, { stdio: ['ignore', 'pipe', 'pipe'], ...extra })
  children.push(child)
  let log = ''
  for (const stream of [child.stdout, child.stderr]) stream.on('data', b => { log = (log + b).slice(-12000) })
  return { child, get log() { return log } }
}
async function start(state, args = []) {
  const child = own(python, ['-B', '-m', 'sentinel.local', '--data-dir', state, 'serve', ...args])
  const port = await waitFor(() => {
    if (child.child.exitCode !== null) throw Error('Sentinel exited before binding. ' + child.log)
    return /http:\/\/127\.0\.0\.1:(\d+)/.exec(child.log)?.[1]
  }, 'server startup')
  const base = 'http://127.0.0.1:' + port
  await waitFor(async () => {
    try { return (await fetch(base + '/api/health')).ok } catch { return false }
  }, 'health route')
  return { ...child, base, port }
}
const api = (base, path, token, opts = {}) => fetch(base + '/api' + path, {
  ...opts, headers: { ...(opts.headers || {}), ...(token ? { Authorization: 'Bearer ' + token } : {}) },
})
const create = state => execFileSync(python, ['-B', '-m', 'sentinel.local', '--data-dir', state, 'create', 'lab-viewer', 'viewer'],
  { encoding: 'utf8' }).trim()
async function stop(server) {
  if (server.child.exitCode !== null) return
  const done = new Promise(resolve => server.child.once('exit', (code, signal) => resolve([code, signal])))
  server.child.kill('SIGTERM')
  await Promise.race([done, sleep(10000).then(() => { if (server.child.exitCode === null && !server.child.signalCode) throw Error('Shutdown timeout') })])
}

let socket
try {
  const synthetic = join(work, 'synthetic')
  const credential = create(synthetic)
  const app = await start(synthetic, ['--synthetic', '--port', '0'])
  pass('unauthenticated reads rejected', (await api(app.base, '/events')).status === 401)
  pass('synthetic scope advertised', (await (await api(app.base, '/health')).json()).session === 'synthetic')
  const incidents = await (await api(app.base, '/incidents', credential)).json()
  pass('two synthetic incidents', incidents.length === 2)
  const detail = await (await api(app.base, '/incidents/' + incidents[0].incident_id, credential)).json()
  const paths = [
    ['#/', 'Operations overview'], ['#/events', 'Live events'], ['#/incidents', 'Incidents'],
    ['#/incident/' + incidents[0].incident_id, incidents[0].title],
    ['#/process/' + detail.anchor_key.split(':').slice(1).join('/'), 'Process investigation'],
    ['#/policy', 'Policy & response'], ['#/health', 'Runtime health'], ['#/configuration', 'Configuration'],
  ]
  const profile = join(work, 'chromium')
  const browser = own(chrome, ['--headless=new', '--remote-debugging-port=0', '--remote-debugging-address=127.0.0.1',
    '--user-data-dir=' + profile, '--no-first-run', '--disable-background-networking', 'about:blank'])
  const debugPort = await waitFor(() => {
    if (browser.child.exitCode !== null) throw Error('Browser failed to start: ' + browser.log)
    try { return readFileSync(join(profile, 'DevToolsActivePort'), 'utf8').split('\n')[0] } catch { return false }
  }, 'Chrome DevTools')
  const pages = await (await fetch('http://127.0.0.1:' + debugPort + '/json/list')).json()
  const page = pages.find(target => target.type === 'page')
  socket = new WebSocket(page.webSocketDebuggerUrl)
  await new Promise((resolve, reject) => { socket.onopen = resolve; socket.onerror = reject })
  const pending = new Map()
  let id = 0
  socket.onmessage = message => {
    const msg = JSON.parse(message.data)
    if (msg.id && pending.has(msg.id)) {
      const request = pending.get(msg.id)
      pending.delete(msg.id)
      if (msg.error) request.reject(Error(msg.error.message))
      else request.resolve(msg.result)
    }
    if (msg.method === 'Runtime.exceptionThrown') failures.push('browser JavaScript exception')
    if (msg.method === 'Network.requestWillBeSent' && !msg.params.request.url.startsWith(app.base) &&
        !msg.params.request.url.startsWith('about:') && !msg.params.request.url.startsWith('data:')) failures.push('unexpected page request')
  }
  const send = (method, params = {}) => new Promise((resolve, reject) => {
    pending.set(++id, { resolve, reject })
    socket.send(JSON.stringify({ id, method, params }))
  })
  const evaluate = async expression => {
    const result = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true })
    if (result.exceptionDetails) throw Error('browser evaluation failed')
    return result.result.value
  }
  const has = text => evaluate('document.body.innerText.includes(' + JSON.stringify(text) + ')')
  const shot = async name => {
    const file = name + '.png'
    writeFileSync(join(output, file), Buffer.from((await send('Page.captureScreenshot', { format: 'png' })).data, 'base64'))
    report.screenshots.push(file)
  }
  const go = async (hash, heading, evidence) => {
    await evaluate('location.hash = ' + JSON.stringify(hash))
    await waitFor(() => has(heading), heading)
    if (evidence) await waitFor(() => has(evidence), evidence)
    pass('navigation ' + (hash.includes('incident/') ? '#/incident/[id]' : hash.includes('process/') ? '#/process/[identity]' : hash), true)
  }
  await send('Page.enable')
  await send('Runtime.enable')
  await send('Network.enable')
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 1050, deviceScaleFactor: 1, mobile: false })
  await send('Page.navigate', { url: app.base + '/#/' })
  await waitFor(() => has('Sign in to Sentinel'), 'credential form')
  const submit = value => evaluate(`(() => {
    const field = document.querySelector('input[name=credential]');
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(field, ${JSON.stringify(value)});
    field.dispatchEvent(new Event('input', { bubbles: true }));
    field.form.requestSubmit();
  })()`)
  await submit('invalid')
  await waitFor(() => has('operator credential required'), 'failed sign-in')
  pass('failed sign-in visible', true)
  await submit(credential)
  await waitFor(() => has('Recent incidents'), 'overview data')
  pass('synthetic and stale visible', (await has('Synthetic demo')) && (await has('no collectors are active')))
  pass('credentials stay out of browser storage and URLs', await evaluate(
    'localStorage.length === 0 && sessionStorage.length === 0 && location.search.length === 0'))
  await shot('overview')
  await go(...paths[1], 'Event receipts')
  const eventRows = () => evaluate('[...document.querySelectorAll("tbody tr")].map(row => row.cells[1].innerText)')
  await waitFor(async () => (await eventRows()).includes('process.created'), 'initial event receipts')
  await evaluate(`(() => {
    const select = document.querySelector('select[name=event_type]');
    select.value = 'file.modified'; select.form.requestSubmit();
  })()`)
  await waitFor(async () => {
    const rows = await eventRows()
    return rows.length > 0 && rows.every(kind => kind === 'file.modified')
  }, 'event filter')
  pass('event type filter', true)
  await evaluate(`(() => {
    const form = document.querySelector('form.filters');
    form.elements.event_type.value = 'network.listen';
    form.requestSubmit();
  })()`)
  await waitFor(() => has('No matching observations'), 'empty filter')
  pass('no results state', true)
  await go(...paths[2], 'Incident queue')
  await go(...paths[3], 'Supporting observations')
  pass('identity and evidence visible', await has('Detection evidence') && await has('Kernel time (ns since boot)'))
  pass('recorded simulation visible', await has('Host action: none recorded'))
  await shot('incident')
  await go(...paths[4], 'Observed relationships')
  await shot('process')
  await go('#/process/1/1', 'Process investigation', 'exact identity not retained')
  pass('unavailable process surfaces an error state', true)
  await go(...paths[5], 'Simulation workflow states')
  pass('simulation and denial summaries visible', await has('simulated') && await has('denied'))
  await go(...paths[6], 'Exact lost notifications')
  pass('unavailable health values visible', await has('Unavailable'))
  await shot('health')
  await go(...paths[7], 'Local only')
  await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true })
  await go(...paths[0], 'Recent incidents')
  pass('responsive layout has no page-wide horizontal overflow',
    await evaluate('document.documentElement.scrollWidth <= innerWidth'))
  await evaluate('document.querySelector("nav a[aria-current]").focus()')
  await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 })
  await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Tab', code: 'Tab', windowsVirtualKeyCode: 9 })
  pass('keyboard navigation reaches the next route', await evaluate('document.activeElement.getAttribute("href") === "#/events"'))
  await evaluate('document.activeElement.blur()')
  await shot('overview-mobile')
  pass('no browser exceptions or external page requests', failures.length === 0)
  await stop(app)

  const liveState = join(work, 'live')
  const missing = own(python, ['-B', '-m', 'sentinel.local', '--data-dir', liveState, 'serve', '--port', '0'])
  await waitFor(() => missing.child.exitCode !== null, 'missing operator rejection')
  pass('startup requires an operator registry', missing.child.exitCode === 2)
  const liveCredential = create(liveState)
  const unsafeProfile = join(work, 'unsafe.yaml')
  writeFileSync(unsafeProfile, 'api:\n  host: 0.0.0.0\n')
  const unsafe = own(python, ['-B', '-m', 'sentinel.local', '--data-dir', liveState, 'serve', '--config', unsafeProfile])
  await waitFor(() => unsafe.child.exitCode !== null, 'unsafe profile rejection')
  pass('non-loopback binding is refused before serving', unsafe.child.exitCode === 2 && unsafe.log.includes('requires loopback'))
  const live = await start(liveState, ['--port', '0'])
  const metrics = await waitFor(async () => {
    const response = await api(live.base, '/status', liveCredential)
    const status = await response.json()
    return status.running && status.storage?.events > 0 && status.loops > 0 ? status : false
  }, 'live process telemetry')
  pass('real local audit runtime returns telemetry', metrics.policy.mode === 'audit')
  const conflictState = join(work, 'conflict')
  create(conflictState)
  const conflict = own(python, ['-B', '-m', 'sentinel.local', '--data-dir', conflictState, 'serve', '--port', live.port])
  await waitFor(() => conflict.child.exitCode !== null, 'port conflict')
  pass('port already in use rejected', conflict.child.exitCode === 2 && conflict.log.includes('Address already in use'))
  await stop(live)
  const stored = execFileSync(python, ['-B', '-c',
    'import sqlite3,sys,json; c=sqlite3.connect(sys.argv[1]); print(json.dumps([c.execute("select count(*) from events").fetchone()[0],json.loads(c.execute("select value from runtime_state where key=\'status\'").fetchone()[0])["shutdown"],c.execute("select count(*) from response_workflows").fetchone()[0]]))',
    join(liveState, 'sentinel.db')], { encoding: 'utf8' })
  const [eventCount, shutdown, responseCount] = JSON.parse(stored)
  pass('SQLite persists live telemetry through graceful shutdown', eventCount > 0 && shutdown.state === 'complete' && responseCount === 0)
  const restarted = await start(liveState, ['--port', '0'])
  const current = await (await api(restarted.base, '/status', liveCredential)).json()
  pass('restart preserves existing database and credentials', current.storage.events >= eventCount)
  await stop(restarted)
  report.deployment = { loopback: true, policy_mode: 'audit', database_preserved: true, workflow_reservations: responseCount,
    shutdown: shutdown.state, environment: 'isolated local Linux/WSL' }
  report.browsers = { engine: 'Chromium', desktop: [1440, 1050], mobile: [390, 844] }
} catch (err) {
  failures.push(err.message)
  process.exitCode = 1
} finally {
  if (socket) socket.close()
  for (const child of children) if (child.exitCode === null && !child.signalCode) child.kill('SIGTERM')
  writeFileSync(join(output, 'browser-verification.json'), JSON.stringify(report, null, 2) + '\n')
  console.log(JSON.stringify(report, null, 2))
}

