// Headless Chrome dashboard verification via the DevTools Protocol (Node >= 22: built-in WebSocket/fetch).
// Prerequisite: a live lab runtime on 127.0.0.1:8765 started with SENTINEL_API_TOKEN=demo-token and 'sentinel simulate' run once.
// Usage: node scripts/verify_dashboard.mjs <out-dir>   (CHROME=<path> to override). It performs two real status transitions.
import { spawn } from 'node:child_process'
import { writeFileSync, mkdirSync } from 'node:fs'

const CHROME = process.env.CHROME || 'C:/Program Files/Google/Chrome/Application/chrome.exe'
const OUT = process.argv[2]
const BASE = 'http://127.0.0.1:8765'
const PORT = 9333
mkdirSync(OUT, { recursive: true })

const chrome = spawn(CHROME, ['--headless=new', `--remote-debugging-port=${PORT}`, `--user-data-dir=${OUT}/profile`,
  '--no-first-run', '--disable-gpu', 'about:blank'], { stdio: 'ignore' })
const sleep = (ms) => new Promise((r) => setTimeout(r, ms))

let ws, id = 0
const pending = new Map(), log = { console: [], exceptions: [], failed: [], http_errors: [] }
async function connect() {
  for (let i = 0; i < 50; i++) {
    try { const t = await (await fetch(`http://127.0.0.1:${PORT}/json/list`)).json(); const p = t.find((x) => x.type === 'page'); if (p) return p.webSocketDebuggerUrl } catch {}
    await sleep(200)
  }
  throw new Error('chrome did not start')
}
const send = (method, params = {}) => new Promise((res, rej) => {
  const i = ++id; pending.set(i, { res, rej }); ws.send(JSON.stringify({ id: i, method, params }))
})
const evaluate = async (expr) => {
  const r = await send('Runtime.evaluate', { expression: expr, awaitPromise: true, returnByValue: true })
  if (r.exceptionDetails) throw new Error('eval failed: ' + JSON.stringify(r.exceptionDetails.exception?.description || r.exceptionDetails.text))
  return r.result.value
}
const shot = async (name) => {
  const r = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: false })
  writeFileSync(`${OUT}/${name}.png`, Buffer.from(r.data, 'base64'))
}
const go = async (hash, wait = 2500) => { await send('Page.navigate', { url: `${BASE}/${hash}` }); await sleep(wait) }
const viewport = (w, h, mobile = false) => send('Emulation.setDeviceMetricsOverride', { width: w, height: h, deviceScaleFactor: 1, mobile })

const results = []
const check = (name, ok, detail = '') => { results.push({ name, ok: !!ok, detail }); console.log(`${ok ? 'PASS' : 'FAIL'}  ${name}${detail ? '  — ' + detail : ''}`) }

// helpers executed in page: set React-controlled input/select values
const SETVAL = `window.__setVal = (el, v) => { const proto = el.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
  Object.getOwnPropertyDescriptor(proto, 'value').set.call(el, v); el.dispatchEvent(new Event(el.tagName === 'SELECT' ? 'change' : 'input', { bubbles: true })) }; true`

try {
  ws = new WebSocket(await connect())
  await new Promise((r) => ws.addEventListener('open', r))
  ws.addEventListener('message', (m) => {
    const msg = JSON.parse(m.data)
    if (msg.id && pending.has(msg.id)) { const p = pending.get(msg.id); pending.delete(msg.id); msg.error ? p.rej(new Error(msg.error.message)) : p.res(msg.result); return }
    if (msg.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(msg.params.type))
      log.console.push(`${msg.params.type}: ` + msg.params.args.map((a) => a.value ?? a.description).join(' '))
    if (msg.method === 'Runtime.exceptionThrown') log.exceptions.push(msg.params.exceptionDetails.exception?.description || msg.params.exceptionDetails.text)
    if (msg.method === 'Network.loadingFailed' && !msg.params.canceled) log.failed.push(msg.params.errorText)
    if (msg.method === 'Network.responseReceived' && msg.params.response.status >= 400) log.http_errors.push(`${msg.params.response.status} ${msg.params.response.url}`)
  })
  for (const d of ['Page', 'Runtime', 'Network', 'Log']) await send(`${d}.enable`)

  const incidents = await (await fetch(`${BASE}/api/incidents`)).json()
  const svc = incidents.find((i) => i.rule_ids.includes('SEN-003'))

  // ---------------- desktop ----------------
  await viewport(1366, 900)
  await go('#/')
  let t = await evaluate('document.body.innerText')
  check('overview renders tiles', t.includes('Events stored') && t.includes('Incidents'))
  check('overview shows collector health incl. usb unavailable', t.includes('process') && /unavailable/.test(t))
  check('overview shows USEF subscribers', t.includes('context-engine') && t.includes('detection-engine') && t.includes('storage'))
  check('header shows runtime live', t.includes('runtime live'))
  await shot('01-overview-desktop')

  await go('#/incidents')
  t = await evaluate('document.body.innerText')
  check('incident list shows 3 lab incidents', incidents.every((i) => t.includes(i.title)), `${incidents.length} via API`)
  await shot('02-incidents-desktop')

  await go(`#/incident/${svc.incident_id}`, 3000)
  t = await evaluate('document.body.innerText')
  check('detail: title + severity + status', t.includes(svc.title) && /Normal|Suspicious/.test(t))
  check('detail: score breakdown', t.includes('Threat score') && t.includes('suspicious_process'))
  check('detail: evidence links with confidence', t.includes('Detections & evidence') && t.includes('observed'))
  check('detail: timeline', t.includes('Evidence timeline'))
  check('detail: context graph edges', t.includes('Context graph') && t.includes('spawned'))
  check('detail: policy decisions', t.includes('Policy decisions') && /LOG|ALERT/.test(t))
  await shot('03-incident-detail-desktop')

  // ---------------- transition form ----------------
  await evaluate(SETVAL)
  const opts = await evaluate(`[...document.querySelector('form.transition select').options].map(o=>o.value)`)
  check('form offers only allowed transitions (observed)', JSON.stringify(opts) === JSON.stringify(['resolved', 'suspicious']), JSON.stringify(opts))
  // error state: wrong token
  await evaluate(`(() => { const f=document.querySelector('form.transition'); const [sel,actor,reason,token]=[f.querySelector('select'),...f.querySelectorAll('input')];
    __setVal(sel,'suspicious'); __setVal(actor,'analyst1'); __setVal(reason,'browser audit check'); __setVal(token,'wrong-token'); f.querySelector('button').click(); return true })()`)
  await sleep(1200)
  t = await evaluate(`document.querySelector('form.transition').innerText`)
  check('wrong token shows error, no change', /invalid or missing/i.test(t), t.replace(/\s+/g, ' ').slice(-80))
  // valid transition
  await evaluate(`(() => { const f=document.querySelector('form.transition'); const token=f.querySelectorAll('input')[2]; __setVal(token,'demo-token'); f.querySelector('button').click(); return true })()`)
  await sleep(2500)
  t = await evaluate(`document.querySelector('form.transition')?.innerText || ''`)
  const st1 = (await (await fetch(`${BASE}/api/incidents/${svc.incident_id}`)).json()).status
  check('valid transition applied (observed -> suspicious)', st1 === 'suspicious', `api status=${st1}`)
  // stale-target regression: selected value must be one of the new allowed options
  const after = await evaluate(`(() => { const s=document.querySelector('form.transition select'); return {value:s.value, options:[...s.options].map(o=>o.value)} })()`)
  check('stale-target fix: selection valid after status change', after.options.includes(after.value) && after.value !== 'suspicious', JSON.stringify(after))
  // submit again WITHOUT touching the select: must succeed (previously would send stale 'suspicious' -> 422)
  await evaluate(`(() => { const f=document.querySelector('form.transition'); const reason=f.querySelectorAll('input')[1]; __setVal(reason,'second step without reselecting'); f.querySelector('button').click(); return true })()`)
  await sleep(2500)
  const st2 = (await (await fetch(`${BASE}/api/incidents/${svc.incident_id}`)).json())
  check('second submit without reselect succeeds', st2.status === after.value, `api status=${st2.status}`)
  t = await evaluate('document.body.innerText')
  check('lifecycle history rendered with actor', t.includes('analyst1'))
  await shot('04-after-transitions-desktop')

  await go('#/events')
  t = await evaluate('document.body.innerText')
  check('events view lists events incl. unattributed file events', t.includes('file.') && t.includes('unattributed'))
  await shot('05-events-desktop')
  await go('#/policy')
  t = await evaluate('document.body.innerText')
  check('policy view: decisions + rules', t.includes('Policy decision history') && t.includes('SEN-001') && t.includes('audit'))
  await shot('06-policy-desktop')

  // error state: unknown incident
  await go('#/incident/doesnotexist', 2000)
  t = await evaluate('document.body.innerText')
  check('unknown incident shows error box', /not found/i.test(t))

  // ---------------- mobile ----------------
  await viewport(390, 844, true)
  for (const [h, n] of [['#/', 'overview'], ['#/incidents', 'incidents'], [`#/incident/${svc.incident_id}`, 'detail']]) {
    await go(h, 2500)
    const m = await evaluate(`({sw: document.documentElement.scrollWidth, iw: innerWidth})`)
    check(`mobile ${n}: no page-level horizontal overflow`, m.sw <= m.iw + 1, JSON.stringify(m))
    await shot(`07-mobile-${n}`)
  }
} catch (e) {
  check('script error', false, e.message)
} finally {
  const unexpected404 = log.http_errors.filter((x) => !x.includes('/api/incidents/doesnotexist') && !x.includes('/transition') && !x.includes('/favicon.ico'))
  check('no JS exceptions', log.exceptions.length === 0, log.exceptions.join(' | '))
  check('no console errors (excluding expected 401/404 resource logs)', log.console.filter((c) => !/401|404|Failed to load resource/.test(c)).length === 0, log.console.join(' | '))
  check('no failed network requests', log.failed.length === 0, log.failed.join(' | '))
  check('no unexpected HTTP errors', unexpected404.length === 0, log.http_errors.join(' | '))
  writeFileSync(`${OUT}/results.json`, JSON.stringify({ results, log }, null, 2))
  chrome.kill()
  process.exit(results.every((r) => r.ok) ? 0 : 1)
}
