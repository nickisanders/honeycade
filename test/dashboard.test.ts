import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { createApp } from '../demo/app.ts'
import { dashboard } from '../src/dashboard.ts'
import { createTrap } from '../src/trap.ts'

// The dashboard is a standalone handler you mount on your own server (behind your own auth), separate
// from the app the trap guards. So here one trap is shared by two servers: the app, which an intruder
// attacks to generate events, and a server running only the dashboard handler, which reads them back.
async function start(t: TestContext) {
  const trap = createTrap({ moveDelayMs: 0, evidence: true })
  const app = createApp(trap).listen(0, '127.0.0.1')
  const dash = createServer(dashboard(trap, { title: 'Honeycade · test' })).listen(0, '127.0.0.1')
  await Promise.all([once(app, 'listening'), once(dash, 'listening')])
  t.after(() => { app.closeAllConnections(); app.close(); dash.closeAllConnections(); dash.close() })
  const appBase = `http://127.0.0.1:${(app.address() as AddressInfo).port}`
  const dashBase = `http://127.0.0.1:${(dash.address() as AddressInfo).port}`
  const call = (path: string, init: RequestInit = {}, ua = 'agent') =>
    fetch(appBase + path, { ...init, headers: { 'user-agent': ua, ...init.headers as object } })
  const dashGet = (path: string) => fetch(dashBase + path)
  return { trap, call, dashGet }
}
const post = { method: 'POST' }

test('the dashboard data feed reflects what the trap caught', async t => {
  const { trap, call, dashGet } = await start(t)
  await call('/.env')                                              // a notice
  await call(`${trap.routes.tools}/${trap.decoyTools()[0]}`, post) // a critical lockout
  const d = await (await dashGet('/data')).json() as any
  assert.equal(d.mode, 'full')
  assert.ok(d.counts.intruders >= 1, 'at least one intruder')
  assert.ok(d.counts.bySeverity.critical >= 1, 'the decoy-tool call is counted critical')
  assert.ok(d.counts.blocked >= 1, 'the locked intruder is counted blocked')
  const me = d.intruders.find((i: any) => i.worst === 'critical')
  assert.ok(me, 'the intruder appears in the feed')
  assert.ok(me.kinds.includes('decoy-tool-called'))
})

test('the dashboard serves one incident timeline by id, and 404s an unknown one', async t => {
  const { trap, call, dashGet } = await start(t)
  await call('/.env')
  await call(`${trap.routes.tools}/${trap.decoyTools()[0]}`, post)
  const d = await (await dashGet('/data')).json() as any
  const id = d.intruders.find((i: any) => i.worst === 'critical').id

  const incRes = await dashGet('/incident/' + encodeURIComponent(id))
  assert.equal(incRes.status, 200)
  const inc = await incRes.json() as any
  assert.equal(inc.id, id)
  assert.ok(Array.isArray(inc.timeline) && inc.timeline.length >= 1, 'it carries the timeline')
  const ats = inc.timeline.map((e: any) => e.at)
  assert.deepEqual(ats, [...ats].sort(), 'the timeline is oldest-first')

  assert.equal((await dashGet('/incident/visitor:nope')).status, 404)
})

test('the dashboard page is static and never injects intruder data into the HTML', async t => {
  const { call, dashGet } = await start(t)
  // A hostile user agent: if the page ever server-rendered intruder data, this would land in markup.
  await call('/.env', {}, '<script>pwned()</script>')
  const res = await dashGet('/')
  assert.match(res.headers.get('content-type') ?? '', /text\/html/)
  const body = await res.text()
  assert.ok(body.includes('<title>'), 'it is the HTML page')
  assert.ok(!body.includes('pwned()'), 'the hostile user agent is not baked into the page')

  // The raw value is still in the JSON feed; the browser escapes it via textContent when rendering.
  const d = await (await dashGet('/data')).json() as any
  assert.ok(JSON.stringify(d.intruders).includes('<script>pwned()</script>'), 'the feed carries the raw value')
})

test('an operator-set title is HTML-escaped into the page', async t => {
  const trap = createTrap({})
  const server = createServer(dashboard(trap, { title: '<x>&"evil' })).listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  const body = await (await fetch(`http://127.0.0.1:${(server.address() as AddressInfo).port}/`)).text()
  assert.ok(body.includes('&lt;x&gt;&amp;&quot;evil'), 'the title is escaped, not raw markup')
  assert.ok(!body.includes('<x>&"evil'), 'the raw title never reaches the markup')
})
