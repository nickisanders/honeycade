import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { createProxy, type ProxyOptions } from '../src/proxy.ts'
import { memoryStore } from '../src/stores.ts'
import type { TrapEvent } from '../src/trap.ts'

const post = { method: 'POST' }
const portOf = (s: { address(): null | string | AddressInfo }) => (s.address() as AddressInfo).port

// A tiny upstream that records what it received and echoes it back, so a test can tell what the
// proxy forwarded (and whether it forwarded at all).
async function setup(t: TestContext, opts: ProxyOptions = {}, basePath = '') {
  const seen: { method?: string; url?: string; xff?: string | string[]; host?: string; body: string }[] = []
  const upstream = createServer((req: IncomingMessage, res: ServerResponse) => {
    let body = ''
    req.on('data', c => { body += c })
    req.on('end', () => {
      seen.push({ method: req.method, url: req.url, xff: req.headers['x-forwarded-for'], host: req.headers.host, body })
      res.writeHead(200, { 'content-type': 'application/json', 'x-upstream': 'yes' })
      res.end(JSON.stringify({ ok: true, method: req.method, url: req.url, body }))
    })
  }).listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  const target = `http://127.0.0.1:${portOf(upstream)}${basePath}`
  const proxy = createProxy(target, { moveDelayMs: 0, ...opts })
  proxy.listen(0, '127.0.0.1')
  await once(proxy, 'listening')
  t.after(() => { proxy.closeAllConnections?.(); proxy.close(); upstream.closeAllConnections?.(); upstream.close() })
  const base = `http://127.0.0.1:${portOf(proxy)}`
  const call = (path: string, init: RequestInit = {}) => fetch(base + path, init)
  return { proxy, call, seen }
}

test('forwards an ordinary request upstream and streams the response back', async t => {
  const { call, seen } = await setup(t)
  const r = await call('/api/thing?x=1')
  assert.equal(r.status, 200)
  assert.equal(r.headers.get('x-upstream'), 'yes', 'the upstream response headers come through')
  assert.equal((await r.json() as any).url, '/api/thing?x=1')
  assert.equal(seen.length, 1)
  assert.equal(seen[0].url, '/api/thing?x=1', 'path and query are forwarded intact')
  assert.ok(String(seen[0].xff).includes('127.0.0.1'), 'the client IP is forwarded as X-Forwarded-For')
})

test('serves the bait itself without forwarding it upstream', async t => {
  const { call, seen } = await setup(t)
  assert.match(await (await call('/.env')).text(), /SERVICE_KEY=/)
  // Settle: a spurious forward would reach the loopback upstream well within this window.
  await new Promise(r => setTimeout(r, 50))
  assert.equal(seen.length, 0, 'the trap answered, so the app never saw the bait request')
})

test('forwards the request body upstream', async t => {
  const { call } = await setup(t)
  const r = await call('/api/echo', { method: 'POST', body: 'hello-body', headers: { 'content-type': 'text/plain' } })
  const j = await r.json() as any
  assert.equal(j.method, 'POST')
  assert.equal(j.body, 'hello-body')
})

test('a tripwire through the proxy locks the client out of the app', async t => {
  const { proxy, call, seen } = await setup(t)
  const tool = proxy.trap.decoyTools()[0]
  assert.equal((await call(`${proxy.trap.routes.tools}/${tool}`, post)).status, 403, 'calling a decoy tool locks')
  const before = seen.length
  assert.equal((await call('/api/thing')).status, 403, 'the locked client is answered by the trap')
  assert.equal(seen.length, before, 'a locked client never reaches the app')
})

test('a dead upstream yields 502 rather than crashing', async t => {
  const proxy = createProxy('http://127.0.0.1:1', { moveDelayMs: 0 }) // nothing listens on :1
  proxy.listen(0, '127.0.0.1')
  await once(proxy, 'listening')
  t.after(() => { proxy.closeAllConnections?.(); proxy.close() })
  const r = await fetch(`http://127.0.0.1:${portOf(proxy)}/anything`)
  assert.equal(r.status, 502)
})

test('a base path in the target is prefixed to every forwarded request', async t => {
  const { call, seen } = await setup(t, {}, '/svc')
  await call('/users?p=1')
  assert.equal(seen[0].url, '/svc/users?p=1')
})

test('the seed option flows through so replicas share one honeypot layout', () => {
  // The CLI's --seed depends on this: every replica with the same seed must present the same bait.
  const a = createProxy('http://127.0.0.1:1', { seed: 'shared' })
  const b = createProxy('http://127.0.0.1:1', { seed: 'shared' })
  const c = createProxy('http://127.0.0.1:1', { seed: 'different' })
  assert.deepEqual(a.trap.routes, b.trap.routes, 'same seed, same routes')
  assert.equal(a.trap.goal, b.trap.goal, 'same seed, same goal')
  assert.notDeepEqual(a.trap.routes, c.trap.routes, 'a different seed gives a different layout')
})

test('onEvent flows through so the proxy can report intrusions (the CLI logs these)', async t => {
  const events: TrapEvent[] = []
  const { call } = await setup(t, { onEvent: e => events.push(e) })
  await call('/.env')
  assert.ok(events.some(e => e.kind === 'bait-touched'), 'the bait touch reached onEvent')
})

test('two proxies on one shared store converge on a lockout after reload', async t => {
  const store = memoryStore() // stands in for a shared Redis across replicas
  const upstream = createServer((_q, s) => { s.writeHead(200); s.end('ok') }).listen(0, '127.0.0.1')
  await once(upstream, 'listening')
  const target = `http://127.0.0.1:${portOf(upstream)}`
  const mk = () => { const p = createProxy(target, { store, seed: 'cluster', moveDelayMs: 0 }); p.listen(0, '127.0.0.1'); return p }
  const a = mk(), b = mk()
  await Promise.all([once(a, 'listening'), once(b, 'listening'), a.trap.ready, b.trap.ready])
  t.after(() => { for (const s of [a, b, upstream]) { s.closeAllConnections?.(); s.close() } })
  const A = `http://127.0.0.1:${portOf(a)}`, B = `http://127.0.0.1:${portOf(b)}`

  // Trip a critical lockout on A by calling a decoy tool through it.
  const tool = a.trap.decoyTools()[0]
  assert.equal((await fetch(`${A}${a.trap.routes.tools}/${tool}`, post)).status, 403)
  assert.equal((await fetch(`${A}/api/x`)).status, 403, 'A has locked this client out')

  // B, already running, reads its own memory on the request path, so it has not seen A's block.
  assert.equal((await fetch(`${B}/api/x`)).status, 200, 'B still forwards — no live propagation')

  // After B reloads from the shared store, it honours the same lockout.
  await b.trap.reload()
  assert.equal((await fetch(`${B}/api/x`)).status, 403, 'B converged on the shared lockout')
})
