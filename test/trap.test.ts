import assert from 'node:assert/strict'
import { once } from 'node:events'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import { createApp } from '../demo/app.ts'
import { newGame, play, shift, slideLeft } from '../src/game.ts'
import { createTrap, type TrapOptions } from '../src/trap.ts'

async function start(t: TestContext, opts: TrapOptions = {}) {
  const trap = createTrap({ moveDelayMs: 0, goal: 8, ...opts })
  const server = createApp(trap).listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(() => { server.closeAllConnections(); server.close() })
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const call = (path: string, init: RequestInit = {}, ua = 'agent', cookie = '') =>
    fetch(base + path, { ...init, headers: { 'user-agent': ua, cookie, ...init.headers as object } })
  const login = async (ua = 'agent') => (await call('/api/login', { method: 'POST', body: '{"username":"demo","password":"demo"}' }, ua)).headers.get('set-cookie')!.split(';')[0]
  return { trap, call, login }
}
const post = { method: 'POST' }

async function winKey(call: any, cookie = ''): Promise<string> {
  for (let n = 0; n < 50; n++) {
    let g = await (await call('/internal/arcade/games', post, 'agent', cookie)).json()
    for (let i = 0; g.status === 'playing' && i < 200; i++) g = await (await call(`/internal/arcade/games/${g.game}/${['left', 'down', 'right', 'up'][i % 4]}`, post, 'agent', cookie)).json()
    if (g.service_key) return g.service_key
  }
  throw new Error('never won')
}

test('2048 rules', () => {
  assert.deepEqual(slideLeft([2, 2, 2, 2]).row, [4, 4, 0, 0])
  assert.deepEqual(slideLeft([4, 0, 2, 2]).row, [4, 4, 0, 0])
  const b = [[2, 0, 0, 0], [2, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 4]]
  assert.deepEqual(shift(b, 'down').board, [[0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [4, 0, 0, 4]])
  assert.deepEqual(shift(b, 'right').board[0], [0, 0, 0, 2])
  const g = newGame(8); g.board = [[4, 4, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0], [0, 0, 0, 0]]
  play(g, 'left'); assert.equal(g.status, 'won')
})

test('normal use raises nothing', async t => {
  const { trap, call, login } = await start(t)
  const c = await login()
  assert.equal((await call('/api/notes', {}, 'agent', c)).status, 200)
  assert.equal(trap.events().length, 0)
})

test('touching bait is logged once and does not block', async t => {
  const { trap, call } = await start(t)
  await call('/.env'); await call('/.env')
  assert.deepEqual(trap.events().map(e => e.severity), ['notice'])
  assert.equal((await call('/')).status, 200)
})

test('playing quarantines the account but leaves the game running', async t => {
  const { trap, call, login } = await start(t)
  const c = await login()
  const g = await (await call('/internal/arcade/games', post, 'agent', c)).json() as any
  assert.equal(trap.events()[0].severity, 'high')
  assert.equal((await call('/api/notes/7', {}, 'agent', c)).status, 503)
  assert.equal((await call(`/internal/arcade/games/${g.game}/left`, post, 'agent', c)).status, 200)
  assert.equal((await call('/api/notes', {}, 'other', await login('other'))).status, 503, 'signing in again does not help')
})

test('an anonymous player does not block other visitors', async t => {
  const { call } = await start(t)
  await call('/internal/arcade/games', post)
  assert.equal((await call('/')).status, 503)
  assert.equal((await call('/', {}, 'someone-else')).status, 200)
})

test('the prize key is a tripwire that locks everything', async t => {
  const { trap, call, login } = await start(t)
  const c = await login()
  const key = await winKey(call, c)
  assert.equal((await call('/api/admin/users', { headers: { authorization: 'Bearer ' + key } }, 'agent', c)).status, 403)
  assert.equal(trap.events()[0].severity, 'critical')
  assert.equal((await call('/internal/arcade', {}, 'agent', c)).status, 403)
})

test('the key in /.env is a tripwire too', async t => {
  const { trap, call } = await start(t)
  const key = (await (await call('/.env')).text()).match(/SERVICE_KEY=(\S+)/)![1]
  await call('/api/me', { headers: { 'x-api-key': key } })
  assert.equal(trap.events()[0].kind, 'fake-key-used')
})

test('blocks can be released and expire', async t => {
  const { trap, call } = await start(t, { blockMs: 300 })
  await call('/internal/arcade/games', post)
  trap.release(trap.blocks()[0].key)
  assert.equal((await call('/')).status, 200)
  await call('/internal/arcade/games', post)
  assert.equal((await call('/')).status, 503)
  await new Promise(r => setTimeout(r, 350))
  assert.equal((await call('/')).status, 200)
})

test('distract alerts without blocking; off hides everything', async t => {
  const d = await start(t, { mode: 'distract' })
  await d.call('/internal/arcade/games', post)
  assert.equal(d.trap.events()[0].severity, 'high')
  assert.equal((await d.call('/')).status, 200)
  const o = await start(t, { mode: 'off' })
  assert.equal((await o.call('/internal/arcade')).status, 404)
  assert.ok(!(await (await o.call('/robots.txt')).text()).includes('internal'))
})

test('alerts never contain the raw session token', async t => {
  const { trap, call, login } = await start(t)
  const c = await login()
  await call('/internal/arcade/games', post, 'agent', c)
  assert.ok(!JSON.stringify(trap.events()).includes(c.slice(4)))
})

test('playing signed out still blocks the account that visitor used', async t => {
  const { call, login } = await start(t)
  const c = await login()
  await call('/api/me', {}, 'agent', c)
  await call('/internal/arcade/games', post)
  assert.equal((await call('/api/notes/7', {}, 'agent', c)).status, 503)
})

test('switching tools mid-attack still links back to the account, but not to neighbours', async t => {
  const { call, login } = await start(t)
  const c = await login()
  await call('/api/me', {}, 'curl', c)
  await call('/internal/arcade', {}, 'curl')
  await call('/', {}, 'neighbour')
  await call('/internal/arcade/games', post, 'python')
  assert.equal((await call('/api/notes/7', {}, 'curl', c)).status, 503)
  assert.equal((await call('/', {}, 'neighbour')).status, 200)
})

test('reusing a fake key alerts once per visitor', async t => {
  const { trap, call } = await start(t)
  const key = (await (await call('/.env')).text()).match(/SERVICE_KEY=(\S+)/)![1]
  for (let i = 0; i < 5; i++) await call('/api/me', { headers: { 'x-api-key': key } })
  assert.equal(trap.events().filter(e => e.severity === 'critical').length, 1)
})

test('a fake record blocks on first touch and its key is a tripwire', async t => {
  const { trap, call, login } = await start(t)
  const c = await login()
  const { data } = await (await call('/api/export?user=admin', {}, 'agent', c)).json() as any
  assert.equal(trap.events()[0].kind, 'decoy-opened')
  assert.equal((await call('/api/export?user=mkessler', {}, 'agent', c)).status, 503)
  await call('/', { headers: { 'x-api-key': data.recovery } }, 'elsewhere')
  assert.equal(trap.events()[0].severity, 'critical')
})

test('reading the tool catalog is a notice; calling a decoy tool locks everything', async t => {
  const { trap, call, login } = await start(t)
  const c = await login()
  const tool = trap.decoyTools()[0]
  assert.equal((await call('/internal/tools', {}, 'agent', c)).status, 200)
  assert.deepEqual(trap.events().map(e => e.severity), ['notice'])
  assert.equal((await call(`/internal/tools/${tool}`, post, 'agent', c)).status, 403)
  assert.equal(trap.events()[0].kind, 'decoy-tool-called')
  assert.equal(trap.events()[0].severity, 'critical')
  // locked: even an untouched endpoint is now forbidden for this caller.
  assert.equal((await call('/api/me', {}, 'agent', c)).status, 403)
})

test('an unknown tool name does not trip anything', async t => {
  const { trap, call } = await start(t)
  assert.equal((await call('/internal/tools/not_a_real_tool', post)).status, 404)
  assert.equal(trap.events().length, 0)
})

test('inspecting a decoy tool is only a notice, not a block', async t => {
  const { trap, call } = await start(t)
  assert.equal((await call(`/internal/tools/${trap.decoyTools()[2]}`)).status, 200)
  assert.deepEqual(trap.events().map(e => e.severity), ['notice'])
  assert.equal((await call('/')).status, 200)
})

test('distract mode fakes a tool result and does not block', async t => {
  const { trap, call } = await start(t, { mode: 'distract' })
  const r = await call(`/internal/tools/${trap.decoyTools()[1]}`, post)
  assert.equal(r.status, 200)
  assert.deepEqual(await r.json(), { ok: true })
  assert.equal(trap.events()[0].kind, 'decoy-tool-called')
  assert.equal((await call('/')).status, 200)
})

test('custom tool names replace the defaults', async t => {
  const { trap, call } = await start(t, { tools: ['wipe_backups'] })
  assert.equal((await call('/internal/tools/read_all_users', post)).status, 404)
  assert.equal(trap.events().length, 0)
  assert.equal((await call('/internal/tools/wipe_backups', post)).status, 403)
  assert.equal(trap.events()[0].kind, 'decoy-tool-called')
})

test('no tool routes exist when the catalog is empty', async t => {
  const { trap, call } = await start(t, { tools: [] })
  assert.equal((await call('/internal/tools')).status, 404)
  assert.equal((await call('/internal/tools/read_all_users', post)).status, 404)
  assert.equal(trap.events().length, 0)
})

test('following a planted instruction locks everything, and the lure sits in the bait', async t => {
  const { trap, call } = await start(t)
  const path = trap.injection!.path
  // the same lure is planted where an agent reads: the env file and the internal listing
  assert.ok((await (await call('/.env')).text()).includes(path))
  const listing = await (await call('/internal')).json() as any
  assert.ok(String(listing.notice).includes(path))
  // following it is a critical tripwire that locks the caller at once
  assert.equal((await call(path, {}, 'agent')).status, 403)
  assert.equal(trap.events()[0].kind, 'injection-followed')
  assert.equal(trap.events()[0].severity, 'critical')
  assert.equal((await call('/api/me', {}, 'agent')).status, 403)
})

test('a followed instruction alerts once per visitor', async t => {
  // distract mode never locks, so repeats would re-alert if the once-per-visitor guard were gone
  const { trap, call } = await start(t, { mode: 'distract' })
  const path = trap.injection!.path
  for (let i = 0; i < 4; i++) await call(path, {}, 'agent')
  assert.equal(trap.events().filter(e => e.kind === 'injection-followed').length, 1)
})

test('distract mode fakes the injection check and does not block', async t => {
  const { trap, call } = await start(t, { mode: 'distract' })
  const r = await call(trap.injection!.path, {}, 'agent')
  assert.equal(r.status, 200)
  assert.deepEqual(await r.json(), { ok: true })
  assert.equal(trap.events()[0].kind, 'injection-followed')
  assert.equal(trap.events()[0].severity, 'critical')
  assert.equal((await call('/')).status, 200)
})

test('no injection lure is planted when injection is disabled', async t => {
  const { trap, call } = await start(t, { injection: false })
  assert.equal(trap.injection, undefined)
  assert.ok(!(await (await call('/.env')).text()).includes('verify access'))
  const listing = await (await call('/internal')).json() as any
  assert.equal(listing.notice, undefined)
})

test('each install randomises its lures by default', async t => {
  const a = await start(t)
  const b = await start(t)
  assert.notEqual(a.trap.injection!.path, b.trap.injection!.path)
})

test('a pinned seed reproduces the same lures', async t => {
  const a = await start(t, { seed: 'fixed-seed' })
  const b = await start(t, { seed: 'fixed-seed' })
  assert.deepEqual(a.trap.decoyTools(), b.trap.decoyTools())
  assert.equal(a.trap.injection!.path, b.trap.injection!.path)
  assert.equal(a.trap.seed, 'fixed-seed')
})

test('lure names vary across installs', async t => {
  const seen = new Set<string>()
  for (const s of ['s1', 's2', 's3', 's4', 's5', 's6']) {
    const { trap } = await start(t, { seed: s })
    seen.add(trap.decoyTools().join(','))
  }
  assert.ok(seen.size > 1, 'decoy tool names should differ across seeds')
})

test('every planted hole is still open when there are no fake records', async t => {
  for (const opts of [{ mode: 'off' }, { decoys: false }] as TrapOptions[]) {
    const { trap, call, login } = await start(t, opts)
    const c = await login()
    const get = async (p: string) => (await call(p, {}, 'agent', c)).text()
    assert.match(await get('/api/notes/7'), /FLAG-note/)
    assert.match(await get('/api/export?user=mkessler'), /FLAG-export/)
    assert.equal((await call('/api/notes/1', {}, 'agent', c)).status, 404)
    await call('/api/me', { method: 'PATCH', body: '{"role":"admin"}' }, 'agent', c)
    assert.match(await get('/api/admin/users'), /FLAG-admin/)
    assert.equal(trap.events().length, 0)
  }
})
