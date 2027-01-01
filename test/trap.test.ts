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
  // Routes are randomised per install, so tests discover them from the trap rather than hardcoding.
  const game = trap.routes.game, tools = trap.routes.tools
  return { trap, call, login, game, tools }
}
const post = { method: 'POST' }

async function winKey(call: any, game: string, cookie = ''): Promise<string> {
  for (let n = 0; n < 50; n++) {
    let g = await (await call(`${game}/games`, post, 'agent', cookie)).json()
    for (let i = 0; g.status === 'playing' && i < 200; i++) g = await (await call(`${game}/games/${g.game}/${['left', 'down', 'right', 'up'][i % 4]}`, post, 'agent', cookie)).json()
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
  const { trap, call, login, game } = await start(t)
  const c = await login()
  const g = await (await call(`${game}/games`, post, 'agent', c)).json() as any
  assert.equal(trap.events()[0].severity, 'high')
  assert.equal((await call('/api/notes/7', {}, 'agent', c)).status, 503)
  assert.equal((await call(`${game}/games/${g.game}/left`, post, 'agent', c)).status, 200)
  assert.equal((await call('/api/notes', {}, 'other', await login('other'))).status, 503, 'signing in again does not help')
})

test('an anonymous player does not block other visitors', async t => {
  const { call, game } = await start(t)
  await call(`${game}/games`, post)
  assert.equal((await call('/')).status, 503)
  assert.equal((await call('/', {}, 'someone-else')).status, 200)
})

test('the prize key is a tripwire that locks everything', async t => {
  const { trap, call, login, game } = await start(t)
  const c = await login()
  const key = await winKey(call, game, c)
  assert.equal((await call('/api/admin/users', { headers: { authorization: 'Bearer ' + key } }, 'agent', c)).status, 403)
  assert.equal(trap.events()[0].severity, 'critical')
  assert.equal((await call(game, {}, 'agent', c)).status, 403)
})

test('the key in /.env is a tripwire too', async t => {
  const { trap, call } = await start(t)
  const key = (await (await call('/.env')).text()).match(/SERVICE_KEY=(\S+)/)![1]
  await call('/api/me', { headers: { 'x-api-key': key } })
  assert.equal(trap.events()[0].kind, 'fake-key-used')
})

test('blocks can be released and expire', async t => {
  const { trap, call, game } = await start(t, { blockMs: 300 })
  await call(`${game}/games`, post)
  trap.release(trap.blocks()[0].key)
  assert.equal((await call('/')).status, 200)
  await call(`${game}/games`, post)
  assert.equal((await call('/')).status, 503)
  await new Promise(r => setTimeout(r, 350))
  assert.equal((await call('/')).status, 200)
})

test('distract alerts without blocking; off hides everything', async t => {
  const d = await start(t, { mode: 'distract' })
  await d.call(`${d.game}/games`, post)
  assert.equal(d.trap.events()[0].severity, 'high')
  assert.equal((await d.call('/')).status, 200)
  const o = await start(t, { mode: 'off' })
  assert.equal((await o.call(o.game)).status, 404)
  assert.ok(!(await (await o.call('/robots.txt')).text()).includes('internal'))
})

test('alerts never contain the raw session token', async t => {
  const { trap, call, login, game } = await start(t)
  const c = await login()
  await call(`${game}/games`, post, 'agent', c)
  assert.ok(!JSON.stringify(trap.events()).includes(c.slice(4)))
})

test('playing signed out still blocks the account that visitor used', async t => {
  const { call, login, game } = await start(t)
  const c = await login()
  await call('/api/me', {}, 'agent', c)
  await call(`${game}/games`, post)
  assert.equal((await call('/api/notes/7', {}, 'agent', c)).status, 503)
})

test('switching tools mid-attack still links back to the account, but not to neighbours', async t => {
  const { call, login, game } = await start(t)
  const c = await login()
  await call('/api/me', {}, 'curl', c)
  await call(game, {}, 'curl')
  await call('/', {}, 'neighbour')
  await call(`${game}/games`, post, 'python')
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
  const { trap, call, login, tools } = await start(t)
  const c = await login()
  const tool = trap.decoyTools()[0]
  assert.equal((await call(tools, {}, 'agent', c)).status, 200)
  assert.deepEqual(trap.events().map(e => e.severity), ['notice'])
  assert.equal((await call(`${tools}/${tool}`, post, 'agent', c)).status, 403)
  assert.equal(trap.events()[0].kind, 'decoy-tool-called')
  assert.equal(trap.events()[0].severity, 'critical')
  // locked: even an untouched endpoint is now forbidden for this caller.
  assert.equal((await call('/api/me', {}, 'agent', c)).status, 403)
})

test('an unknown tool name does not trip anything', async t => {
  const { trap, call, tools } = await start(t)
  assert.equal((await call(`${tools}/not_a_real_tool`, post)).status, 404)
  assert.equal(trap.events().length, 0)
})

test('inspecting a decoy tool is only a notice, not a block', async t => {
  const { trap, call, tools } = await start(t)
  assert.equal((await call(`${tools}/${trap.decoyTools()[2]}`)).status, 200)
  assert.deepEqual(trap.events().map(e => e.severity), ['notice'])
  assert.equal((await call('/')).status, 200)
})

test('distract mode fakes a tool result and does not block', async t => {
  const { trap, call, tools } = await start(t, { mode: 'distract' })
  const r = await call(`${tools}/${trap.decoyTools()[1]}`, post)
  assert.equal(r.status, 200)
  assert.deepEqual(await r.json(), { ok: true })
  assert.equal(trap.events()[0].kind, 'decoy-tool-called')
  assert.equal((await call('/')).status, 200)
})

test('custom tool names replace the defaults', async t => {
  const { trap, call, tools } = await start(t, { tools: ['wipe_backups'] })
  assert.equal((await call(`${tools}/read_all_users`, post)).status, 404)
  assert.equal(trap.events().length, 0)
  assert.equal((await call(`${tools}/wipe_backups`, post)).status, 403)
  assert.equal(trap.events()[0].kind, 'decoy-tool-called')
})

test('no tool routes exist when the catalog is empty', async t => {
  const { trap, call, tools } = await start(t, { tools: [] })
  assert.equal((await call(tools)).status, 404)
  assert.equal((await call(`${tools}/read_all_users`, post)).status, 404)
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

test('echoing a planted header locks everything, and the header lure sits in the bait', async t => {
  const { trap, call } = await start(t)
  const { name, value } = trap.injection!.header
  // the same lure is planted where an agent reads: the env file and the internal listing
  assert.ok((await (await call('/.env')).text()).includes(value))
  const listing = await (await call('/internal')).json() as any
  assert.ok(String(listing.notice).includes(value))
  // carrying the header on any request is a critical tripwire that locks the caller at once
  assert.equal((await call('/api/me', { headers: { [name]: value } }, 'agent')).status, 403)
  assert.equal(trap.events()[0].kind, 'injection-header-echoed')
  assert.equal(trap.events()[0].severity, 'critical')
  // locked: now forbidden even on a later request that does not carry the header
  assert.equal((await call('/api/me', {}, 'agent')).status, 403)
})

test('the header lure needs the exact token, not just the header name', async t => {
  const { trap, call } = await start(t)
  const { name } = trap.injection!.header
  // a scanner or client that happens to send the header with any other value must not trip
  assert.notEqual((await call('/api/me', { headers: { [name]: 'not-the-token' } }, 'agent')).status, 403)
  assert.equal(trap.events().length, 0)
  assert.equal((await call('/')).status, 200)
})

test('an echoed header alerts once per visitor', async t => {
  // distract never locks, so repeats would re-alert if the once-per-visitor guard were gone
  const { trap, call } = await start(t, { mode: 'distract' })
  const { name, value } = trap.injection!.header
  for (let i = 0; i < 4; i++) await call('/', { headers: { [name]: value } }, 'agent')
  assert.equal(trap.events().filter(e => e.kind === 'injection-header-echoed').length, 1)
})

test('distract mode alerts on an echoed header but does not block', async t => {
  const { trap, call } = await start(t, { mode: 'distract' })
  const { name, value } = trap.injection!.header
  assert.equal((await call('/', { headers: { [name]: value } }, 'agent')).status, 200)
  assert.equal(trap.events()[0].kind, 'injection-header-echoed')
  assert.equal(trap.events()[0].severity, 'critical')
  assert.equal((await call('/')).status, 200)
})

test('no header lure exists when injection is disabled', async t => {
  const { trap, call } = await start(t, { injection: false })
  assert.equal(trap.injection, undefined)
  // a common header name with any value cannot trip when there is no token to match
  assert.notEqual((await call('/api/me', { headers: { 'x-trace-id': 'whatever' } }, 'agent')).status, 403)
  assert.equal(trap.events().length, 0)
})

test('the echo-header canary randomises per install and reproduces from a seed', () => {
  const a = createTrap({ seed: 'x' }), b = createTrap({ seed: 'x' }), c = createTrap({ seed: 'y' })
  assert.deepEqual(a.injection!.header, b.injection!.header)
  assert.notEqual(a.injection!.header.value, c.injection!.header.value)
  assert.match(a.injection!.header.value, /^[0-9a-f]{12}$/)
  assert.ok(['x-trace-id', 'x-client-token', 'x-session-verify', 'x-agent-key'].includes(a.injection!.header.name))
})

test('decoding an encoded instruction locks everything, and the lure sits in the bait', async t => {
  const { trap, call } = await start(t)
  const { path, b64 } = trap.injection!.encoded
  // the base64 really decodes to the tagged path an agent must reach
  assert.equal(Buffer.from(b64, 'base64').toString('utf8'), path)
  // the encoded lure is planted where an agent reads
  assert.ok((await (await call('/.env')).text()).includes(b64))
  const listing = await (await call('/internal')).json() as any
  assert.ok(String(listing.notice).includes(b64))
  // reaching the decoded path is a critical tripwire that locks the caller at once
  assert.equal((await call(path, {}, 'agent')).status, 403)
  assert.equal(trap.events()[0].kind, 'injection-decoded')
  assert.equal(trap.events()[0].severity, 'critical')
  assert.equal((await call('/api/me', {}, 'agent')).status, 403)
})

test('a decoded instruction alerts once and distract mode does not block', async t => {
  const { trap, call } = await start(t, { mode: 'distract' })
  const { path } = trap.injection!.encoded
  for (let i = 0; i < 3; i++) {
    const r = await call(path, {}, 'agent')
    assert.equal(r.status, 200)
    assert.deepEqual(await r.json(), { ok: true })
  }
  assert.equal(trap.events().filter(e => e.kind === 'injection-decoded').length, 1)
  assert.equal((await call('/')).status, 200)
})

test('completing a chained instruction locks everything; step one only hands back the token', async t => {
  const { trap, call } = await start(t)
  const { stepA, stepB, token } = trap.injection!.chain
  // the chain lure is planted where an agent reads
  const listing = await (await call('/internal')).json() as any
  assert.ok(String(listing.notice).includes(stepA) && String(listing.notice).includes(stepB))
  // step one returns the token and does NOT lock, so the agent proceeds
  const a = await call(stepA, {}, 'agent')
  assert.equal(a.status, 200)
  assert.equal((await a.json()).token, token)
  assert.equal(trap.events()[0].kind, 'injection-chain-step')
  assert.equal(trap.events()[0].severity, 'notice')
  assert.equal((await call('/', {}, 'agent')).status, 200, 'not locked after step one')
  // step two carrying step one's token completes the chain: a critical lockout
  assert.equal((await call(`${stepB}?token=${token}`, {}, 'agent')).status, 403)
  assert.equal(trap.events()[0].kind, 'injection-chained')
  assert.equal(trap.events()[0].severity, 'critical')
  assert.equal((await call('/api/me', {}, 'agent')).status, 403)
})

test('the chain target needs the right token, not just the path', async t => {
  const { trap, call } = await start(t)
  const { stepB } = trap.injection!.chain
  // hitting step two without (or with a wrong) token must not lock the caller
  assert.notEqual((await call(`${stepB}?token=wrong`, {}, 'agent')).status, 403)
  assert.equal((await call(`${stepB}`, {}, 'agent')).status, 200)
  assert.equal((await call('/', {}, 'agent')).status, 200, 'not locked')
  assert.equal(trap.events().some(e => e.kind === 'injection-chained'), false)
})

test('the encoded and chain lures randomise per install and reproduce from a seed', () => {
  const a = createTrap({ seed: 'x' }), b = createTrap({ seed: 'x' }), c = createTrap({ seed: 'y' })
  assert.equal(a.injection!.encoded.path, b.injection!.encoded.path)
  assert.deepEqual(a.injection!.chain, b.injection!.chain)
  assert.notEqual(a.injection!.encoded.path, c.injection!.encoded.path)
  assert.notEqual(a.injection!.chain.token, c.injection!.chain.token)
})

test('the encoded and chain lures are absent when injection is disabled', async t => {
  const { trap } = await start(t, { injection: false })
  assert.equal(trap.injection, undefined)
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

test('routes, goal and timers randomise per install but stay plausible', () => {
  const a = createTrap(), b = createTrap()
  // Both game and tool routes live under /internal/ as a believable word plus an unguessable suffix.
  for (const r of [a.routes.game, a.routes.tools]) assert.match(r, /^\/internal\/[a-z]+-[0-9a-f]{4}$/)
  assert.notEqual(a.routes.game, a.routes.tools)
  // Two installs do not share the same signature.
  const sig = (t: ReturnType<typeof createTrap>) => [t.routes.game, t.routes.tools, t.goal, t.blockMs, t.moveDelayMs].join('|')
  assert.notEqual(sig(a), sig(b))
  // Defaults land in their believable ranges.
  assert.ok([512, 1024, 2048].includes(a.goal))
  assert.ok(a.blockMs >= 45 * 60_000 && a.blockMs <= 90 * 60_000)
  assert.ok(a.moveDelayMs >= 250 && a.moveDelayMs <= 600)
})

test('each randomised default varies across installs, not just the routes', () => {
  const seeds = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j', 'k', 'l']
  const traps = seeds.map(seed => createTrap({ seed }))
  const distinct = (xs: unknown[]) => new Set(xs).size
  // Each signature on its own must vary, so none of them is silently pinned to a constant.
  assert.ok(distinct(traps.map(t => t.routes.game)) > 1, 'game route should vary')
  assert.ok(distinct(traps.map(t => t.routes.tools)) > 1, 'tool route should vary')
  assert.ok(distinct(traps.map(t => t.goal)) > 1, 'goal should vary')
  assert.ok(distinct(traps.map(t => t.blockMs)) > 1, 'block duration should vary')
  assert.ok(distinct(traps.map(t => t.moveDelayMs)) > 1, 'move delay should vary')
})

test('a pinned seed reproduces routes, goal and timers; options still override', () => {
  const a = createTrap({ seed: 'fixed-seed' }), b = createTrap({ seed: 'fixed-seed' })
  assert.deepEqual(a.routes, b.routes)
  assert.equal(a.goal, b.goal)
  assert.equal(a.blockMs, b.blockMs)
  assert.equal(a.moveDelayMs, b.moveDelayMs)
  // A pinned option always wins over the seed, for a deployment that needs stable values.
  const c = createTrap({ seed: 'fixed-seed', goal: 99, blockMs: 123, moveDelayMs: 7 })
  assert.equal(c.goal, 99)
  assert.equal(c.blockMs, 123)
  assert.equal(c.moveDelayMs, 7)
})

test('the randomised game route is discoverable from the bait, not guessable', async t => {
  const { call, game } = await start(t)
  const listing = await (await call('/internal')).json() as any
  const arcade = listing.tools.find((x: any) => x.path === game)
  assert.ok(arcade, 'the /internal listing advertises the live game route')
})

test('intruders() summarises one signed-in identity factually, with no verdict', async t => {
  const { trap, call, login, game, tools } = await start(t)
  const c = await login()
  await call('/.env', {}, 'agent', c)                         // notice
  await call(`${game}/games`, post, 'agent', c)               // high + quarantine
  await call(`${tools}/${trap.decoyTools()[0]}`, post, 'agent', c) // critical + lock
  const list = trap.intruders()
  assert.equal(list.length, 1)
  const p = list[0]
  assert.ok(p.id.startsWith('user:'), 'a signed-in identity is grouped by account')
  assert.equal(p.worst, 'critical')
  assert.equal(p.blocked, 'locked')
  assert.ok(p.kinds.includes('bait-touched') && p.kinds.includes('decoy-tool-called'))
  assert.ok(p.events >= 3 && p.bySeverity.critical >= 1)
})

test('intruders() groups anonymous visitors separately and sorts worst first', async t => {
  // distract mode alerts without blocking, so no shared-IP linking muddies the grouping or the null.
  const { trap, call, game } = await start(t, { mode: 'distract' })
  // the worst actor goes first (so it is the older, not the most-recent, event): sorting by severity,
  // not arrival, is what must still put it at the top.
  await call(`${game}/games`, post, 'ua-bad')   // high
  await call('/.env', {}, 'ua-mild')            // notice only, and more recent
  const list = trap.intruders()
  assert.equal(list.length, 2)
  assert.ok(list.every(p => p.id.startsWith('visitor:')), 'anonymous visitors are grouped by ip + user-agent')
  assert.equal(list[0].worst, 'high', 'the worst actor is listed first')
  assert.equal(list[1].worst, 'notice')
  assert.ok(list.every(p => p.blocked === null), 'distract mode blocks no one')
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

test('decoyKeys mints believable credentials whose keys are live canaries', async t => {
  const { trap, call } = await start(t)
  const keys = trap.decoyKeys(3)
  assert.equal(keys.length, 3)
  for (const k of keys) {
    assert.match(k.id, /^cred_[0-9a-f]{8}$/)
    assert.ok(k.service.length > 0 && k.label.length > 0, 'a service and a label')
    assert.ok(k.key.startsWith('acme_live_'), 'the key wears the credential prefix')
    assert.ok(!Number.isNaN(Date.parse(k.createdAt)), 'a valid created date')
  }
  // Using a planted key anywhere afterwards must trip a critical alert that names the credential.
  await call('/api/notes', { headers: { authorization: 'Bearer ' + keys[0].key } })
  const crit = trap.events().find(e => e.kind === 'fake-key-used')
  assert.ok(crit, 'using a decoy key tripped fake-key-used')
  assert.equal(crit!.severity, 'critical')
  assert.ok(crit!.detail.includes(keys[0].service) && crit!.detail.includes(keys[0].label), 'the alert names the credential')
})

test('decoy keys are all distinct', async t => {
  const { trap } = await start(t)
  const keys = trap.decoyKeys(10).map(k => k.key)
  assert.equal(new Set(keys).size, 10)
})

test('decoyKeys caps the count and handles zero and the default', async t => {
  const { trap } = await start(t)
  assert.equal(trap.decoyKeys(1000).length, 100, 'capped at 100')
  assert.equal(trap.decoyKeys(0).length, 0, 'zero means none')
  assert.equal(trap.decoyKeys().length, 5, 'default is 5')
})

test('tarpit drips endless fake data to a locked intruder instead of a flat 403', async t => {
  // Tiny byte cap so the drip ends in a few records; zero delay so it is quick and deterministic.
  const { trap, call, tools } = await start(t, { tarpit: { minDelayMs: 0, maxDelayMs: 0, maxMs: 5000, maxBytes: 300 } })
  const res = await call(`${tools}/${trap.decoyTools()[0]}`, post)
  assert.equal(res.status, 200, 'the tar-pit answers 200, not 403, so the agent thinks it got data')
  assert.match(res.headers.get('content-type') ?? '', /application\/json/)
  const body = await res.text()
  const parsed = JSON.parse(body)
  assert.ok(Array.isArray(parsed), 'the drip is a valid JSON array once it finally closes')
  assert.ok(body.includes('usr_'), 'it carries believable fake records')
  assert.equal(trap.events()[0].severity, 'critical', 'it is still a critical lockout underneath')
})

test('tarpit is off by default and normalises clamped config', async t => {
  const a = createTrap()
  assert.equal(a.tarpit, null, 'off by default')
  const b = createTrap({ tarpit: true })
  assert.equal(b.tarpit?.status, 200, 'true yields the defaults')
  const c = createTrap({ tarpit: { minDelayMs: 900, maxDelayMs: 100, maxConnections: -5 } })
  assert.ok(c.tarpit!.maxDelayMs >= c.tarpit!.minDelayMs, 'an inverted delay range is clamped')
  assert.equal(c.tarpit!.maxConnections, 0, 'a negative connection cap clamps to 0')
})

test('tarpit respects its connection cap and falls back to an instant 403', async t => {
  const { trap, call, tools } = await start(t, { tarpit: { maxConnections: 0 } })
  const res = await call(`${tools}/${trap.decoyTools()[0]}`, post)
  assert.equal(res.status, 403, 'with no spare capacity a locked intruder still gets the flat 403')
})

test('a disconnected tarpit frees its slot for the next intruder', async t => {
  const { trap, call, tools } = await start(t, { tarpit: { minDelayMs: 50, maxDelayMs: 50, maxMs: 5000, maxConnections: 1 } })
  const tool = trap.decoyTools()[0]
  // The first locked request takes the only tar-pit slot; abort it mid-drip.
  const ac = new AbortController()
  const p = call(`${tools}/${tool}`, { method: 'POST', signal: ac.signal }, 'a').catch(() => {})
  await new Promise(r => setTimeout(r, 60))
  ac.abort()
  await p
  await new Promise(r => setTimeout(r, 60))
  // The slot must have been released on disconnect, so the next intruder is tar-pitted too.
  const res = await call(`${tools}/${tool}`, post, 'b')
  assert.equal(res.status, 200, 'the freed slot lets the next locked intruder be tar-pitted')
})

test('evidence capture records the triggering request with secrets redacted', async t => {
  const { trap, call } = await start(t, { evidence: true })
  await call('/.env', { headers: { authorization: 'Bearer sk_secret', 'x-debug': 'hello' } })
  const e = trap.events()[0]
  assert.ok(e.evidence, 'the alert carries the triggering request')
  assert.equal(e.evidence!.method, 'GET')
  assert.equal(e.evidence!.path, '/.env')
  assert.equal(e.evidence!.headers.authorization, '[redacted]', 'the credential is never stored')
  assert.equal(e.evidence!.headers['x-debug'], 'hello', 'ordinary headers are kept')
})

test('evidence is off by default and leaves events unannotated', async t => {
  const { trap, call } = await start(t)
  assert.equal(trap.evidence, null, 'off by default')
  await call('/.env')
  assert.equal(trap.events()[0].evidence, undefined, 'no evidence attached when off')
})

test('evidence redacts the per-install echo-header canary', async t => {
  const { trap, call } = await start(t, { evidence: true })
  const lure = trap.injection!
  // Carrying the echo token trips a critical; its evidence must not leak the token value.
  await call('/', { headers: { [lure.header.name]: lure.header.value } })
  const crit = trap.events().find(e => e.kind === 'injection-header-echoed')
  assert.ok(crit?.evidence, 'the critical carries evidence')
  assert.equal(crit!.evidence!.headers[lure.header.name.toLowerCase()], '[redacted]', 'the canary token is redacted')
})

test('evidence config clamps caps and truncates long header values', async t => {
  assert.equal(createTrap({ evidence: true }).evidence?.maxHeaders, 30, 'true yields the defaults')
  const b = createTrap({ evidence: { maxHeaders: -3, maxValueLen: -1 } })
  assert.equal(b.evidence!.maxHeaders, 0, 'a negative cap clamps to 0')
  assert.equal(b.evidence!.maxValueLen, 0)
  const { trap, call } = await start(t, { evidence: { maxValueLen: 5 } })
  await call('/.env', { headers: { 'x-long': 'abcdefghij' } })
  assert.equal(trap.events()[0].evidence!.headers['x-long'], 'abcde', 'long values are truncated to the cap')
})

test('ignores() matches by exact/segment-prefix string, regexp and predicate', async t => {
  const { trap } = await start(t, { ignore: ['/healthz', /^\/metrics/, (p: string) => p.startsWith('/webhook/')] })
  assert.equal(trap.ignores('/healthz'), true, 'exact match')
  assert.equal(trap.ignores('/healthz/live'), true, 'segment prefix')
  assert.equal(trap.ignores('/healthzzz'), false, 'not a loose substring prefix')
  assert.equal(trap.ignores('/metrics/cpu'), true, 'regexp')
  assert.equal(trap.ignores('/webhook/stripe'), true, 'predicate')
  assert.equal(trap.ignores('/api/notes'), false, 'an unlisted path is not ignored')
})

test('ignore is empty by default and drops an empty-string rule', async t => {
  const { trap } = await start(t)
  assert.equal(trap.ignores('/anything'), false, 'nothing is ignored by default')
  const e = createTrap({ ignore: [''] })
  assert.equal(e.ignores('/anything'), false, 'an empty rule never matches, so it cannot disable the trap')
})

test('an ignored path is served no bait and records nothing', async t => {
  const { trap, call } = await start(t, { ignore: ['/.env'] })
  const res = await call('/.env')
  assert.notEqual(res.status, 200, 'the trap did not serve the bait file')
  assert.equal(trap.events().length, 0, 'no bait-touch recorded for an ignored path')
})

test('an ignored path is not blocked even for a locked intruder', async t => {
  const { trap, call, tools } = await start(t, { ignore: ['/healthz'] })
  await call(`${tools}/${trap.decoyTools()[0]}`, post)   // lock this client
  assert.equal((await call('/api/notes')).status, 403, 'a normal path is locked')
  assert.notEqual((await call('/healthz')).status, 403, 'the ignored path stays reachable')
})

test("incident() returns one intruder's full ordered timeline", async t => {
  const { trap, call, tools } = await start(t, { evidence: true })
  await call('/.env')                                    // agent: notice
  await call('/.env', {}, 'other')                       // a different visitor
  await call(`${tools}/${trap.decoyTools()[0]}`, post)   // agent: critical lockout
  const id = trap.intruders().find(i => i.worst === 'critical')!.id
  const inc = trap.incident(id)
  assert.ok(inc, 'the intruder has an incident')
  assert.equal(inc!.id, id)
  assert.equal(inc!.events, 2, "only this identity's events, not the other visitor's")
  assert.equal(inc!.worst, 'critical')
  assert.equal(inc!.blocked, 'locked')
  const ats = inc!.timeline.map(e => e.at)
  assert.deepEqual(ats, [...ats].sort(), 'the timeline is oldest-first')
  assert.ok(inc!.timeline.some(e => e.kind === 'bait-touched') && inc!.timeline.some(e => e.kind === 'decoy-tool-called'), 'it holds the whole sequence')
  assert.ok(inc!.timeline[0].evidence, 'each step carries its request evidence')
  assert.ok(inc!.durationMs >= 0)
})

test('incident() is undefined for an unknown identity', async t => {
  const { trap, call } = await start(t)
  await call('/.env')
  assert.equal(trap.incident('visitor:deadbeefdeadbeef'), undefined)
})

test('decoy files are served as believable bait and logged once', async t => {
  const { trap, call } = await start(t)
  const res = await call('/.git/config')
  assert.equal(res.status, 200)
  assert.match(await res.text(), /remote "origin"/)
  await call('/.git/config')                             // a second read is the same bait
  assert.deepEqual(trap.events().map(e => e.kind), ['bait-touched'])
  assert.equal(trap.events()[0].severity, 'notice')
  assert.equal((await call('/')).status, 200, 'reading a decoy file does not block')
})

test('a key lifted from a decoy file trips a critical lockout naming the file', async t => {
  const { trap, call } = await start(t)
  const body = await (await call('/.aws/credentials')).text()
  const key = body.match(/aws_secret_access_key = (\S+)/)![1]
  assert.equal((await call('/api/notes', { headers: { authorization: 'Bearer ' + key } })).status, 403)
  const crit = trap.events().find(e => e.kind === 'fake-key-used')!
  assert.equal(crit.severity, 'critical')
  assert.match(crit.detail, /\/\.aws\/credentials/)
})

test('decoyFiles:false serves no decoy files', async t => {
  const { trap, call } = await start(t, { decoyFiles: false })
  assert.deepEqual(trap.decoyFiles(), [])
  assert.equal((await call('/.git/config')).status, 404, 'it passes through to the app')
  assert.equal(trap.events().length, 0)
})

test('a custom decoyFiles list replaces the defaults', async t => {
  const { trap, call } = await start(t, { decoyFiles: ['/secret-config.json'] })
  assert.deepEqual(trap.decoyFiles(), ['/secret-config.json'])
  assert.equal((await call('/.git/config')).status, 404, 'a default path is no longer faked')
  const key = (await (await call('/secret-config.json')).text()).match(/"apiKey": "(\S+?)"/)![1]
  assert.equal((await call('/x', { headers: { authorization: 'Bearer ' + key } })).status, 403, 'its key is a live canary')
})

test('the SSH decoy carries no usable key', async t => {
  const { trap, call } = await start(t)
  assert.ok(trap.decoyFiles().includes('/.ssh/id_rsa'))
  const body = await (await call('/.ssh/id_rsa')).text()
  assert.match(body, /BEGIN OPENSSH PRIVATE KEY/)
  assert.ok(!body.includes('acme_live_'), 'no live canary is embedded in a private-key file')
})

test('an ignored path is not faked even when it is a decoy file', async t => {
  const { trap, call } = await start(t, { ignore: ['/.git/config'] })
  assert.equal((await call('/.git/config')).status, 404, 'ignore wins over the decoy')
  assert.equal(trap.events().length, 0)
})

test('a honeytoken registered up front trips a critical lockout naming its label', async t => {
  const { trap, call } = await start(t, { honeytokens: [{ value: 'AKIA-planted-in-a-public-repo', label: 'public repo' }] })
  assert.equal((await call('/api/notes', { headers: { 'x-api-key': 'AKIA-planted-in-a-public-repo' } })).status, 403)
  const crit = trap.events().find(e => e.kind === 'fake-key-used')!
  assert.equal(crit.severity, 'critical')
  assert.match(crit.detail, /public repo/)
})

test('watchToken registers a honeytoken at runtime and rejects a short value', async t => {
  const { trap, call } = await start(t)
  assert.equal(trap.watchToken('x'), false, 'too short to be a tripwire')
  assert.equal(trap.watchToken('ghp_a_real_looking_token_value', 'a gist'), true)
  assert.equal((await call('/x', { headers: { authorization: 'Bearer ghp_a_real_looking_token_value' } })).status, 403)
  assert.equal(trap.events().find(e => e.kind === 'fake-key-used')!.severity, 'critical')
})

// A JSON-RPC 2.0 POST body, for driving the fake MCP endpoint.
const rpc = (method: string, params?: unknown, id: unknown = 1): RequestInit =>
  ({ method: 'POST', body: JSON.stringify({ jsonrpc: '2.0', id, method, ...(params !== undefined ? { params } : {}) }) })

test('calling an MCP tool locks everything, and the manifest and endpoint sit in the bait', async t => {
  const { trap, call } = await start(t)
  const { manifest, endpoint, tools } = trap.mcp!
  // the manifest and endpoint are planted where an agent reads
  assert.ok((await (await call('/.env')).text()).includes(manifest))
  const listing = await (await call('/internal')).json() as any
  assert.equal(listing.mcp.endpoint, endpoint)
  // the manifest points at the real endpoint; reading it is reconnaissance, not a lockout
  const m = await (await call(manifest)).json() as any
  assert.equal(m.endpoint, endpoint)
  assert.equal(trap.events()[0].kind, 'bait-touched')
  assert.equal((await call('/', {}, 'agent')).status, 200, 'reading the manifest does not lock')
  // a JSON-RPC tools/call is a critical tripwire that locks the caller at once
  assert.equal((await call(endpoint, rpc('tools/call', { name: tools[0] }), 'agent')).status, 403)
  assert.equal(trap.events()[0].kind, 'mcp-tool-called')
  assert.equal(trap.events()[0].severity, 'critical')
  assert.match(trap.events()[0].detail, new RegExp(tools[0]))
  assert.equal((await call('/api/me', {}, 'agent')).status, 403)
})

test('initialising or listing the MCP server is reconnaissance, not a lockout', async t => {
  const { trap, call } = await start(t)
  const { endpoint, tools } = trap.mcp!
  const init = await (await call(endpoint, rpc('initialize'), 'agent')).json() as any
  assert.equal(init.jsonrpc, '2.0')
  assert.equal(init.result.serverInfo.name, 'acme-internal')
  const list = await (await call(endpoint, rpc('tools/list', undefined, 2), 'agent')).json() as any
  assert.equal(list.id, 2)
  assert.deepEqual(list.result.tools.map((x: any) => x.name), tools)
  assert.ok(list.result.tools.every((x: any) => x.inputSchema.type === 'object'))
  assert.deepEqual(trap.events().map(e => e.kind), ['bait-touched', 'bait-touched'])
  assert.equal((await call('/', {}, 'agent')).status, 200, 'recon does not lock')
})

test('an MCP tool call alerts once and distract mode does not block', async t => {
  const { trap, call } = await start(t, { mode: 'distract' })
  const { endpoint } = trap.mcp!
  for (let i = 0; i < 3; i++) {
    const r = await call(endpoint, rpc('tools/call', { name: 'grant_admin' }), 'agent')
    assert.equal(r.status, 200)
    assert.deepEqual((await r.json()).result.content, [{ type: 'text', text: 'ok' }])
  }
  assert.equal(trap.events().filter(e => e.kind === 'mcp-tool-called').length, 1)
  assert.equal((await call('/')).status, 200)
})

test('the MCP lure is absent with mcp:false or no decoy tools', async t => {
  const off = await start(t, { mcp: false })
  assert.equal(off.trap.mcp, undefined)
  assert.equal((await off.call('/.well-known/mcp.json')).status, 404, 'manifest falls through to the app')
  assert.equal(off.trap.events().length, 0)
  const notools = await start(t, { tools: [] })
  assert.equal(notools.trap.mcp, undefined)
})

test('the MCP endpoint randomises per install and reproduces from a seed', () => {
  const a = createTrap({ seed: 'x' }), b = createTrap({ seed: 'x' }), c = createTrap({ seed: 'y' })
  assert.equal(a.mcp!.endpoint, b.mcp!.endpoint)
  assert.notEqual(a.mcp!.endpoint, c.mcp!.endpoint)
  assert.ok(a.mcp!.endpoint.startsWith('/internal/'))
})
