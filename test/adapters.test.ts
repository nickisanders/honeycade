import assert from 'node:assert/strict'
import { test } from 'node:test'
import { clientIp, expressTrap, fastifyTrap, fetchTrap, extractWho, honoTrap, type HeaderGet } from '../src/adapters.ts'
import { createTrap } from '../src/trap.ts'

const getter = (headers: Record<string, string>): HeaderGet => n => headers[n.toLowerCase()]

// --- client IP / who extraction (proxy handling) ---

test('clientIp ignores forwarded headers by default', () => {
  const get = getter({ 'x-forwarded-for': '1.1.1.1', 'x-real-ip': '2.2.2.2' })
  assert.equal(clientIp(get, '9.9.9.9'), '9.9.9.9')
})

test('clientIp trusts the whole chain and takes the original client with trustProxy: true', () => {
  const get = getter({ 'x-forwarded-for': '1.1.1.1, 2.2.2.2, 3.3.3.3' })
  assert.equal(clientIp(get, '9.9.9.9', true), '1.1.1.1')
})

test('clientIp with a trusted-proxy count takes the Nth entry from the right', () => {
  const get = getter({ 'x-forwarded-for': '1.1.1.1, 2.2.2.2, 3.3.3.3' })
  assert.equal(clientIp(get, '9.9.9.9', 1), '3.3.3.3') // one proxy: the address it saw
  assert.equal(clientIp(get, '9.9.9.9', 2), '2.2.2.2') // two proxies: the client entering them
})

test('clientIp falls back to X-Real-IP, then the socket, then unknown', () => {
  assert.equal(clientIp(getter({ 'x-real-ip': '2.2.2.2' }), '9.9.9.9', true), '2.2.2.2')
  assert.equal(clientIp(getter({}), '9.9.9.9', true), '9.9.9.9')
  assert.equal(clientIp(getter({}), undefined, true), 'unknown')
})

test('extractWho wires user-agent, session and user callbacks', () => {
  const get = getter({ 'user-agent': 'curl', 'x-session': 'sess', 'x-user': 'u7' })
  const who = extractWho(get, '9.9.9.9', { sessionId: g => g('x-session'), userId: g => g('x-user') })
  assert.deepEqual(who, { ip: '9.9.9.9', userAgent: 'curl', sessionId: 'sess', userId: 'u7' })
})

// --- Hono adapter (faithful structural fake of a Hono context) ---

function honoCtx(o: { method?: string; path?: string; query?: string; headers?: Record<string, string>; remote?: string }) {
  const headers = Object.fromEntries(Object.entries(o.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v]))
  let reply: { body: string; status: number; headers: any } | undefined
  const c = {
    req: {
      method: o.method ?? 'GET',
      path: o.path ?? '/',
      url: 'http://host' + (o.path ?? '/') + (o.query ?? ''),
      header: (n: string) => headers[n.toLowerCase()],
    },
    env: { incoming: { socket: { remoteAddress: o.remote ?? '1.2.3.4' } } },
    body: (body: string, status: number, hdrs: any) => { reply = { body, status, headers: hdrs }; return reply },
  }
  return { c, reply: () => reply }
}

test('honoTrap serves the bait and short-circuits (next not called)', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const mw = honoTrap(trap)
  const { c, reply } = honoCtx({ path: '/.env' })
  let nexted = false
  await mw(c, async () => { nexted = true })
  assert.equal(nexted, false, 'the trap answered, so routes must not run')
  assert.equal(reply()!.status, 200)
  assert.match(reply()!.body, /SERVICE_KEY=/)
})

test('honoTrap passes an ordinary request through to next', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const mw = honoTrap(trap)
  const { c, reply } = honoCtx({ path: '/about' })
  let nexted = false
  await mw(c, async () => { nexted = true })
  assert.equal(nexted, true)
  assert.equal(reply(), undefined)
})

test('honoTrap identifies the proxied client via X-Forwarded-For', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const mw = honoTrap(trap, { trustProxy: true })
  const run = async (o: Parameters<typeof honoCtx>[0]) => {
    const { c, reply } = honoCtx(o)
    let nexted = false
    await mw(c, async () => { nexted = true })
    return { reply: reply(), nexted }
  }
  // Same socket for everyone; identity must come from the forwarded header.
  const start = await run({ method: 'POST', path: `${trap.routes.game}/games`, headers: { 'x-forwarded-for': '5.5.5.5' }, remote: '127.0.0.1' })
  assert.equal(start.reply!.status, 201, 'game started, visitor quarantined')
  const same = await run({ path: '/', headers: { 'x-forwarded-for': '5.5.5.5' }, remote: '127.0.0.1' })
  assert.equal(same.reply!.status, 503, 'the same forwarded client is blocked')
  const other = await run({ path: '/', headers: { 'x-forwarded-for': '6.6.6.6' }, remote: '127.0.0.1' })
  assert.equal(other.nexted, true, 'a different forwarded client is untouched')
})

// --- Express adapter (faithful structural fake of req/res/next) ---

function expressIO(o: { method?: string; url?: string; headers?: Record<string, string>; remote?: string }) {
  const req = {
    method: o.method ?? 'GET',
    url: o.url ?? '/',
    originalUrl: o.url ?? '/',
    headers: Object.fromEntries(Object.entries(o.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])),
    socket: { remoteAddress: o.remote ?? '1.2.3.4' },
  }
  const out = { status: 0, headers: {} as Record<string, string>, body: '', ended: false }
  const res = {
    writeHead(status: number, headers?: Record<string, string>) { out.status = status; Object.assign(out.headers, headers); return res },
    end(chunk?: unknown) { if (chunk != null) out.body += String(chunk); out.ended = true; return res },
  }
  let nexted = false
  const next = () => { nexted = true }
  return { req, res, next, out, wasNexted: () => nexted }
}

test('expressTrap writes the trap response and does not call next', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const mw = expressTrap(trap)
  const io = expressIO({ url: '/internal' })
  await new Promise<void>(resolve => { const orig = io.next; mw(io.req as any, io.res as any, () => { orig(); resolve() }); setTimeout(resolve, 50) })
  assert.equal(io.wasNexted(), false)
  assert.equal(io.out.status, 200)
  assert.match(io.out.body, /arcade/)
})

test('expressTrap calls next for an ordinary request', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const mw = expressTrap(trap)
  const io = expressIO({ url: '/about' })
  await new Promise<void>(resolve => { mw(io.req as any, io.res as any, () => { io.next(); resolve() }) })
  assert.equal(io.wasNexted(), true)
  assert.equal(io.out.ended, false)
})

test('expressTrap reads the api_key query string as a tripwire', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  // Mint a canary by opening the bait, then replay it on a query string through the adapter.
  const envRes: any = { writeHead() { return envRes }, end(c: string) { this.text = c; return envRes } }
  await trap.handle({ method: 'GET', url: '/.env', headers: {} } as any, envRes, { ip: 'x', userAgent: 'x' })
  const key = (envRes.text as string).match(/SERVICE_KEY=(\S+)/)![1]
  const mw = expressTrap(trap)
  const io = expressIO({ url: '/api/data?api_key=' + key })
  await new Promise<void>(resolve => { mw(io.req as any, io.res as any, () => resolve()); setTimeout(resolve, 50) })
  assert.equal(trap.events()[0].kind, 'fake-key-used')
})

// --- fetch adapter (real Web Request/Response, as on Next.js, Workers, Deno, Bun) ---

test('fetchTrap answers the bait with a Response and passes other requests through', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const guard = fetchTrap(trap)
  const res = await guard(new Request('http://host/.env'))
  assert.ok(res, 'the trap answered')
  assert.equal(res!.status, 200)
  assert.match(await res!.text(), /SERVICE_KEY=/)
  assert.equal(await guard(new Request('http://host/')), undefined, 'an ordinary request continues')
})

test('fetchTrap identifies the proxied client via X-Forwarded-For', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const guard = fetchTrap(trap, { trustProxy: true }) // edge runtimes have no socket, so trust the header
  const game = trap.routes.game
  const start = await guard(new Request(`http://host${game}/games`, { method: 'POST', headers: { 'x-forwarded-for': '5.5.5.5' } }))
  assert.equal(start!.status, 201, 'game started, forwarded visitor quarantined')
  const same = await guard(new Request('http://host/', { headers: { 'x-forwarded-for': '5.5.5.5' } }))
  assert.equal(same!.status, 503, 'the same forwarded client is blocked')
  const other = await guard(new Request('http://host/', { headers: { 'x-forwarded-for': '6.6.6.6' } }))
  assert.equal(other, undefined, 'a different forwarded client is untouched')
})

// --- Fastify adapter (faithful structural fake of request/reply) ---

function fastifyIO(o: { method?: string; url?: string; headers?: Record<string, string>; remote?: string }) {
  const req = {
    method: o.method ?? 'GET',
    url: o.url ?? '/',
    headers: Object.fromEntries(Object.entries(o.headers ?? {}).map(([k, v]) => [k.toLowerCase(), v])),
    socket: { remoteAddress: o.remote ?? '1.2.3.4' },
  }
  const out = { status: 0, headers: {} as Record<string, string>, body: '', sent: false }
  const reply = {
    code(s: number) { out.status = s; return reply },
    header(k: string, v: unknown) { out.headers[k.toLowerCase()] = String(v); return reply },
    send(b?: unknown) { out.body = b == null ? '' : String(b); out.sent = true; return reply },
  }
  return { req, reply, out }
}

test('fastifyTrap sends the bait and does not fall through', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const hook = fastifyTrap(trap)
  const io = fastifyIO({ url: '/.env' })
  await hook(io.req, io.reply)
  assert.equal(io.out.sent, true, 'the trap answered')
  assert.equal(io.out.status, 200)
  assert.match(io.out.body, /SERVICE_KEY=/)
})

test('fastifyTrap leaves an ordinary request untouched', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const hook = fastifyTrap(trap)
  const io = fastifyIO({ url: '/about' })
  await hook(io.req, io.reply)
  assert.equal(io.out.sent, false, 'nothing sent, the route runs')
})

test('fastifyTrap identifies the proxied client via X-Forwarded-For', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  const hook = fastifyTrap(trap, { trustProxy: true })
  const game = trap.routes.game
  // Same socket for everyone; identity must come from the forwarded header.
  let io = fastifyIO({ method: 'POST', url: `${game}/games`, headers: { 'x-forwarded-for': '5.5.5.5' }, remote: '127.0.0.1' })
  await hook(io.req, io.reply)
  assert.equal(io.out.status, 201, 'game started, forwarded visitor quarantined')
  io = fastifyIO({ url: '/', headers: { 'x-forwarded-for': '5.5.5.5' }, remote: '127.0.0.1' })
  await hook(io.req, io.reply)
  assert.equal(io.out.status, 503, 'the same forwarded client is blocked')
  io = fastifyIO({ url: '/', headers: { 'x-forwarded-for': '6.6.6.6' }, remote: '127.0.0.1' })
  await hook(io.req, io.reply)
  assert.equal(io.out.sent, false, 'a different forwarded client is untouched')
})
