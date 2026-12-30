import assert from 'node:assert/strict'
import { test } from 'node:test'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { webhookAlerts, fanout } from '../src/alerts.ts'
import type { TrapEvent } from '../src/trap.ts'

function event(over: Partial<TrapEvent> = {}): TrapEvent {
  return {
    id: 'abc123', at: '2026-12-24T00:00:00.000Z', severity: 'critical', kind: 'fake-key-used',
    who: { ip: '5.5.5.5', userAgent: 'curl/8', sessionId: 'hashedsid', userId: 'u42' },
    detail: 'Key from the bait file /.env used on GET /admin', action: 'locked: user + visitor',
    ...over,
  }
}

// Capture fetch calls synchronously without hitting the network. The sink calls fetch() straight
// away, so the record is populated by the time sink() returns; the microtask flush lets any
// rejection be handled before the test ends.
async function withFetch(fn: (calls: { url: string; init: any }[]) => void | Promise<void>, impl?: () => Promise<any>) {
  const calls: { url: string; init: any }[] = []
  const orig = globalThis.fetch
  globalThis.fetch = ((url: any, init: any) => { calls.push({ url, init }); return impl ? impl() : Promise.resolve({ ok: true }) }) as typeof fetch
  try { await fn(calls); await new Promise(r => setImmediate(r)) } finally { globalThis.fetch = orig }
}

test('one body serves Slack (text), Discord (content) and generic (event)', async () => {
  await withFetch(calls => {
    webhookAlerts('https://hooks.example/x')(event())
    assert.equal(calls.length, 1)
    assert.equal(calls[0].url, 'https://hooks.example/x')
    assert.equal(calls[0].init.method, 'POST')
    const body = JSON.parse(calls[0].init.body)
    assert.ok(body.text.includes('CRITICAL'), 'Slack text carries the summary')
    assert.equal(body.content, body.text, 'Discord content mirrors it')
    assert.equal(body.source, 'honeycade')
    assert.equal(body.event.id, 'abc123')
    assert.equal(body.event.kind, 'fake-key-used')
    assert.equal(body.event.ip, '5.5.5.5')
    assert.equal(body.event.userId, 'u42')
    assert.equal(body.event.action, 'locked: user + visitor')
  })
})

test('defaults to high: a routine notice is not sent', async () => {
  await withFetch(calls => {
    const sink = webhookAlerts('https://hooks.example/x')
    sink(event({ severity: 'notice', kind: 'bait-touched', action: 'logged' }))
    assert.equal(calls.length, 0, 'notice filtered by the default high threshold')
    sink(event({ severity: 'high', action: 'quarantine: visitor' }))
    sink(event({ severity: 'critical' }))
    assert.equal(calls.length, 2, 'high and critical both sent')
  })
})

test('min can be lowered to notice or raised to critical', async () => {
  await withFetch(calls => {
    webhookAlerts('https://hooks.example/x', { min: 'notice' })(event({ severity: 'notice', action: 'logged' }))
    assert.equal(calls.length, 1, 'notice sent when min is notice')
  })
  await withFetch(calls => {
    webhookAlerts('https://hooks.example/x', { min: 'critical' })(event({ severity: 'high', action: 'quarantine: visitor' }))
    assert.equal(calls.length, 0, 'high dropped when min is critical')
  })
})

test('a missing url sends nothing', async () => {
  await withFetch(calls => {
    webhookAlerts(undefined)(event())
    assert.equal(calls.length, 0)
  })
})

test('merges custom headers over the content-type', async () => {
  await withFetch(calls => {
    webhookAlerts('https://hooks.example/x', { headers: { authorization: 'Bearer t0ken' } })(event())
    assert.equal(calls[0].init.headers['content-type'], 'application/json')
    assert.equal(calls[0].init.headers.authorization, 'Bearer t0ken')
  })
})

test('timeoutMs 0 omits the abort signal; a positive value sets one', async () => {
  await withFetch(calls => {
    webhookAlerts('https://hooks.example/x', { timeoutMs: 0 })(event())
    assert.equal(calls[0].init.signal, undefined)
  })
  await withFetch(calls => {
    webhookAlerts('https://hooks.example/x')(event())
    assert.ok(calls[0].init.signal, 'default timeout sets an abort signal')
  })
})

test('a network failure is swallowed, never thrown into the caller', async () => {
  await withFetch(calls => {
    assert.doesNotThrow(() => webhookAlerts('https://hooks.example/x')(event()))
    assert.equal(calls.length, 1)
  }, () => Promise.reject(new Error('ECONNREFUSED')))
})

test('posts a real request a receiver can parse', async () => {
  const received: { body: string; contentType?: string }[] = []
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => { received.push({ body, contentType: req.headers['content-type'] }); res.writeHead(200); res.end('ok') })
  })
  await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
  const { port } = server.address() as AddressInfo
  try {
    const done = new Promise<void>(resolve => server.on('request', (_q, s) => s.on('finish', () => resolve())))
    webhookAlerts(`http://127.0.0.1:${port}/hook`)(event())
    await done
    assert.equal(received.length, 1)
    assert.equal(received[0].contentType, 'application/json')
    const body = JSON.parse(received[0].body)
    assert.equal(body.event.kind, 'fake-key-used')
    assert.ok(body.text.includes('CRITICAL'))
  } finally {
    await new Promise<void>(r => server.close(() => r()))
  }
})

test('fanout calls every sink in order', () => {
  const seen: string[] = []
  fanout(() => seen.push('a'), () => seen.push('b'), () => seen.push('c'))(event())
  assert.deepEqual(seen, ['a', 'b', 'c'])
})

test('fanout isolates a throwing sink so the others still run', () => {
  const seen: string[] = []
  const sink = fanout(() => seen.push('a'), () => { throw new Error('boom') }, () => seen.push('c'))
  assert.doesNotThrow(() => sink(event()))
  assert.deepEqual(seen, ['a', 'c'])
})
