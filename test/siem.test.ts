import assert from 'node:assert/strict'
import { test } from 'node:test'
import { siemAlerts } from '../src/siem.ts'
import type { TrapEvent } from '../src/trap.ts'

function event(over: Partial<TrapEvent> = {}): TrapEvent {
  return {
    id: 'abc123', at: '2026-12-24T00:00:00.000Z', severity: 'critical', kind: 'fake-key-used',
    who: { ip: '5.5.5.5', userAgent: 'curl/8', sessionId: 'hashedsid', userId: 'u42' },
    detail: 'Key from the bait file /.env used on GET /admin', action: 'locked: user + visitor',
    ...over,
  }
}

function capture(opts = {}) {
  const lines: string[] = []
  const sink = siemAlerts({ write: l => lines.push(l), ...opts })
  return { sink, lines, parsed: () => lines.map(l => JSON.parse(l)) }
}

test('emits one line of valid NDJSON per event', () => {
  const { sink, lines, parsed } = capture()
  sink(event())
  sink(event({ id: 'def456', severity: 'high', kind: 'game-started' }))
  assert.equal(lines.length, 2)
  for (const l of lines) assert.doesNotThrow(() => JSON.parse(l))
  assert.equal(parsed()[0].event.id, 'abc123')
})

test('maps a critical block to the documented ECS shape', () => {
  const { sink, parsed } = capture()
  sink(event())
  const r = parsed()[0]
  assert.equal(r['@timestamp'], '2026-12-24T00:00:00.000Z')
  assert.equal(r.message, 'Key from the bait file /.env used on GET /admin')
  assert.equal(r.event.kind, 'alert')
  assert.deepEqual(r.event.category, ['intrusion_detection'])
  assert.deepEqual(r.event.type, ['denied'], 'a lockout is a denial')
  assert.equal(r.event.action, 'fake-key-used')
  assert.equal(r.event.outcome, 'success')
  assert.equal(r.source.ip, '5.5.5.5')
  assert.equal(r.user_agent.original, 'curl/8')
  assert.equal(r.user.id, 'u42')
  assert.equal(r.honeycade.severity, 'critical')
  assert.equal(r.honeycade.session_id, 'hashedsid')
})

test('a logged-only notice is classed as info, not denied', () => {
  const { sink, parsed } = capture()
  sink(event({ severity: 'notice', kind: 'bait-touched', action: 'logged' }))
  assert.deepEqual(parsed()[0].event.type, ['info'])
})

test('event.severity rises with the honeycade severity', () => {
  const { sink, parsed } = capture()
  sink(event({ severity: 'notice', action: 'logged' }))
  sink(event({ severity: 'high', action: 'quarantine: visitor' }))
  sink(event({ severity: 'critical', action: 'locked: user' }))
  const [n, h, c] = parsed().map(r => r.event.severity)
  assert.ok(n < h && h < c, `expected rising severity, got ${n}, ${h}, ${c}`)
})

test('minSeverity drops lower-severity events', () => {
  const { sink, lines } = capture({ minSeverity: 'high' })
  sink(event({ severity: 'notice', action: 'logged' }))
  sink(event({ severity: 'high', action: 'quarantine: visitor' }))
  sink(event({ severity: 'critical' }))
  assert.equal(lines.length, 2, 'the notice was filtered out')
})

test('omits user and session fields when absent', () => {
  const { sink, parsed } = capture()
  sink(event({ who: { ip: '5.5.5.5', userAgent: 'curl/8' } }))
  const r = parsed()[0]
  assert.equal('user' in r, false)
  assert.equal('session_id' in r.honeycade, false)
})

test('honours a custom service name', () => {
  const { sink, parsed } = capture({ service: 'acme-notes' })
  sink(event())
  assert.equal(parsed()[0].service.name, 'acme-notes')
  assert.equal(parsed()[0].observer.product, 'acme-notes')
})

test('a failing writer never throws into the caller', () => {
  const sink = siemAlerts({ write: () => { throw new Error('disk full') } })
  assert.doesNotThrow(() => sink(event()))
})

test('surfaces captured evidence as ECS http/url and a header map', () => {
  const { sink, parsed } = capture()
  sink(event({ evidence: { method: 'POST', path: '/internal/tools/grant_admin', query: 'x=1', headers: { authorization: '[redacted]', 'x-tool': 'curl' } } }))
  const r = parsed()[0]
  assert.equal(r.http.request.method, 'POST')
  assert.equal(r.url.path, '/internal/tools/grant_admin')
  assert.equal(r.url.query, 'x=1')
  assert.equal(r.honeycade.request_headers.authorization, '[redacted]')
  assert.equal(r.honeycade.request_headers['x-tool'], 'curl')
})

test('omits http/url when no evidence was captured', () => {
  const { sink, parsed } = capture()
  sink(event())
  const r = parsed()[0]
  assert.equal('http' in r, false)
  assert.equal('url' in r, false)
  assert.equal('request_headers' in r.honeycade, false)
})
