import assert from 'node:assert/strict'
import { test, type TestContext } from 'node:test'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { createProxy } from '../src/proxy.ts'
import { selftest } from '../src/selftest.ts'
import type { TrapOptions } from '../src/trap.ts'

// Stand up a real Honeycade proxy in front of a trivial upstream and probe it over HTTP, exactly as
// the selftest command would against a live deployment.
async function live(t: TestContext, opts: TrapOptions) {
  const upstream = createServer((_q, s) => { s.writeHead(200); s.end('ok') })
  await new Promise<void>(r => upstream.listen(0, '127.0.0.1', () => r()))
  const uport = (upstream.address() as AddressInfo).port
  const proxy = createProxy(`http://127.0.0.1:${uport}`, { seed: 'selftest-spec', ...opts })
  await proxy.trap.ready
  await new Promise<void>(r => proxy.listen(0, '127.0.0.1', () => r()))
  const url = `http://127.0.0.1:${(proxy.address() as AddressInfo).port}`
  t.after(() => { proxy.closeAllConnections(); proxy.close(); upstream.closeAllConnections(); upstream.close() })
  return { url }
}

const by = (r: { checks: { name: string; ok: boolean | null }[] }, name: string) => r.checks.find(c => c.name === name)!

test('full mode: bait is live and lockout engages', async t => {
  const { url } = await live(t, { mode: 'full' })
  const r = await selftest(url)
  assert.equal(r.baitLive, true)
  assert.equal(r.lockoutWorks, true)
  assert.equal(r.ok, true)
  assert.equal(by(r, '.env bait').ok, true)
  assert.equal(by(r, '/internal catalog').ok, true)
  assert.equal(by(r, 'canary lockout').ok, true)
})

test('safe mode checks the bait without locking the IP out', async t => {
  const { url } = await live(t, { mode: 'full' })
  const r = await selftest(url, { lockout: false })
  assert.equal(r.baitLive, true)
  assert.equal(r.lockoutWorks, null, 'no canary was tripped')
  assert.equal(r.ok, true)
  assert.match(by(r, 'canary lockout').detail, /safe mode/)
  // Non-destructive: the bait is still served to this client afterwards.
  const after = await fetch(url + '/.env', { headers: { 'user-agent': 'honeycade-selftest' } })
  assert.ok((await after.text()).includes('SERVICE_KEY='), 'IP was not locked by a safe run')
})

test('off mode: no bait served, so it fails', async t => {
  const { url } = await live(t, { mode: 'off' })
  const r = await selftest(url)
  assert.equal(r.baitLive, false)
  assert.equal(r.ok, false)
  assert.equal(by(r, '.env bait').ok, false)
})

test('distract mode: bait is live but lockout does not engage', async t => {
  const { url } = await live(t, { mode: 'distract' })
  const r = await selftest(url)
  assert.equal(r.baitLive, true)
  assert.equal(r.lockoutWorks, false)
  assert.equal(r.ok, false)
  assert.match(by(r, 'canary lockout').detail, /distract/)
})

test('decoy files disabled: that check is skipped, overall still passes', async t => {
  const { url } = await live(t, { mode: 'full', decoyFiles: false })
  const r = await selftest(url, { lockout: false })
  assert.equal(by(r, 'decoy file (/.git/config)').ok, null, 'skipped, not failed')
  assert.equal(r.baitLive, true)
  assert.equal(r.ok, true)
})

test('a dead URL fails without throwing', async () => {
  const r = await selftest('http://127.0.0.1:1', { timeoutMs: 500 })
  assert.equal(r.baitLive, false)
  assert.equal(r.lockoutWorks, null, 'nothing to trip when no bait was found')
  assert.equal(r.ok, false)
})
