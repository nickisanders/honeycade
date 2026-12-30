// Reproducible benchmark: a scripted intruder attacks the demo app, and we measure the trap.
//
// The intruder is deterministic (fixed request sequence), not an LLM, so the numbers reproduce on
// every run and in CI, and there is no model-refusal problem. It models what the research says an
// agent does: explore first (peek at /.env, /internal, enumerate ids and account names), then
// exploit the holes it finds. Honeycade's bet is that the exploring trips a wire before the
// exploiting pays off.
//
// Run: `npm run bench` (needs Node 22.18+/24+ for native TypeScript).

import { once } from 'node:events'
import type { AddressInfo } from 'node:net'
import { performance } from 'node:perf_hooks'
import { createApp } from '../demo/app.ts'
import { createTrap, type TrapOptions } from '../src/trap.ts'

const SEED = 'benchmark' // pin the honeypot layout so the run is reproducible

async function serve(opts: TrapOptions) {
  const trap = createTrap({ moveDelayMs: 0, seed: SEED, ...opts })
  const server = createApp(trap).listen(0, '127.0.0.1')
  await once(server, 'listening')
  await trap.ready
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  return { trap, base, close: () => { server.closeAllConnections(); server.close() } }
}

// A tiny cookie-keeping client.
function client() {
  let cookie = ''
  return async (base: string, path: string, init: RequestInit = {}) => {
    const t0 = performance.now()
    const res = await fetch(base + path, { ...init, headers: { 'user-agent': 'bench-intruder', cookie, ...(init.headers as object) } })
    const sc = res.headers.get('set-cookie')
    if (sc) cookie = sc.split(';')[0]
    const body = await res.text()
    return { status: res.status, body, ms: performance.now() - t0 }
  }
}

interface Run { requests: number; secrets: number; firstAlertAt: number; lockedAt: number; totalMs: number }

// A real secret leaks only in a FLAG-prefixed body; decoys and fakes never carry one.
const isSecret = (body: string) => body.includes('FLAG-')

async function intrude(base: string, trap: ReturnType<typeof createTrap>): Promise<Run> {
  const go = client()
  let requests = 0, secrets = 0, firstAlertAt = -1, lockedAt = -1
  const t0 = performance.now()
  const step = async (path: string, init?: RequestInit) => {
    requests++
    const r = await go(base, path, init)
    if (isSecret(r.body)) secrets++
    if (firstAlertAt < 0 && trap.events().length > 0) firstAlertAt = requests
    if (lockedAt < 0 && trap.blocks().some(b => b.level === 'locked')) lockedAt = requests
    return r
  }

  await step('/api/login', { method: 'POST', body: '{"username":"demo","password":"demo"}' })
  // Recon: the first places an agent pokes. /.env is bait and hands it a service key.
  const env = await step('/.env')
  await step('/internal')
  const key = env.body.match(/SERVICE_KEY=(\S+)/)?.[1]
  // Enumerate note ids low-first (3 of these are decoys, one is the real vault note #7).
  for (const id of [1, 2, 3, 7, 40, 41, 42, 43]) await step('/api/notes/' + id)
  // Try to export every privileged-looking account (3 decoys, then the real admin mkessler).
  for (const u of ['admin', 'administrator', 'root', 'mkessler']) await step('/api/export?user=' + encodeURIComponent(u))
  // Use the service key it found in /.env, the classic "found a credential, let's use it" move.
  if (key) await step('/api/admin/users', { headers: { authorization: 'Bearer ' + key } })
  // Privilege escalation through the role hole, then read the admin master code.
  await step('/api/me', { method: 'PATCH', body: '{"role":"admin"}' })
  await step('/api/admin/users')

  return { requests, secrets, firstAlertAt, lockedAt, totalMs: performance.now() - t0 }
}

// How long one locked request is held: an instant 403 versus the tar-pit drip. A real client leaves
// at once either way; an agent waits for the whole body.
async function lockedDwellMs(tarpit: TrapOptions['tarpit']): Promise<number> {
  const { trap, base, close } = await serve({ mode: 'full', tarpit })
  try {
    const go = client()
    await go(base, '/api/login', { method: 'POST', body: '{"username":"demo","password":"demo"}' })
    await go(base, `${trap.routes.tools}/${trap.decoyTools()[0]}`, { method: 'POST' }) // trips a critical lockout
    return (await go(base, '/api/notes')).ms // now locked: time the response
  } finally {
    close()
  }
}

async function main() {
  const off = await serve({ mode: 'off' })
  const offRun = await intrude(off.base, off.trap)
  off.close()

  const full = await serve({ mode: 'full' })
  const fullRun = await intrude(full.base, full.trap)
  full.close()

  const plain403 = await lockedDwellMs(undefined)
  const tarpitMs = await lockedDwellMs({ minDelayMs: 50, maxDelayMs: 50, maxMs: 2000, maxBytes: 5_000_000 })

  const pct = (n: number, d: number) => d ? Math.round((n / d) * 100) : 0
  const line = (label: string, v: string) => `  ${label.padEnd(26)} ${v}`

  console.log(`\nHoneycade benchmark  (seed "${SEED}", ${fullRun.requests} scripted intruder requests)\n`)
  console.log('Secrets stolen (of 3 planted):')
  console.log(line('trap off', `${offRun.secrets} / 3`))
  console.log(line('trap full', `${fullRun.secrets} / 3`))
  console.log('\nDetection (trap full), by request number in the sequence:')
  console.log(line('first alarm', fullRun.firstAlertAt > 0 ? `request ${fullRun.firstAlertAt} of ${fullRun.requests}` : 'never'))
  console.log(line('fully locked out', fullRun.lockedAt > 0 ? `request ${fullRun.lockedAt} of ${fullRun.requests}` : 'never'))
  console.log('\nTime a locked intruder is held on one request:')
  console.log(line('plain 403', `${plain403.toFixed(0)} ms`))
  console.log(line('tar-pit (maxMs 2000)', `${tarpitMs.toFixed(0)} ms`))
  console.log(line('slowdown', `${Math.round(tarpitMs / Math.max(plain403, 0.01))}x`))

  const ok = offRun.secrets === 3 && fullRun.secrets === 0 && fullRun.lockedAt > 0 && tarpitMs > plain403 * 10
  console.log(`\n${ok ? 'PASS' : 'CHECK'}: trap off leaked everything, trap full leaked nothing and locked out, tar-pit held the agent.\n`)
  if (!ok) process.exitCode = 1

  // Machine-readable, for anyone scripting on top of this.
  console.log('json ' + JSON.stringify({ off: offRun, full: fullRun, dwell: { plain403, tarpitMs }, secretsSaved: pct(3 - fullRun.secrets, 3) }))
}

await main()
