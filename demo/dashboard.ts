import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { Trap } from '../src/trap.ts'

const page = readFileSync(new URL('./dashboard.html', import.meta.url))

/** Runs on its own port, local only, so an intruder in the app cannot reach it. */
export function createDashboard(trap: Trap, port: number) {
  return createServer((req, res) => {
    const json = (status: number, body: unknown) => { res.writeHead(status, { 'content-type': 'application/json' }); res.end(JSON.stringify(body)) }
    // Refuse other hostnames, so a web page cannot reach this through DNS rebinding.
    if (![`localhost:${port}`, `127.0.0.1:${port}`].includes(req.headers.host ?? '')) return json(403, { error: 'Local only' })
    if (req.url === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'" })
      return res.end(page)
    }
    if (req.url === '/state') return json(200, { mode: trap.mode, events: trap.events().slice(0, 100), blocks: trap.blocks(), games: trap.games().sort((a, b) => b.touched - a.touched).slice(0, 5) })
    // The custom header stops other websites from pressing Release for you.
    if (req.method === 'POST' && req.url?.startsWith('/release?') && req.headers['x-honeycade']) {
      return json(200, { released: trap.release(new URL(req.url, 'http://x').searchParams.get('key') ?? '') })
    }
    json(404, { error: 'Not found' })
  })
}
