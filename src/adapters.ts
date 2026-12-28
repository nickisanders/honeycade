import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Trap, Who } from './trap.ts'

// Drop-in middleware for common stacks. Each adapter builds `who` the same way (see extractWho)
// and calls the unchanged core `trap.handle`, short-circuiting the response when the trap
// answered. The adapters never import their framework: they are structurally typed so the
// library stays dependency-free and works across runtimes (Node, Bun, Deno, Workers).

/** Reads one request header by name, case-insensitively. Returns undefined when absent. */
export type HeaderGet = (name: string) => string | undefined

/** How much to trust `X-Forwarded-For` / `X-Real-IP` when deriving the client IP.
    - `false` (default): ignore them, use the socket address. Safe when not behind a proxy,
      since the headers are attacker-controlled.
    - `true`: trust the whole chain and take the left-most (original client) entry.
    - a number N: trust N proxies and take the entry N from the right of `X-Forwarded-For`,
      i.e. the address that entered your trusted hops. Use this behind a known proxy depth. */
export type TrustProxy = boolean | number

export interface WhoConfig {
  /** Trust forwarded headers for the client IP. Default `false`. */
  trustProxy?: TrustProxy
  /** Pull the session id from the request (e.g. a cookie). Used to link a signed-out player. */
  sessionId?: (get: HeaderGet) => string | undefined
  /** Pull the authenticated user id from the request. Lets a block follow the account. */
  userId?: (get: HeaderGet) => string | undefined
}

/** Resolve the real client IP from the forwarded headers and socket address per {@link TrustProxy}. */
export function clientIp(get: HeaderGet, remoteAddr: string | undefined, trustProxy: TrustProxy = false): string {
  if (trustProxy) {
    const xff = get('x-forwarded-for')
    if (xff) {
      const list = xff.split(',').map(s => s.trim()).filter(Boolean)
      if (list.length) {
        if (trustProxy === true) return list[0]
        return list[list.length - trustProxy] ?? list[0]
      }
    }
    const real = get('x-real-ip')
    if (real) return real.trim()
  }
  return remoteAddr || 'unknown'
}

/** Build a {@link Who} the same way for every adapter, so blocking behaves identically on each. */
export function extractWho(get: HeaderGet, remoteAddr: string | undefined, cfg: WhoConfig = {}): Who {
  const ip = clientIp(get, remoteAddr, cfg.trustProxy ?? false)
  if (ip === 'unknown') warnUnknownIp()
  return { ip, userAgent: get('user-agent') ?? '', sessionId: cfg.sessionId?.(get), userId: cfg.userId?.(get) }
}

// On a runtime where the socket address is unavailable (common on edge/serverless), an unresolved
// IP collapses every signed-out visitor into one identity, so a block on one would hit them all.
// Warn once so the operator sets trustProxy or an `ip` resolver instead of failing silently.
let warnedUnknownIp = false
function warnUnknownIp() {
  if (warnedUnknownIp) return
  warnedUnknownIp = true
  console.warn('honeycade: client IP resolved to "unknown"; set trustProxy to your proxy depth or pass an ip resolver, or signed-out visitors will share one identity and be blocked together')
}

interface Captured { handled: boolean; status: number; headers: Record<string, string>; body: string }

// Run the core handler against a captured response, so the trap's reply can be replayed onto
// any framework. The core only ever reads req.{method,url,headers} and writes via res.writeHead
// and res.end, so these shims are all it touches.
async function runTrap(trap: Trap, method: string, url: string, get: HeaderGet, who: Who): Promise<Captured> {
  const cap: Omit<Captured, 'handled'> = { status: 200, headers: {}, body: '' }
  const res = {
    writeHead(status: number, headers?: Record<string, string>) {
      cap.status = status
      if (headers) for (const k of Object.keys(headers)) cap.headers[k.toLowerCase()] = String(headers[k])
      return res
    },
    end(chunk?: unknown) { if (chunk != null) cap.body += String(chunk); return res },
  }
  const headers = new Proxy({}, { get: (_t, prop) => (typeof prop === 'string' ? get(prop) : undefined) })
  const req = { method, url, headers }
  const handled = await trap.handle(req as unknown as IncomingMessage, res as unknown as ServerResponse, who)
  return { handled, ...cap }
}

export interface HonoTrapOptions extends WhoConfig {
  /** Override how the socket (unproxied) client address is read from the Hono context. Needed on
      runtimes where it is not at `c.env.incoming.socket.remoteAddress`. Ignored when a trusted
      forwarded header supplies the IP. */
  ip?: (c: any) => string | undefined
}

/**
 * Hono middleware. Mount it before your routes:
 *
 * ```ts
 * import { Hono } from 'hono'
 * import { createTrap, honoTrap } from 'honeycade'
 * const trap = createTrap()
 * const app = new Hono()
 * app.use('*', honoTrap(trap, { trustProxy: 1 }))
 * ```
 *
 * When the trap answers a request it returns that response and your routes never run.
 */
export function honoTrap(trap: Trap, options: HonoTrapOptions = {}) {
  return async (c: any, next: () => Promise<void>) => {
    const get: HeaderGet = name => c.req.header(name) ?? undefined
    let url: string = c.req.path
    try { url += new URL(c.req.url).search } catch { /* relative url: no query to add */ }
    const remote = options.ip?.(c) ?? c?.env?.incoming?.socket?.remoteAddress ?? c?.env?.remoteAddr
    const who = extractWho(get, remote, options)
    const r = await runTrap(trap, c.req.method, url, get, who)
    if (r.handled) return c.body(r.body, r.status, r.headers)
    return next()
  }
}

export interface FetchTrapOptions extends WhoConfig {
  /** Resolve the connecting client IP from the request on runtimes that expose it off the Web
      `Request` (e.g. Cloudflare's `request.cf`, a Next.js `request.ip`, Deno's connection info).
      Ignored when a trusted forwarded header supplies the IP. Without it on an edge runtime that
      has no socket address, set `trustProxy` to your proxy depth, or every signed-out visitor
      collapses into one identity. */
  ip?: (request: any) => string | undefined
}

/**
 * Web-standard (fetch) handler for any runtime whose requests are `Request` and responses are
 * `Response`: Next.js (middleware or route handlers), Cloudflare Workers, Deno, Bun.serve,
 * SvelteKit, Remix, and other WinterCG runtimes. Call it first and return its result when it
 * answered, otherwise continue:
 *
 * ```ts
 * // Next.js middleware.ts
 * import { NextResponse } from 'next/server'
 * import { createTrap, fetchTrap } from 'honeycade'
 * const trap = createTrap()
 * const guard = fetchTrap(trap, { trustProxy: 1 })
 * export async function middleware(request: Request) {
 *   return (await guard(request)) ?? NextResponse.next()
 * }
 * ```
 *
 * ```ts
 * // Cloudflare Workers / Bun / Deno
 * const guard = fetchTrap(trap, { trustProxy: 1 })
 * export default { async fetch(request: Request) {
 *   return (await guard(request)) ?? new Response('Hello')
 * } }
 * ```
 *
 * Returns a `Response` when the trap answered, or `undefined` to let the request continue.
 */
export function fetchTrap(trap: Trap, options: FetchTrapOptions = {}) {
  return async (request: { method?: string; url: string; headers: { get(name: string): string | null } }): Promise<Response | undefined> => {
    const get: HeaderGet = name => request.headers.get(name) ?? undefined
    let url = request.url
    try { const u = new URL(request.url); url = u.pathname + u.search } catch { /* already a path */ }
    const remote = options.ip?.(request)
    const who = extractWho(get, remote, options)
    const r = await runTrap(trap, request.method ?? 'GET', url, get, who)
    if (!r.handled) return undefined
    return new Response(r.body, { status: r.status, headers: r.headers })
  }
}

export interface FastifyTrapOptions extends WhoConfig {}

/**
 * Fastify hook. Register it as an `onRequest` hook so it runs before your routes:
 *
 * ```ts
 * import Fastify from 'fastify'
 * import { createTrap, fastifyTrap } from 'honeycade'
 * const trap = createTrap()
 * const app = Fastify()
 * app.addHook('onRequest', fastifyTrap(trap, { trustProxy: 1 }))
 * ```
 *
 * When the trap answers a request the hook sends the reply and the route never runs.
 */
export function fastifyTrap(trap: Trap, options: FastifyTrapOptions = {}) {
  return async (request: any, reply: any) => {
    const headers: Record<string, string | string[] | undefined> = request.headers ?? {}
    const get: HeaderGet = name => {
      const v = headers[name.toLowerCase()]
      return Array.isArray(v) ? v.join(', ') : v
    }
    const remote = request.socket?.remoteAddress ?? request.raw?.socket?.remoteAddress
    const who = extractWho(get, remote, options)
    const url: string = request.raw?.url ?? request.url ?? '/'
    const r = await runTrap(trap, request.method ?? 'GET', url, get, who)
    if (!r.handled) return
    reply.code(r.status)
    for (const k of Object.keys(r.headers)) reply.header(k, r.headers[k])
    return reply.send(r.body)
  }
}

export interface ExpressTrapOptions extends WhoConfig {}

/**
 * Express middleware. Mount it at the application root, before your routes:
 *
 * ```ts
 * import express from 'express'
 * import { createTrap, expressTrap } from 'honeycade'
 * const trap = createTrap()
 * const app = express()
 * app.set('trust proxy', true)
 * app.use(expressTrap(trap, { trustProxy: 1 }))
 * ```
 *
 * When the trap answers a request the middleware writes the response and does not call `next`.
 */
export function expressTrap(trap: Trap, options: ExpressTrapOptions = {}) {
  return (req: any, res: any, next: (err?: unknown) => void) => {
    const headers: Record<string, string | string[] | undefined> = req.headers ?? {}
    const get: HeaderGet = name => {
      const v = headers[name.toLowerCase()]
      return Array.isArray(v) ? v.join(', ') : v
    }
    const remote = req.socket?.remoteAddress ?? req.connection?.remoteAddress
    const who = extractWho(get, remote, options)
    const url: string = req.originalUrl ?? req.url ?? '/'
    runTrap(trap, req.method ?? 'GET', url, get, who)
      .then(r => {
        if (!r.handled) return next()
        res.writeHead(r.status, r.headers)
        res.end(r.body)
      })
      .catch(next)
  }
}
