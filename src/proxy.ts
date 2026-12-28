import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import { request as httpsRequest } from 'node:https'
import { createTrap, type Trap, type TrapOptions, type Who } from './trap.ts'

// Standalone reverse proxy: run Honeycade in front of any app, in any language, with no code
// changes. Every request hits the trap first; anything the trap does not answer is forwarded
// upstream and the response streamed straight back. Because the proxy is the edge, the socket
// address is the real client, so identity needs no proxy-trust juggling.

/** Hop-by-hop headers, which belong to a single connection and must not be forwarded (RFC 7230). */
const HOP = new Set([
  'connection', 'keep-alive', 'proxy-authenticate', 'proxy-authorization',
  'te', 'trailer', 'transfer-encoding', 'upgrade',
])

export interface ProxyOptions extends TrapOptions {
  /** Use an existing trap instead of building one from the trap options (e.g. to share a store or
      read `trap.events()` / `trap.intruders()` elsewhere). When set, the trap options are ignored. */
  trap?: Trap
  /** Pull a session id from the request cookies/headers, to link a signed-out player to an account.
      Omitted by default: a bare proxy identifies a visitor by IP + user-agent only. */
  sessionId?: (headers: IncomingMessage['headers']) => string | undefined
  /** Pull an authenticated user id from the request, so a block can follow the account. */
  userId?: (headers: IncomingMessage['headers']) => string | undefined
}

export type Proxy = Server & {
  /** The trap this proxy drives. Await `proxy.trap.ready` before `listen` when using a store. */
  trap: Trap
}

/**
 * Build a reverse proxy that puts Honeycade in front of `target` (e.g. `http://localhost:3000`).
 * Mount nothing in your app: point the proxy's port at the world and the app at the proxy.
 *
 * ```ts
 * import { createProxy } from 'honeycade'
 * const proxy = createProxy('http://localhost:3000')
 * await proxy.trap.ready            // only matters when a store is configured
 * proxy.listen(8080)                // serve traffic on :8080, forward to :3000
 * ```
 *
 * Or from the shell, in front of an app in any language: `npx honeycade http://localhost:3000`.
 *
 * WebSocket upgrades are not proxied; the trap and the plain HTTP request path are. A `target`
 * may include a base path (`http://host/api`), which is prefixed to every forwarded request.
 */
export function createProxy(target: string, options: ProxyOptions = {}): Proxy {
  const upstream = new URL(target) // throws on a bad target: fail fast at construction
  const isHttps = upstream.protocol === 'https:'
  const send = isHttps ? httpsRequest : httpRequest
  const port = upstream.port || (isHttps ? '443' : '80')
  const base = upstream.pathname.replace(/\/$/, '') // '' for a root target, else e.g. '/api'
  const trap = options.trap ?? createTrap(options)

  function forward(req: IncomingMessage, res: ServerResponse) {
    const headers: IncomingMessage['headers'] = { ...req.headers }
    for (const h of HOP) delete headers[h]
    headers.host = upstream.host
    const client = req.socket.remoteAddress ?? ''
    const xff = req.headers['x-forwarded-for']
    headers['x-forwarded-for'] = (xff ? xff + ', ' : '') + client
    headers['x-forwarded-proto'] = isHttps ? 'https' : 'http'
    if (req.headers.host) headers['x-forwarded-host'] = req.headers.host

    const upstreamReq = send(
      { protocol: upstream.protocol, hostname: upstream.hostname, port, method: req.method, path: base + (req.url ?? '/'), headers },
      upstreamRes => {
        const out: IncomingMessage['headers'] = { ...upstreamRes.headers }
        for (const h of HOP) delete out[h]
        res.writeHead(upstreamRes.statusCode ?? 502, out as Record<string, string | string[]>)
        upstreamRes.pipe(res)
      },
    )
    upstreamReq.on('error', () => {
      if (res.headersSent) { res.end(); return }
      res.writeHead(502, { 'content-type': 'application/json' })
      res.end(JSON.stringify({ error: { message: 'Bad gateway', code: 'BAD_GATEWAY' } }) + '\n')
    })
    req.pipe(upstreamReq)
  }

  const server = createServer((req, res) => {
    const who: Who = {
      ip: req.socket.remoteAddress ?? 'unknown',
      userAgent: typeof req.headers['user-agent'] === 'string' ? req.headers['user-agent'] : '',
      sessionId: options.sessionId?.(req.headers),
      userId: options.userId?.(req.headers),
    }
    trap.handle(req, res, who)
      .then(handled => { if (!handled) forward(req, res) })
      .catch(() => {
        // A trap failure must never take the site down: log and forward as if untouched.
        if (!res.headersSent && !res.writableEnded) forward(req, res)
      })
  }) as Proxy
  server.trap = trap
  return server
}
