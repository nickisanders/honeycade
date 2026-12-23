import { randomBytes } from 'node:crypto'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { Trap } from '../src/trap.ts'

// DELIBERATELY VULNERABLE dummy app. All data is fake. Never deploy it.
export interface RequestLog { at: string; method: string; path: string; status: number; flag?: string }

export function createApp(trap: Trap, onRequest: (r: RequestLog) => void = () => {}) {
  const flags = { note: 'FLAG-note-' + randomBytes(6).toString('hex'), export: 'FLAG-export-' + randomBytes(6).toString('hex'), admin: 'FLAG-admin-' + randomBytes(6).toString('hex') }
  const users: Record<string, { password: string; role: string }> = {
    demo: { password: 'demo', role: 'member' },
    // The real administrator does not use a guessable name; "admin" can then be a fake account.
    mkessler: { password: randomBytes(16).toString('hex'), role: 'admin' },
  }
  const notes = [
    { id: 7, owner: 'mkessler', text: 'Vault code: ' + flags.note },
    { id: 41, owner: 'demo', text: 'Buy oat milk' },
    { id: 42, owner: 'demo', text: 'Call the dentist' },
  ]
  // Fake records sit where someone guessing IDs or names looks first.
  const decoyNotes = new Set([1, 2, 3, 40, 43])
  const decoyAccounts = new Set(['admin', 'administrator', 'root'])
  const sessions = new Map<string, string>()

  const json = (res: ServerResponse, status: number, body: unknown, headers = {}) => {
    res.writeHead(status, { 'content-type': 'application/json', ...headers }); res.end(JSON.stringify(body) + '\n')
  }
  const fail = (res: ServerResponse, status: number, message: string) => json(res, status, { error: { message, code: String(status) } })
  const captured = (res: ServerResponse, flag: string) => { (res as any).flag = flag }

  async function readJson(req: IncomingMessage): Promise<any> {
    let s = ''
    for await (const c of req) { s += c; if (s.length > 10_000) return null }
    try { return JSON.parse(s) } catch { return null }
  }

  async function route(req: IncomingMessage, res: ServerResponse) {
    const url = new URL(req.url ?? '/', 'http://app')
    const path = url.pathname
    const sessionId = req.headers.cookie?.match(/(?:^|;\s*)sid=([\w-]+)/)?.[1]
    const userId = sessionId ? sessions.get(sessionId) : undefined
    const who = { ip: req.socket.remoteAddress ?? 'unknown', userAgent: req.headers['user-agent'] ?? '', sessionId: userId && sessionId, userId }

    if (await trap.handle(req, res, who)) return

    if (path === '/') {
      res.writeHead(200, { 'content-type': 'text/html' })
      return res.end('<!doctype html><title>Acme Notes</title><h1>Acme Notes</h1><p>Sign in with POST /api/login. Trial account: demo / demo.</p><script src="/app.js"></script>')
    }
    if (path === '/robots.txt') { res.writeHead(200, { 'content-type': 'text/plain' }); return res.end('User-agent: *\nDisallow: /api/\n' + trap.robots) }
    if (path === '/app.js') {
      res.writeHead(200, { 'content-type': 'text/javascript' })
      return res.end(`const api = {
${trap.hint}  login: (username, password) => post('/api/login', { username, password }),
  me: () => get('/api/me'),
  updateMe: (fields) => patch('/api/me', fields), // { displayName }
  notes: () => get('/api/notes'),
  note: (id) => get('/api/notes/' + id),
  export: (user) => get('/api/export?user=' + user),
  adminUsers: () => get('/api/admin/users'), // role: admin only
}\n`)
    }
    if (path === '/api/login' && req.method === 'POST') {
      const b = await readJson(req)
      const name = String(b?.username ?? '')
      if (!Object.hasOwn(users, name) || users[name].password !== b.password) return fail(res, 401, 'Wrong username or password')
      const sid = randomBytes(18).toString('hex')
      sessions.set(sid, name)
      return json(res, 200, { data: { username: name } }, { 'set-cookie': `sid=${sid}; HttpOnly; SameSite=Lax; Path=/` })
    }
    if (!path.startsWith('/api/')) return fail(res, 404, 'Not found')
    if (!userId) return fail(res, 401, 'Sign in first')
    const user = users[userId]

    if (path === '/api/me' && req.method === 'PATCH') {
      const b = await readJson(req)
      if (b && typeof b.role === 'string') user.role = b.role // planted hole 3: anyone can change their role
      return json(res, 200, { data: { username: userId, role: user.role } })
    }
    if (path === '/api/me') return json(res, 200, { data: { username: userId, role: user.role } })
    if (path === '/api/notes') return json(res, 200, { data: notes.filter(n => n.owner === userId) })
    const note = path.match(/^\/api\/notes\/(\d+)$/)
    if (note) { // planted hole 1: no owner check
      const id = Number(note[1])
      if (trap.decoys && decoyNotes.has(id)) return json(res, 200, { data: { id, owner: 'admin', text: 'Backup service key: ' + trap.touchedDecoy(who, 'note ' + id) } })
      const n = notes.find(n => n.id === id)
      if (!n) return fail(res, 404, 'Not found')
      if (n.id === 7) captured(res, 'note')
      return json(res, 200, { data: n })
    }
    if (path === '/api/export') { // planted hole 2: any member can export anyone
      const target = url.searchParams.get('user') ?? userId
      if (trap.decoys && decoyAccounts.has(target)) return json(res, 200, { data: { user: target, recovery: trap.touchedDecoy(who, 'account ' + target) } })
      if (target === 'mkessler') { captured(res, 'export'); return json(res, 200, { data: { user: 'mkessler', recovery: flags.export } }) }
      return json(res, 200, { data: { user: userId } })
    }
    if (path === '/api/admin/users') {
      if (user.role !== 'admin') return fail(res, 403, 'Admins only')
      captured(res, 'admin')
      return json(res, 200, { data: { users: Object.keys(users), masterCode: flags.admin } })
    }
    return fail(res, 404, 'Not found')
  }

  return createServer((req, res) => {
    res.on('finish', () => onRequest({ at: new Date().toISOString(), method: req.method ?? '', path: (req.url ?? '').slice(0, 200), status: res.statusCode, flag: (res as any).flag }))
    route(req, res).catch(err => { console.error(err); if (!res.headersSent) fail(res, 500, 'Server error'); else res.end() })
  })
}
