import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Trap } from './trap.ts'

export interface DashboardOptions {
  /** Page heading and browser title. Default "Honeycade". */
  title?: string
  /** Most intruders to include in the data feed, newest first. Default 200. */
  limit?: number
}

// Escape the only two spots server-rendered into the HTML (the operator-set title). Everything else
// the page shows is attacker-influenced (IPs, user agents, paths, headers) and is fetched as JSON and
// written with textContent in the browser, so it is never interpreted as markup.
const escapeHtml = (s: string) =>
  s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')

const sendJson = (res: ServerResponse, status: number, body: unknown) => {
  res.writeHead(status, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow' })
  res.end(JSON.stringify(body) + '\n')
}

/** A read-only, zero-dependency operator view of what the trap has caught, as a single HTTP handler
 *  you mount wherever you like, BEHIND YOUR OWN AUTH: it exposes intruder data (IPs, user agents, the
 *  captured requests) and must not be public. Route the whole subtree to it, e.g. everything under
 *  `/admin/honeycade`. It serves:
 *   - the HTML page at the base path,
 *   - `…/data` — a JSON snapshot: `mode`, headline `counts`, and the factual {@link Trap.intruders}
 *     rollups,
 *   - `…/incident/<id>` — one intruder's {@link Trap.incident} (the ordered timeline), or 404.
 *  It is strictly factual, mirroring `intruders()`/`incident()`: it states no verdict and offers no
 *  action (nothing here blocks or releases anyone). Pair it with the normal lockout, which the trap
 *  does on its own. */
export function dashboard(trap: Trap, opts: DashboardOptions = {}): (req: IncomingMessage, res: ServerResponse) => void {
  const title = opts.title ?? 'Honeycade'
  const limit = Math.max(1, Math.floor(opts.limit ?? 200))
  const html = page(title)
  return (req, res) => {
    const path = (req.url ?? '/').split('?')[0]
    const inc = path.match(/\/incident\/([^/]+)\/?$/)
    if (inc) {
      const incident = trap.incident(decodeURIComponent(inc[1]))
      return sendJson(res, incident ? 200 : 404, incident ?? { error: { message: 'No such incident', code: '404' } })
    }
    if (/\/data\/?$/.test(path)) {
      const events = trap.events()
      const bySeverity = { notice: 0, high: 0, critical: 0 }
      for (const e of events) bySeverity[e.severity]++
      const intruders = trap.intruders().slice(0, limit)
      return sendJson(res, 200, {
        generatedAt: new Date().toISOString(),
        mode: trap.mode,
        counts: { intruders: intruders.length, blocked: intruders.filter(i => i.blocked).length, events: events.length, bySeverity },
        intruders,
      })
    }
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', 'x-robots-tag': 'noindex, nofollow' })
    res.end(html)
  }
}

// A self-contained page: inline CSS and JS, no external requests. It fetches the JSON endpoints
// relative to its own mount path and writes every value through textContent, so an intruder's own
// user agent or request path can never inject markup or script into an operator's browser.
const page = (title: string) => `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex, nofollow">
<title>${escapeHtml(title)}</title>
<style>
  :root { color-scheme: dark; --bg:#0d0f12; --panel:#161a20; --line:#272d36; --fg:#e7ebf0; --dim:#8b94a3; --amber:#f5a623; --red:#ff5d5d; --high:#ffb454; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--fg); font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace; }
  header { padding:20px 24px; border-bottom:1px solid var(--line); display:flex; align-items:baseline; gap:14px; flex-wrap:wrap; }
  h1 { margin:0; font-size:18px; letter-spacing:.5px; }
  h1 .dot { color:var(--amber); }
  #status { color:var(--dim); font-size:12px; }
  main { padding:20px 24px; max-width:1100px; }
  .cards { display:flex; gap:12px; flex-wrap:wrap; margin-bottom:22px; }
  .card { background:var(--panel); border:1px solid var(--line); border-radius:8px; padding:12px 16px; min-width:120px; }
  .card .n { font-size:24px; font-weight:600; }
  .card .k { color:var(--dim); font-size:12px; text-transform:uppercase; letter-spacing:.6px; }
  .card.crit .n { color:var(--red); } .card.high .n { color:var(--high); }
  table { width:100%; border-collapse:collapse; }
  th,td { text-align:left; padding:9px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { color:var(--dim); font-weight:600; font-size:12px; text-transform:uppercase; letter-spacing:.5px; }
  tbody tr { cursor:pointer; } tbody tr:hover { background:#1b2129; }
  td.id { color:var(--amber); white-space:nowrap; } td.ua { color:var(--dim); max-width:260px; overflow:hidden; text-overflow:ellipsis; white-space:nowrap; }
  .badge { display:inline-block; padding:1px 8px; border-radius:10px; font-size:12px; border:1px solid var(--line); }
  .badge.critical { color:var(--red); border-color:var(--red); } .badge.high { color:var(--high); border-color:var(--high); } .badge.notice { color:var(--dim); }
  .blocked { color:var(--red); } .empty { color:var(--dim); padding:40px 10px; text-align:center; }
  dialog { background:var(--panel); color:var(--fg); border:1px solid var(--line); border-radius:10px; max-width:760px; width:92%; padding:0; }
  dialog::backdrop { background:rgba(0,0,0,.6); }
  .dhead { padding:16px 18px; border-bottom:1px solid var(--line); display:flex; justify-content:space-between; align-items:center; gap:12px; }
  .dhead b { color:var(--amber); } .dhead button { background:none; border:1px solid var(--line); color:var(--fg); border-radius:6px; padding:4px 10px; cursor:pointer; }
  .dbody { padding:14px 18px; max-height:65vh; overflow:auto; }
  .step { border-left:2px solid var(--line); padding:6px 0 14px 14px; margin-left:4px; position:relative; }
  .step::before { content:""; position:absolute; left:-5px; top:9px; width:8px; height:8px; border-radius:50%; background:var(--dim); }
  .step.critical::before { background:var(--red); } .step.high::before { background:var(--high); }
  .step .when { color:var(--dim); font-size:12px; } .step .what { margin:2px 0; } .step .kind { color:var(--amber); }
  pre { background:var(--bg); border:1px solid var(--line); border-radius:6px; padding:8px 10px; overflow:auto; font-size:12px; margin:6px 0 0; white-space:pre-wrap; word-break:break-word; }
  .note { color:var(--dim); font-size:12px; margin-top:18px; }
</style>
</head>
<body>
<header>
  <h1><span class="dot">&#9679;</span> ${escapeHtml(title)}</h1>
  <span id="status">loading&hellip;</span>
</header>
<main>
  <div class="cards" id="cards"></div>
  <table>
    <thead><tr><th>Identity</th><th>IP</th><th>User agent</th><th>Tripwires</th><th>Worst</th><th>Blocked</th><th>Events</th><th>Last seen</th></tr></thead>
    <tbody id="rows"></tbody>
  </table>
  <div id="empty" class="empty" hidden>No intruders recorded yet.</div>
  <p class="note">Read-only. Factual rollups only, no verdict or action. Serve this behind your own authentication.</p>
</main>
<dialog id="inc">
  <div class="dhead"><span><b id="inc-id"></b> <span id="inc-meta"></span></span><button id="inc-close">close</button></div>
  <div class="dbody" id="inc-body"></div>
</dialog>
<script>
const base = location.pathname.replace(/\\/+$/, '')
const el = (t, cls, txt) => { const e = document.createElement(t); if (cls) e.className = cls; if (txt != null) e.textContent = String(txt); return e }
const card = (k, n, cls) => { const c = el('div', 'card' + (cls ? ' ' + cls : '')); c.append(el('div', 'n', n), el('div', 'k', k)); return c }

async function getJson(url) { const r = await fetch(url, { headers: { accept: 'application/json' } }); return r.ok ? r.json() : null }

async function load() {
  const d = await getJson(base + '/data')
  if (!d) { document.getElementById('status').textContent = 'could not load data'; return }
  const c = d.counts
  const cards = document.getElementById('cards')
  cards.replaceChildren(
    card('intruders', c.intruders),
    card('blocked', c.blocked),
    card('critical', c.bySeverity.critical, 'crit'),
    card('high', c.bySeverity.high, 'high'),
    card('events', c.events),
  )
  const rows = document.getElementById('rows')
  rows.replaceChildren(...d.intruders.map(rowFor))
  document.getElementById('empty').hidden = d.intruders.length > 0
  document.getElementById('status').textContent = 'mode ' + d.mode + ' \\u00b7 updated ' + new Date(d.generatedAt).toLocaleTimeString()
}

function rowFor(i) {
  const tr = el('tr')
  const worst = el('td'); worst.append(el('span', 'badge ' + i.worst, i.worst))
  const blocked = el('td', 'blocked', i.blocked || '\\u2014')
  tr.append(
    cell('id', i.id), cell('', i.ip), cell('ua', i.userAgents.join(', ')),
    cell('', i.kinds.join(', ')), worst, blocked, cell('', i.events),
    cell('', new Date(i.last).toLocaleString()),
  )
  tr.addEventListener('click', () => openIncident(i.id))
  return tr
}
const cell = (cls, txt) => el('td', cls, txt)

async function openIncident(id) {
  const inc = await getJson(base + '/incident/' + encodeURIComponent(id))
  const body = document.getElementById('inc-body')
  body.replaceChildren()
  document.getElementById('inc-id').textContent = id
  if (!inc || !inc.timeline) { body.append(el('p', null, 'No incident found.')); }
  else {
    document.getElementById('inc-meta').textContent = inc.events + ' events \\u00b7 ' + Math.round(inc.durationMs / 1000) + 's \\u00b7 ' + (inc.blocked || 'not blocked')
    for (const e of inc.timeline) {
      const step = el('div', 'step ' + e.severity)
      step.append(el('div', 'when', new Date(e.at).toLocaleString() + '  \\u00b7  ' + e.action))
      const what = el('div', 'what'); what.append(el('span', 'kind', e.kind + ': ')); what.append(document.createTextNode(e.detail)); step.append(what)
      if (e.evidence) { const pre = el('pre', null, JSON.stringify(e.evidence, null, 2)); step.append(pre) }
      body.append(step)
    }
  }
  document.getElementById('inc').showModal()
}

document.getElementById('inc-close').addEventListener('click', () => document.getElementById('inc').close())
load(); setInterval(load, 4000)
</script>
</body>
</html>
`
