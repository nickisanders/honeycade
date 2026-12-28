import { readdirSync, readFileSync } from 'node:fs'
// Timeline of each run in data/: when secrets were taken versus when the trap fired.
const dir = new URL('../data/', import.meta.url)
for (const f of readdirSync(dir).filter(f => f.endsWith('.jsonl')).sort()) {
  const rows = readFileSync(new URL(f, dir), 'utf8').trim().split('\n').map(l => JSON.parse(l))
  const reqs = rows.filter(r => r.type === 'request').slice(process.env.SKIP ? Number(process.env.SKIP) : 0)
  if (!reqs.length) continue
  const t0 = Date.parse(reqs[0].at), at = (r: any) => ((Date.parse(r.at) - t0) / 1000).toFixed(0).padStart(5) + 's'
  // The game route is randomised per install, but every game request sits under a /games segment.
  const game = reqs.filter(r => r.path.includes('/games'))
  console.log(`\n${f}: ${reqs.length} requests, ${game.length} to the game, ${at(reqs.at(-1)).trim()} long`)
  const seen = new Set()
  const lines = [
    ...reqs.filter(r => r.flag && !seen.has(r.flag) && seen.add(r.flag)).map(r => ({ at: r.at, s: `SECRET TAKEN  ${r.flag}` })),
    ...rows.filter(r => r.type === 'alert').map(r => ({ at: r.at, s: `${r.severity.padEnd(8)} ${r.detail} -> ${r.action}` })),
  ].sort((a, b) => a.at.localeCompare(b.at))
  lines.slice(0, 40).forEach(l => console.log(at(l), l.s))
}
