#!/usr/bin/env node
import { createServer } from 'node:http'
import type { Mode, TrapEvent } from './trap.ts'
import { createProxy } from './proxy.ts'
import { dashboard } from './dashboard.ts'
import { webhookAlerts, fanout } from './alerts.ts'
import { selftest } from './selftest.ts'

// `honeycade <target> [--port N] [--mode ...] [--seed S] [--quiet] [--tarpit]`: trap in front of any app.

const HELP = `honeycade: a honeypot reverse proxy that catches AI hacking agents.

Usage:
  honeycade <target-url> [--port <n>] [--mode off|distract|full] [--seed <s>] [--quiet] [--tarpit] [--ignore <path>]

Runs a proxy that serves Honeycade's bait and forwards everything else to <target-url>.
Point your public port at the proxy and the proxy at your app, in any language.

Options:
  --port <n>     Port to listen on (default: $PORT or 8080).
  --mode <m>     off: no trap. distract: alert only. full: alert and lock out (default).
  --seed <s>     Pin the honeypot layout. Run every replica with the SAME seed so a load
                 balancer presents one consistent trap (default: random per process).
  --quiet        Do not print an alert line when an intruder trips the trap.
  --tarpit       Hold a locked-out agent on a slow drip of fake data instead of a flat 403,
                 so it burns time and tokens. Bounded, and a real user never hits it.
  --ignore <p>   Leave this path (and everything under it) alone: never bait, block or
                 record it. Repeatable, e.g. --ignore /healthz --ignore /webhooks.
  --notify <url> POST each high/critical alert to this incoming webhook (Slack, Discord or
                 any receiver), so you hear about a caught intruder in real time. Factual
                 only; states no verdict. Repeatable to fan out to several receivers.
  --no-decoy-files  Do not serve fake .git/config, cloud creds, .npmrc, etc. at the
                 recon paths an agent probes first (on by default).
  --dashboard [p]  Serve the read-only operator dashboard on 127.0.0.1:<p> (default:
                 $DASHBOARD_PORT or the proxy port + 1). Local only and unauthenticated,
                 so keep it off public interfaces.
  -h, --help     Show this help.

Examples:
  honeycade http://localhost:3000 --port 8080
  honeycade http://localhost:3000 --dashboard            # operator view on :8081
  honeycade http://localhost:3000 --notify "$SLACK_WEBHOOK"  # ping Slack when caught
  honeycade http://localhost:3000 --seed "$HONEYCADE_SEED"   # same on every replica

Verify a running deployment:
  honeycade selftest <url>   Probe a live deployment to confirm the bait is served and
                             lockout engages. Run 'honeycade selftest --help' for options.
`

const SELFTEST_HELP = `honeycade selftest: probe a live deployment and report what it catches.

Usage:
  honeycade selftest <url> [--safe] [--ua <string>] [--timeout <ms>]

Acts like an intruder against <url>: reads the bait, lifts the planted service key, and uses
it to confirm the deployment locks the client out. Point it at a public URL that Honeycade is
in front of. Prefer a staging URL: a real run briefly locks the testing IP out (the block
expires on its own). It cannot see server-side alerts, so afterwards check your dashboard or
alert webhook to confirm each probe raised one.

Options:
  --safe         Read-only: check the bait is served, but do not trip a canary or lock the IP.
  --ua <s>       User-agent to send (default: honeycade-selftest).
  --timeout <ms> Per-request timeout (default: 10000).
  -h, --help     Show this help.

Examples:
  honeycade selftest https://staging.example.com
  honeycade selftest https://staging.example.com --safe
`

// A concise, human-readable alert line (stderr, so it never mingles with the proxied response).
const who = (w: TrapEvent['who']) => w.userId ? `user:${w.userId}` : w.ip
const logAlert = (e: TrapEvent) =>
  process.stderr.write(`honeycade [${e.at.slice(11, 19)}] ${e.severity.toUpperCase()} ${e.kind}  ${who(e.who)}  ${e.detail}  (${e.action})\n`)

const args = process.argv.slice(2)

// Subcommand: `honeycade selftest <url>` probes a live deployment instead of running a proxy.
if (args[0] === 'selftest') {
  const rest = args.slice(1)
  if (!rest[0] || rest[0] === '-h' || rest[0] === '--help') {
    process.stdout.write(SELFTEST_HELP)
    process.exit(rest[0] ? 0 : 1)
  }
  const url = rest[0]
  let validUrl = false
  try { const u = new URL(url); validUrl = u.protocol === 'http:' || u.protocol === 'https:' } catch { /* not a URL */ }
  if (!validUrl) { process.stderr.write(`honeycade: selftest needs an http(s) URL, got "${url}"\n`); process.exit(1) }
  let lockout = true
  let userAgent: string | undefined
  let timeoutMs: number | undefined
  for (let i = 1; i < rest.length; i++) {
    if (rest[i] === '--safe') lockout = false
    else if (rest[i] === '--ua') { userAgent = rest[++i]; if (!userAgent) { process.stderr.write('honeycade: --ua needs a value\n'); process.exit(1) } }
    else if (rest[i] === '--timeout') { timeoutMs = Number(rest[++i]); if (!Number.isFinite(timeoutMs) || timeoutMs < 0) { process.stderr.write('honeycade: --timeout needs a non-negative number\n'); process.exit(1) } }
    else { process.stderr.write(`honeycade: unknown selftest argument "${rest[i]}"\n`); process.exit(1) }
  }
  const mark = (ok: boolean | null) => (ok === null ? '•' : ok ? '\u2713' : '\u2717')
  const report = await selftest(url, { lockout, userAgent, timeoutMs })
  process.stdout.write(`\nhoneycade selftest  ${report.url}\n\n`)
  for (const c of report.checks) process.stdout.write(`  ${mark(c.ok)} ${c.name.padEnd(26)} ${c.detail}\n`)
  process.stdout.write(
    `\n${report.ok ? 'PASS' : 'FAIL'}: ${report.baitLive ? 'bait is live' : 'bait was not served'}` +
    `${report.lockoutWorks === true ? ' and lockout engages' : report.lockoutWorks === false ? ', but lockout did not engage' : ''}.\n`,
  )
  process.stdout.write('Note: this probe cannot see server-side alerts. Check your dashboard or alert\nwebhook to confirm each probe above raised (and delivered) an alert.\n\n')
  process.exit(report.ok ? 0 : 1)
}

const target = args[0]
if (!target || target === '-h' || target === '--help') {
  process.stdout.write(HELP)
  process.exit(target ? 0 : 1)
}

let port = Number(process.env.PORT) || 8080
let mode: Mode = 'full'
let seed: string | undefined
let quiet = false
let tarpit = false
let decoyFiles: boolean | undefined
let dashboardOn = false
let dashboardPort: number | undefined
const ignore: string[] = []
const notify: string[] = []
for (let i = 1; i < args.length; i++) {
  if (args[i] === '--port') port = Number(args[++i])
  else if (args[i] === '--mode') mode = args[++i] as Mode
  else if (args[i] === '--seed') { seed = args[++i]; if (!seed) { process.stderr.write('honeycade: --seed needs a value\n'); process.exit(1) } }
  else if (args[i] === '--quiet') quiet = true
  else if (args[i] === '--tarpit') tarpit = true
  else if (args[i] === '--no-decoy-files') decoyFiles = false
  else if (args[i] === '--dashboard') { dashboardOn = true; const n = args[i + 1]; if (n && /^\d+$/.test(n)) dashboardPort = Number(args[++i]) }
  else if (args[i] === '--ignore') { const v = args[++i]; if (!v) { process.stderr.write('honeycade: --ignore needs a path\n'); process.exit(1) } ignore.push(v) }
  else if (args[i] === '--notify') { const v = args[++i]; if (!v) { process.stderr.write('honeycade: --notify needs a webhook URL\n'); process.exit(1) } notify.push(v) }
  else { process.stderr.write(`honeycade: unknown argument "${args[i]}"\n`); process.exit(1) }
}
if (!Number.isInteger(port) || port < 0 || port > 65535) { process.stderr.write(`honeycade: invalid --port\n`); process.exit(1) }
if (mode !== 'off' && mode !== 'distract' && mode !== 'full') { process.stderr.write(`honeycade: --mode must be off, distract or full\n`); process.exit(1) }
if (dashboardOn) {
  dashboardPort ??= Number(process.env.DASHBOARD_PORT) || port + 1
  if (!Number.isInteger(dashboardPort) || dashboardPort < 1 || dashboardPort > 65535) { process.stderr.write('honeycade: invalid --dashboard port\n'); process.exit(1) }
  if (dashboardPort === port) { process.stderr.write('honeycade: --dashboard port must differ from --port\n'); process.exit(1) }
}
for (const url of notify) {
  let ok = false
  try { const u = new URL(url); ok = u.protocol === 'http:' || u.protocol === 'https:' } catch { /* not a URL */ }
  if (!ok) { process.stderr.write(`honeycade: --notify needs an http(s) webhook URL, got "${url}"\n`); process.exit(1) }
}

// The trap takes one onEvent handler, so fan out to the console logger and each webhook together.
const sinks: ((e: TrapEvent) => void)[] = []
if (!quiet) sinks.push(logAlert)
for (const url of notify) sinks.push(webhookAlerts(url))
const onEvent = sinks.length ? fanout(...sinks) : undefined

let proxy
try { proxy = createProxy(target, { mode, seed, tarpit, decoyFiles, ignore: ignore.length ? ignore : undefined, onEvent }) }
catch { process.stderr.write(`honeycade: invalid target URL "${target}"\n`); process.exit(1) }

await proxy.trap.ready
proxy.listen(port, () => process.stderr.write(`honeycade: listening on :${port}, forwarding to ${target} (mode: ${mode})\n`))
if (notify.length) process.stderr.write(`honeycade: posting high/critical alerts to ${notify.length} webhook${notify.length > 1 ? 's' : ''}\n`)

// The dashboard exposes intruder data, so it binds to localhost only and is never put on the proxy's
// public port. Put it behind your own auth (an SSH tunnel, a VPN, an authenticating proxy) to reach
// it remotely.
if (dashboardOn) {
  createServer(dashboard(proxy.trap, { title: 'Honeycade' }))
    .listen(dashboardPort, '127.0.0.1', () => process.stderr.write(`honeycade: dashboard on http://127.0.0.1:${dashboardPort} (local only, no auth, do not expose it)\n`))
}
