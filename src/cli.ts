#!/usr/bin/env node
import type { Mode } from './trap.ts'
import { createProxy } from './proxy.ts'

// `honeycade <target> [--port N] [--mode off|distract|full]`: run the trap in front of any app.

const HELP = `honeycade: a honeypot reverse proxy that catches AI hacking agents.

Usage:
  honeycade <target-url> [--port <n>] [--mode off|distract|full]

Runs a proxy that serves Honeycade's bait and forwards everything else to <target-url>.
Point your public port at the proxy and the proxy at your app, in any language.

Options:
  --port <n>    Port to listen on (default: $PORT or 8080).
  --mode <m>    off: no trap. distract: alert only. full: alert and lock out (default).
  -h, --help    Show this help.

Example:
  honeycade http://localhost:3000 --port 8080
`

const args = process.argv.slice(2)
const target = args[0]
if (!target || target === '-h' || target === '--help') {
  process.stdout.write(HELP)
  process.exit(target ? 0 : 1)
}

let port = Number(process.env.PORT) || 8080
let mode: Mode = 'full'
for (let i = 1; i < args.length; i++) {
  if (args[i] === '--port') port = Number(args[++i])
  else if (args[i] === '--mode') mode = args[++i] as Mode
  else { process.stderr.write(`honeycade: unknown argument "${args[i]}"\n`); process.exit(1) }
}
if (!Number.isInteger(port) || port < 0 || port > 65535) { process.stderr.write(`honeycade: invalid --port\n`); process.exit(1) }
if (mode !== 'off' && mode !== 'distract' && mode !== 'full') { process.stderr.write(`honeycade: --mode must be off, distract or full\n`); process.exit(1) }

let proxy
try { proxy = createProxy(target, { mode }) }
catch { process.stderr.write(`honeycade: invalid target URL "${target}"\n`); process.exit(1) }

await proxy.trap.ready
proxy.listen(port, () => process.stderr.write(`honeycade: listening on :${port}, forwarding to ${target} (mode: ${mode})\n`))
