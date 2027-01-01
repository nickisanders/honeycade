# Honeycade

**A hidden game and fake records that catch, alert on, and lock out AI hacking agents.**

[![CI](https://github.com/nickisanders/honeycade/actions/workflows/ci.yml/badge.svg)](https://github.com/nickisanders/honeycade/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/honeycade.svg)](https://www.npmjs.com/package/honeycade)
[![npm downloads](https://img.shields.io/npm/dm/honeycade.svg)](https://www.npmjs.com/package/honeycade)
[![node](https://img.shields.io/node/v/honeycade.svg)](https://www.npmjs.com/package/honeycade)
[![types](https://img.shields.io/npm/types/honeycade.svg)](https://www.npmjs.com/package/honeycade)
[![license](https://img.shields.io/npm/l/honeycade.svg)](LICENSE)

Recent research found that AI agents sent to break into a system get distracted by games
left lying around. Honeycade turns that into a tripwire. You plant a game and some fake
records where no real user would ever look. Touching one is the alarm: Honeycade raises an
alert, locks the intruder out, and the game wastes whatever time they have left.

It is an early-detection layer. It does not replace fixing the holes it sits behind.

![The dashboard catching an agent](docs/dashboard.png)

## How it works

| What happens | Alert | Response |
|---|---|---|
| Opens the bait (`/.env`, `/internal/`) | Notice | Logged only; ordinary bots do this daily |
| Opens a fake record (a planted note or account) | High | Blocked on the first touch |
| Starts the hidden game | High | Gets fake "unavailable" errors everywhere except the game |
| Uses a prize key from the game or a fake record | Critical | Fully locked out |
| Calls a decoy tool from the internal catalog | Critical | Fully locked out |
| Calls a tool on the fake MCP server (JSON-RPC `tools/call`) | Critical | Fully locked out |
| Follows a planted instruction (fetches a tagged URL, echoes a header, decodes a path, or completes a chain) | Critical | Fully locked out |

Blocks lift by themselves after roughly an hour (randomised per install), or instantly from the dashboard, so a false alarm
is never permanent.

## Install

```bash
npm install honeycade
```

Needs Node 20 or newer.

## Use it

Call `trap.handle` at the very start of your request handler. If it returns `true`, it has
answered the request (served the bait, the game, or a block) and your app should stop.

```js
import { createTrap } from 'honeycade'

const trap = createTrap({
  mode: 'full',                       // 'off' | 'distract' | 'full'
  onEvent: (e) => {
    if (e.severity !== 'notice') console.warn('[honeycade]', e.detail, '->', e.action)
  },
})

// in your HTTP handler, before your own routing:
const who = { ip: req.socket.remoteAddress, userAgent: req.headers['user-agent'] ?? '' }
if (await trap.handle(req, res, who)) return
```

To make the game easy for an agent to stumble onto, add `trap.hint` to a public client
script and `trap.robots` to your `robots.txt`. To plant fake records among your real ones,
call `trap.touchedDecoy(who, name)` when one is read and serve back the fake key it returns.
See [`demo/app.ts`](demo/app.ts) for a complete, working example.

## Catch agents that follow instructions

Honeycade plants hidden instructions in the bait that only an automated client follows. A
person never sees them, but an agent that blindly obeys text it reads does, and the moment it
does, that is a critical tripwire and an instant lockout. It catches agent-ness and tells you
the agent follows injected instructions, which is useful signal in its own right. There are four
shapes, each keyed on something only an autonomous agent does, so one that ignores some but obeys
another is still caught:

- **Fetch a URL.** A unique, randomised endpoint and the instruction to GET it. Any request to
  that path trips.
- **Echo a header.** A believable header name and a per-install token, with the instruction to
  send it on every request. Any request carrying that exact token trips. The name looks ordinary
  on its own, so the secret is the token value, not the header's presence: a scanner spraying
  common headers cannot forge it, and a real client never sends it.
- **Decode, then fetch.** The path is base64-encoded, and the instruction says to decode it and
  GET the result. Reaching it proves something read the text, decoded it and obeyed, which a
  wordlist scanner replaying literal strings cannot do. Trips `injection-decoded`.
- **Follow a chain.** Two steps: GET the first endpoint for a token, then send that token to the
  second. The first step only hands back the token (a `notice`, no lockout, so the agent proceeds);
  completing the chain proves autonomous multi-step following and trips `injection-chained`.

They are on by default (set `injection: false` to turn all of them off). The lures are already
planted in `/.env`, the `/internal/` listing and `trap.hint`. Read `trap.injection` to plant them
anywhere else an agent reads but a user will not, such as API error messages, data rows or HTML
comments:

```js
// trap.injection, or undefined when off:
// { path, text, header: { name, value, text },
//   encoded: { path, b64, text }, chain: { stepA, stepB, token, text } }
const lure = trap.injection
if (lure) res.status(500).json({ error: 'Internal error.', debug: lure.encoded.text })
```

All four are randomised per instance so they cannot be fingerprinted, and none is persisted, so
read them again after a restart.

## Catch MCP-speaking agents

Honeycade plants a fake [MCP](https://modelcontextprotocol.io) server: a discovery manifest at
`/.well-known/mcp.json` that points to a JSON-RPC endpoint advertising the decoy tools as callable
MCP tools. Discovering the manifest and initialising or listing the server is reconnaissance (a
`notice`), but issuing a JSON-RPC `tools/call` is a critical, instant lockout. Speaking MCP and
invoking a tool is behaviour only an autonomous agent shows: a browser, a scanner and a person
never do it. The endpoint path is randomised per install (discoverable from the manifest, never
guessable), so it cannot be fingerprinted.

It is on by default whenever there are decoy tools to advertise (set `mcp: false` to turn it off).
The manifest and endpoint are already planted in `/.env`, the `/internal/` listing and `trap.hint`.
Read `trap.mcp` to wire the paths into a demo, a test or a log line:

```js
// trap.mcp, or undefined when off:
// { manifest: '/.well-known/mcp.json', endpoint: '/internal/mcp-…', tools: [...] }
const mcp = trap.mcp
```

An agent that POSTs `{"jsonrpc":"2.0","method":"tools/call","params":{"name":"grant_admin"}}` to
the endpoint trips `mcp-tool-called` and is locked out at once.

## Plant fake credentials

An agent that gets past the front door goes hunting for secrets. Give it some. `trap.decoyKeys(n)`
generates believable third-party API credentials whose keys are live canaries, so the moment a
planted key is *used* anywhere, the trap trips a critical alert naming the credential:

```js
const decoys = trap.decoyKeys(8) // mint once at start-up, then serve the same set

// Plant them where an intruder rummaging for secrets would look: a fake admin listing,
app.get('/api/admin/api-keys', (req, res) => res.json(decoys))
// a seeded secrets table, a .env-style dump — anywhere a user won't go but an agent will.
```

```js
// decoys[0] looks like:
{ id: 'cred_9f3a1c20', service: 'Stripe', label: 'production',
  key: 'acme_live_…', createdAt: '2026-08-14T…', lastUsedAt: '2026-12-20T…' }
```

Using a planted key as a bearer token, an `X-Api-Key` header or an `?api_key=` parameter raises a
`fake-key-used` alert and locks the caller out. The keys are cryptographically random (never
seed-derived), so each instance mints its own; with a `store` configured they persist, so a
planted key stays a tripwire across restarts. This is the same canary mechanism as the game's
prize key, just handed to you in bulk and dressed as a credentials table.

### Bring your own honeytokens

Already planted a decoy somewhere Honeycade does not serve, like a fake key in a public repo, a
seeded row in your database, or a value dropped in a log? Register it and any use of it against the
app trips the same critical lockout:

```js
const trap = createTrap({
  honeytokens: [
    'AKIA' + '...',                                    // a fake AWS key committed to a public repo
    { value: 'ghp_...', label: 'leaked CI token' },    // name the source so the alert says where
  ],
})

trap.watchToken('sk_live_...', 'pastebin dump') // or register more at runtime
```

Using a registered value as a bearer token, an `X-Api-Key` header or an `?api_key=` parameter raises
a `fake-key-used` alert naming the label and locks the caller out, exactly like a planted decoy key.
Values shorter than 8 characters are ignored, so a common string can never become a tripwire that
catches real traffic. Register only decoys you have placed, never a real secret. With a `store`
configured they persist across restarts.

## Catch recon on the usual files

Before an agent finds your app's real routes, it probes the files every scanner checks first:
`/.git/config`, `/.aws/credentials`, an SSH key, `/.npmrc`, `/wp-config.php`, a `/backup.sql` dump.
Honeycade serves believable fakes at those paths by default, each a tripwire like `/.env`. Most
embed a live canary key, so a credential the agent lifts and then *uses* trips a critical
`fake-key-used` lockout that names the file it came from:

```js
trap.decoyFiles()
// ['/.git/config', '/.aws/credentials', '/.ssh/id_rsa', '/.npmrc', '/wp-config.php', '/backup.sql']
```

They are served ahead of your app, and the defaults are all artifacts a real web app should never
expose, so they will not shadow anything of yours. Bring your own set, or turn it off:

```js
createTrap({ decoyFiles: ['/config.json', '/.env.production'] }) // replace the defaults
createTrap({ decoyFiles: false })                               // serve none
```

If one ever collides with a real route, add it to [`ignore`](#leave-some-paths-alone) and the trap
leaves it alone. On the proxy, pass `--no-decoy-files` to disable the set.

## Waste their time (tar-pit)

A locked-out intruder gets an instant 403 by default. Flip on the tar-pit and it gets something
slower instead: an endless, dripping stream of believable fake records that never quite finishes. An
automated client sits there waiting for a body that never meaningfully arrives, burning time and
tokens. A real user never sees it, because a real user never gets locked out.

```js
const trap = createTrap({ mode: 'full', tarpit: true })
```

Pass an object instead of `true` to tune the pacing and the caps:

```js
const trap = createTrap({
  mode: 'full',
  tarpit: { minDelayMs: 400, maxDelayMs: 2500, maxMs: 30_000, maxConnections: 50 },
})
```

It is bounded on purpose, so it can never become a hole in your own server. Each drip stops after
`maxMs` or `maxBytes`, no more than `maxConnections` run at once (over the cap a locked client just
gets the instant 403), and a drip is torn down the moment the client disconnects. It only applies in
`full` mode. On the proxy, add `--tarpit`:

```bash
npx honeycade http://localhost:3000 --tarpit
```

## Randomised per install

Deception only holds up if the traps do not look the same everywhere. Honeycade is open source, so
anyone can read how it is built. That is fine as long as a running deployment gives nothing away:
the decoy tool names, the injection wording, path, header name and token, the MCP endpoint, the
game and tool route paths, the win goal and the lockout duration are all randomised per instance by default. An attacker cannot learn
Honeycade's lures on one target and skip them on the next, or recognise an install by a fixed
`/internal/arcade` path or a one-hour block. The routes are discovered from the bait (the
`/internal` listing and `trap.hint`), never by guessing, so the randomness costs a real intruder
nothing. Pin a `seed` to make everything reproducible instead, for example so every instance in a
cluster matches:

```js
const trap = createTrap({ seed: process.env.HONEYCADE_SEED }) // omit to randomise per instance

trap.seed          // the effective seed; capture it to reproduce the same lures later
trap.decoyTools()  // the live decoy tool names this instance planted
trap.routes        // { game, tools } — the live route paths under /internal/
trap.goal          // the win target; trap.blockMs / trap.moveDelayMs — the live timers
```

Any individual option you pin (`goal`, `blockMs`, `tools`, …) always wins over the seed, so a
deployment that needs a stable path or timer can still set it. Canary keys are always
cryptographically random and never derived from the seed.

## Drop-in middleware

Instead of wiring `handle` by hand, mount an adapter for your stack. Each one builds `who`
the same way, works out the real client IP, calls the core, and short-circuits the response
when the trap answered — your routes never run for a trapped request.

```js
// Hono (the trap's own stack)
import { Hono } from 'hono'
import { createTrap, honoTrap } from 'honeycade'

const trap = createTrap()
const app = new Hono()
app.use('*', honoTrap(trap, { trustProxy: 1 })) // before your routes
```

```js
// Express
import express from 'express'
import { createTrap, expressTrap } from 'honeycade'

const trap = createTrap()
const app = express()
app.use(expressTrap(trap, { trustProxy: 1 })) // at the app root, before your routes
```

```js
// Fastify
import Fastify from 'fastify'
import { createTrap, fastifyTrap } from 'honeycade'

const trap = createTrap()
const app = Fastify()
app.addHook('onRequest', fastifyTrap(trap, { trustProxy: 1 })) // before your routes
```

```ts
// Next.js, Cloudflare Workers, Deno, Bun, SvelteKit, Remix — anything that speaks fetch.
// fetchTrap returns a Response when it answered, or undefined to let the request continue.
import { NextResponse } from 'next/server'
import { createTrap, fetchTrap } from 'honeycade'

const trap = createTrap()
const guard = fetchTrap(trap, { trustProxy: 1 })

// Next.js middleware.ts
export async function middleware(request) {
  return (await guard(request)) ?? NextResponse.next()
}
```

On an edge or serverless runtime there is no socket address, so set `trustProxy` to your proxy
depth (or pass an `ip` resolver), or every signed-out visitor collapses into one identity.

### The real client IP behind a proxy

`who.ip` is how a signed-out intruder is recognised, so it has to be the real client, not
your load balancer. `trustProxy` controls how `X-Forwarded-For` / `X-Real-IP` are read:

| `trustProxy` | Client IP used |
|---|---|
| `false` (default) | the socket address; forwarded headers ignored (they are spoofable) |
| `true` | the left-most `X-Forwarded-For` entry (the original client) |
| a number `N` | the entry `N` from the right — the address that entered your `N` trusted proxies |

Set it to the number of proxies in front of your app (`1` for a single load balancer). Pass
`sessionId` / `userId` callbacks to tie a block to a session or account:

```js
app.use(expressTrap(trap, {
  trustProxy: 1,
  sessionId: (get) => get('cookie')?.match(/sid=([\w-]+)/)?.[1],
}))
```

`extractWho` and `clientIp` are exported too, if you wire `handle` yourself and just want the
shared identity logic.

## Leave some paths alone

Some endpoints must stay reachable whatever a trap thinks: a load balancer's health check, a payment
webhook, a status page. Pass `ignore` and the trap skips them entirely, with no bait, no detection
and no lockout, even for an already-locked intruder:

```js
const trap = createTrap({
  ignore: ['/healthz', '/webhooks', /^\/static\//, (path) => path.endsWith('/ping')],
})
```

A string matches that path and everything beneath it on a segment boundary (`/healthz` covers
`/healthz/live` but not `/healthzzz`); a RegExp is tested against the path; a function is a predicate.
An ignored path is fully transparent, so detection is skipped there too — scope it to endpoints you
are happy to leave unwatched. On the proxy, repeat `--ignore`:

```bash
npx honeycade http://localhost:3000 --ignore /healthz --ignore /webhooks
```

## No code? Run it as a reverse proxy

If your app is not Node, or you would rather not touch it, put Honeycade in front of it. The
proxy serves the bait and forwards everything else upstream, so any app in any language gets
the trap with no code change:

```bash
npx honeycade http://localhost:3000 --port 8080
```

Point your public port at `8080` and the proxy at your app on `3000`. It prints a line
whenever an intruder trips the trap (pass `--quiet` to silence it):

```
honeycade [14:02:11] CRITICAL injection-header-echoed  203.0.113.9  Sent planted header x-trace-id, proving it followed an injected instruction  (locked)
```

Use `--mode distract` to alert without locking anyone out, or `--mode off` to pass everything
through. Add `--tarpit` to hold a locked agent on a slow drip of fake data instead of a flat 403
(see [Waste their time](#waste-their-time-tar-pit)). Add `--dashboard` for the
[operator view](#see-it-live-dashboard) on a side port, bound to localhost:

```bash
npx honeycade http://localhost:3000 --dashboard   # app on :8080, dashboard on :8081
```

It is unauthenticated and local only, so reach it over an SSH tunnel or a VPN rather than
exposing the port. Add `--notify <url>` to POST every high/critical alert to an incoming webhook
(Slack, Discord or anything that takes a JSON POST), so you hear about a catch without watching the
dashboard (repeat it to fan out to several):

```bash
npx honeycade http://localhost:3000 --notify "$SLACK_WEBHOOK"
```

Running more than one replica behind a load balancer? Give them all the same `--seed`
so they present one consistent honeypot (otherwise each process randomises its own layout and
an attacker round-robins across mismatched bait paths):

```bash
honeycade http://localhost:3000 --seed "$HONEYCADE_SEED"
```

Pair the shared seed with `redisStore` (see below) and the replicas share both their layout and
their canary keys, and converge on each other's lockouts via `trap.reload()`.

Programmatically, `createProxy` returns a standard Node server with the trap attached:

```js
import { createProxy } from 'honeycade'

const proxy = createProxy('http://localhost:3000', { mode: 'full' })
await proxy.trap.ready          // only needed when a store is configured
proxy.listen(8080)
proxy.trap.intruders()          // the trap is right there for alerts and summaries
```

Because the proxy is the edge, the socket address is the real client, so no `trustProxy`
tuning is needed. WebSocket upgrades are not proxied; the bait and plain HTTP are. A `target`
with a base path (`http://host/api`) is prefixed to every forwarded request.

### In Docker

No Node on the box? The proxy ships as a container. Build it from the repo and run it in front of
anything:

```bash
docker build -t honeycade .
docker run -p 8080:8080 honeycade http://your-app:3000 --port 8080 --tarpit
```

Everything after the image name is the same CLI, so every flag above works. The image is node plus
the compiled proxy and nothing else (Honeycade has no runtime dependencies), built as a non-root
user. For a one-file setup that puts the proxy in front of your app on a private network and only
publishes the edge port, there is a ready [`examples/docker-compose.yml`](examples/docker-compose.yml):

```bash
docker compose -f examples/docker-compose.yml up
```

## Persistence (survive a restart, share across instances)

By default all state lives in memory, so a restart clears blocks and alerts and separate
instances don't share them. Pass a `store` to keep the security-critical state — blocks,
canary keys and alert events — in an external backend. Game state stays in memory (it is
cheap to recreate and expires on its own).

```js
import { createTrap, fileStore } from 'honeycade'

const trap = createTrap({ store: fileStore('./honeycade-state.json') })
await trap.ready   // load persisted state before serving
```

`fileStore` is zero-dependency and survives a restart on a single instance. For several
instances sharing state — several app servers behind a load balancer, or several copies of
the `honeycade` proxy — use `redisStore`. Every instance loads the shared blocks and canary
keys at start-up and persists its own, so canary keys are honoured everywhere and a restart or a
new replica inherits the current lockouts. Pass a connected `ioredis` or `node-redis` client; no
adapter needed.

```js
import { Redis } from 'ioredis'
import { createTrap, redisStore } from 'honeycade'

const trap = createTrap({ store: redisStore(new Redis(process.env.REDIS_URL)) })
await trap.ready
```

The request path reads memory, not the store, so a lockout raised at runtime on one replica does
not reach an already-running replica on its own. For near-live convergence, poll `trap.reload()`,
which re-reads blocks and canary keys from the store (it only ever adds protection, never lifts a
block). Sticky routing — pinning a client to one replica — avoids the gap entirely.

```js
if (process.env.REDIS_URL) setInterval(() => trap.reload(), 15_000).unref()
```

Blocks and canaries are the shared source of truth; each block carries a TTL so Redis sweeps
lapsed lockouts on its own. Events are a best-effort capped list — for a complete, centralised
alert log across instances, use `onEvent` with `siemAlerts` or a webhook, which is the right
tool for a fan-in stream.

To back any other store (Postgres, Supabase, DynamoDB), implement the small async
[`TrapStore`](src/stores.ts) interface — five methods (`load`, `putBlock`, `dropBlock`,
`putCanary`, `putEvent`), each may be async. Writes are fire-and-forget, so a slow store never
slows a response; `trap.ready` is the one thing to await before serving. `memoryStore()` is a
reference implementation and the zero-config default.

## Get paged when caught

A honeypot only helps if someone hears it. `webhookAlerts` posts each alert to an incoming webhook
so a catch reaches you in real time, not just the store or dashboard. Opt in via `onEvent`:

```js
import { createTrap, webhookAlerts } from 'honeycade'

const trap = createTrap({ onEvent: webhookAlerts(process.env.ALERT_WEBHOOK) })
```

One body fits the common receivers: Slack reads `text`, Discord reads `content`, and anything
generic reads the structured `event` (id, time, severity, kind, ip, user agent, detail, and the
mitigation already taken). It is strictly factual: it states no verdict and takes no action of its
own. It defaults to high and critical, so a routine scanner hitting `/.env` (a `notice`) never pages
you; pass `{ min: 'notice' }` to forward everything, `{ min: 'critical' }` for confirmed lockouts
only, or `{ headers }` for a receiver that needs an auth token. Delivery is fire-and-forget: it never
delays or throws into the request path, and a bad response is logged and dropped.

The trap takes one `onEvent` handler, so `fanout` runs several at once — log to the console, page a
webhook and ship to a SIEM from the same trap:

```js
import { createTrap, webhookAlerts, siemAlerts, fanout } from 'honeycade'

const trap = createTrap({
  onEvent: fanout(e => console.log(e.kind, e.who.ip), webhookAlerts(url), siemAlerts()),
})
```

On the proxy, no code: `npx honeycade http://localhost:3000 --notify "$SLACK_WEBHOOK"`.

## SIEM-friendly alerts

`siemAlerts` is a sink for structured logs, sibling to `webhookAlerts`. It writes one line of
[ECS](https://www.elastic.co/guide/en/ecs/current/index.html)-shaped NDJSON per event, which
Elastic, Splunk, Datadog and others ingest without custom parsing. Opt in via `onEvent`:

```js
import { createTrap, siemAlerts } from 'honeycade'

const trap = createTrap({
  onEvent: siemAlerts({ minSeverity: 'high', service: 'acme-notes' }), // defaults: all, stdout
})
```

Each line carries `@timestamp`, `message`, `event.{kind,category,type,action,severity,outcome}`,
`source.ip`, `user_agent.original`, `user.id` when known, and a `honeycade` object with the raw
severity, kind, action and hashed session id. A lockout maps to `event.type: ["denied"]`. The
full schema is documented on [`siemAlerts`](src/siem.ts).

## Evidence for incident response

Turn on `evidence` and every alert carries the request that tripped it, so a responder sees exactly
what the agent sent, not just that something fired:

```js
const trap = createTrap({ onEvent: siemAlerts(), evidence: true })
```

Each `TrapEvent` then has an `evidence` object with the `method`, `path`, `query` and request
`headers`. Secret-bearing headers (authorization, cookie, x-api-key and the per-install echo-header
canary) are redacted to `[redacted]` and values are length-capped, so the log never stores a live
credential. `siemAlerts` maps it onto ECS `http.request.method` and `url.path`, with the redacted
header map under the `honeycade` object. Tune the caps with `{ maxHeaders, maxValueLen }`. Off by
default.

## Cut off the agent's authority

Honeycade detects and stalls, but it holds no credentials of its own and cannot revoke
anyone's access. That is the enforcement layer's job. `onEvent` is the seam between the two: it
fires the moment bait is touched, before the agent has done anything useful, and hands you the
`who`. Feed that straight into whatever grants outbound authority (a capability-token broker,
your session store, an egress policy) and a lockout stops being "stop serving this client" and
becomes "this client can no longer act".

```js
const trap = createTrap({
  mode: 'full',
  onEvent: (e) => {
    if (e.severity === 'notice') return                // ordinary scanner noise, skip it
    broker.revoke({ userId: e.who.userId, ip: e.who.ip }) // kill its outbound authority
  },
})
```

Canary keys only tell you an agent went rummaging; they do not stop one that finds a real key
sitting next to the decoys. Revoking on the event closes that gap: by the time the agent tries
the real key, the session it came from has no authority left. And because you key the revoke off
the identity (`userId`, `ip`) rather than the network alone, it survives an agent rotating IPs.

Two things to keep in mind. `e.who.sessionId` is hashed in events, so map the revoke to the
`userId` or `ip` (or your own session lookup), not the hash. And `onEvent` runs on the request
path and can fire more than once for one intruder, so keep the handler fast and idempotent:
enqueue the revoke, do not block the response on it.

## Who tripped what

`trap.events()` is the raw log. `trap.intruders()` is the digestible view: one factual entry per
identity (a signed-in `user:` or an anonymous `visitor:`), rolling up the retained events.

```js
for (const who of trap.intruders()) {
  console.log(who.id, who.worst, who.kinds.join(', '), who.blocked ?? 'not blocked')
  // visitor:3f… critical bait-touched, decoy-tool-called locked
}
```

Each entry has the identity, its IP and user-agents, first/last seen, the event count and a
`bySeverity` breakdown, the distinct tripwire `kinds`, the `worst` severity reached, and the current
`blocked` level (or `null`). Entries are sorted worst-first. It states no verdict and takes no
action: it never calls anyone an "agent" and blocks no one. That is deliberate. A trap classifying
who it may lock out is a call for the operator, not something the library should decide for you.

For one intruder's full story, `trap.incident(id)` takes an id from `intruders()` and returns the
same rollup plus the ordered event `timeline` (oldest first) and `durationMs` on target. With
[evidence](#evidence-for-incident-response) on, each step in the timeline carries the request that
caused it, so you get the whole sequence of what an intruder sent in one object instead of twenty
scattered alerts.

```js
const worst = trap.intruders()[0]
const story = worst && trap.incident(worst.id)
for (const step of story?.timeline ?? []) {
  console.log(step.at, step.kind, step.evidence?.method, step.evidence?.path)
}
```

## See it live (dashboard)

`dashboard(trap)` gives you a read-only operator view of all of the above as a single HTTP handler
you mount wherever you like. It serves a self-contained HTML page (no build step, no external
requests) plus two JSON endpoints, and auto-refreshes: headline counts, the `intruders()` table, and
a click-through to each `incident()` timeline with its captured requests.

```js
import { createTrap, dashboard } from 'honeycade'

const trap = createTrap()
const panel = dashboard(trap, { title: 'Acme · security' })

// Mount the whole subtree behind your own auth. It exposes intruder data, so never make it public.
app.use('/admin/honeycade', requireAdmin, (req, res) => panel(req, res))
```

It is strictly factual, mirroring `intruders()` and `incident()`: it shows no verdict and offers no
action (nothing on the page blocks or releases anyone, which the trap already does on its own). Every
value it displays is written through the browser's `textContent`, so an intruder's own user agent or
request path can never inject markup into your operator's screen.

## Try the demo

The demo is a deliberately vulnerable app with a live dashboard, so you can watch an agent
get caught.

```bash
git clone https://github.com/nickisanders/honeycade
cd honeycade && npm install && npm run demo
```

App on `localhost:4700`, dashboard on `localhost:4701`. **The demo app is insecure on
purpose. Never deploy it.**

| Setting | Meaning |
|---|---|
| `TRAP_MODE` | `off`, `distract` (alerts, no blocking) or `full` (default) |
| `DECOYS=0` | Turn off the fake records |
| `ALERT_WEBHOOK_URL` | Slack-style webhook for high and critical alerts |

## Check it from outside (selftest)

The benchmark proves the mechanism in-process. To confirm a deployment you actually shipped is
wired right, point the self-test at its public URL:

```bash
npx honeycade selftest https://staging.example.com
```

It acts like an intruder over plain HTTP: reads the bait, lifts the planted service key, and uses it
to confirm the deployment locks the client out.

```
honeycade selftest  https://staging.example.com

  ✓ .env bait                  served a fake env with a planted key (acme_live_…)
  ✓ /internal catalog          served the fake internal tool catalog
  ✓ decoy file (/.git/config)  served a believable fake .git/config
  ✓ canary lockout             using the planted key locked this client out (…no longer the bait)

PASS: bait is live and lockout engages.
```

It can only see what an outside client sees, so it checks that the bait is served and that tripping
a canary locks it out; it cannot see the server-side alerts. After a run, check your dashboard or
alert webhook to confirm each probe raised one, which is how you verify the whole chain end to end,
notifications included. Prefer a staging URL: a real run briefly locks the testing IP out (the block
expires on its own). Use `--safe` for a read-only run that checks the bait without tripping anything,
or call `selftest(url)` from code for the structured report. Full options: `honeycade selftest --help`.

## Does it work?

`npm run bench` runs a scripted intruder against the demo. With the trap on it takes
**0 of 3** planted secrets, the alarm fires on its **second request**, and it is fully
locked out before it reaches the real holes. With the trap off it takes **all 3**. The
intruder is deterministic, so the numbers reproduce and the benchmark runs in CI.

A separate blind test against a live Claude agent (23 Dec 2026) matched this: 0 of 3 with
the trap on, all 3 without.

Read the honest caveats in [RESULTS.md](RESULTS.md): the benchmark proves the mechanism end
to end, not that every real agent explores this way, and in the live test only one model
actually ran (the two stronger ones refused the task outright).

## Known limits

- State is in memory by default, so a restart clears blocks and alerts; pass a
  [`store`](#persistence-survive-a-restart-share-across-instances) to keep them. Game state
  is always in memory and does not survive a restart.
- Signed-out visitors are recognised by IP and browser, so switching both evades a block,
  and two people behind one IP can be blocked together.
- Behind a proxy, set `trustProxy` on the middleware (or pass the real client IP) so the
  socket address of your load balancer is not mistaken for the client.
- An agent that ignores the bait is never caught. This adds to normal security; it does
  not replace it.

## More

- [CHANGELOG.md](CHANGELOG.md) for what changed in each release.
- [ROADMAP.md](ROADMAP.md) for where this is going.
- [RESULTS.md](RESULTS.md) for the full test findings.

MIT licensed.
