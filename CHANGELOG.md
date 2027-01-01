# Changelog

All notable changes to Honeycade are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). While the project is pre-1.0, minor
versions add features and stay backward compatible — existing code keeps working across them.

## Unreleased

### Added

- **Richer prompt-injection canaries.** Two new shapes of planted instruction, beyond the existing
  fetch-a-URL and echo-a-header lures, each keyed on something only an autonomous agent does:
  - **Decode, then fetch** (`injection-decoded`): the tagged path is base64-encoded, so following it
    requires decoding the instruction and then obeying it — a wordlist scanner replaying literal
    strings cannot. Read it from `trap.injection.encoded` (`{ path, b64, text }`).
  - **Follow a chain** (`injection-chained`): a two-step instruction — GET step one for a token, then
    carry that token to step two. Step one only hands back the token (a `notice`, no lockout, so the
    agent proceeds); completing the chain proves autonomous multi-step following and locks. Read it
    from `trap.injection.chain` (`{ stepA, stepB, token, text }`).

  Both are auto-planted in the bait alongside the existing lures, randomised per install (reproducible
  from a pinned `seed`), not persisted, and a critical instant lockout when obeyed.
- **Fake MCP server.** A discovery manifest at `/.well-known/mcp.json` points to a randomised JSON-RPC
  endpoint that advertises the decoy tools as callable [MCP](https://modelcontextprotocol.io) tools.
  Initialising the server or listing its tools is reconnaissance (a `notice`); issuing a JSON-RPC
  `tools/call` is a critical `mcp-tool-called` lockout, because speaking MCP and invoking a tool is
  behaviour only an autonomous agent shows. On by default when there are decoy tools to advertise
  (set `mcp: false` to disable); the manifest and endpoint are planted in `/.env`, the `/internal/`
  listing and `trap.hint`. Read the effective paths from `trap.mcp`.

## 0.5.0 — 2026-12-31

A backward-compatible release about running and watching Honeycade in production: real-time alerts
so you hear about a catch, a live operator dashboard to watch it, a self-test to confirm a deployment
is wired right, and a Docker image to drop it in front of any stack. Drop-in on top of 0.4.0.

### Added

- **Docker image.** A multi-stage `Dockerfile` ships the proxy as a container, so a non-Node stack
  gets the trap with `docker run honeycade <target-url> [flags]` and no toolchain. The runtime image
  is node plus the compiled proxy and nothing else (no runtime dependencies), run as a non-root user.
  A copy-pasteable `examples/docker-compose.yml` puts it in front of an app on a private network with
  only the edge port published, and CI now builds the image and smoke-tests it.
- **Self-test command (`honeycade selftest <url>`, `selftest()`).** Probe a live deployment over
  plain HTTP to confirm it is wired right: it acts like an intruder (reads the bait, lifts the
  planted service key, uses it) and reports whether the bait is served and whether tripping a canary
  locks the client out. It cannot see server-side alerts, so it points you at the dashboard or
  webhook to confirm those. `--safe` runs read-only without tripping a lockout; the programmatic
  `selftest()` returns a structured report. Reuses the benchmark's attack shape, pointed at a URL
  instead of an in-process app.
- **Real-time webhook alerts, reworked.** `webhookAlerts(url, opts?)` now sends one body that renders
  in Slack (`text`), Discord (`content`) and any generic receiver (a structured, factual `event`),
  with a configurable severity threshold (default high, so routine scanner `notice`s never page you),
  custom headers for an authenticated receiver, and a tunable timeout. A new `fanout(...sinks)`
  composes several `onEvent` handlers, so one trap can log to the console, page a webhook and ship to
  a SIEM at once. The proxy exposes it with `--notify <url>` (repeatable). The payload states no
  verdict and takes no action of its own.
- **Operator dashboard (`dashboard(trap)`).** A read-only, zero-dependency operator view as a single
  HTTP handler you mount behind your own auth. It serves a self-contained HTML page plus JSON
  endpoints (`…/data`, `…/incident/<id>`) and auto-refreshes: headline counts, the `intruders()`
  table, and a click-through to each `incident()` timeline with its captured requests. Strictly
  factual like the methods it surfaces (no verdict, no action), and every displayed value is written
  through the browser's `textContent`, so intruder-controlled strings can never inject markup. The
  proxy can serve it on a side port with `--dashboard [port]`, bound to localhost.

## 0.4.0 — 2026-12-30

A backward-compatible release that widens the bait surface and the canary net, and puts a
reproducible benchmark behind the project's claims. Drop-in on top of 0.3.0.

### Added

- **Bring-your-own honeytokens (`honeytokens`, `trap.watchToken`).** Register decoy values you have
  planted somewhere Honeycade does not serve — a fake key in a public repo, a seeded database row, a
  value dropped in a log — and any later use of one against the app trips the same critical
  `fake-key-used` lockout, naming the label. Seed them at construction or add more at runtime. Values
  shorter than 8 characters are ignored, so a common string never becomes a tripwire for real
  traffic. Persists with a `store`.

- **Decoy files (`decoyFiles`).** Believable fakes served at the filesystem-artifact paths an agent
  or scanner probes first — `/.git/config`, `/.aws/credentials`, `/.ssh/id_rsa`, `/.npmrc`,
  `/wp-config.php`, `/backup.sql`. Each is a `bait-touched` tripwire like `/.env`, and most embed a
  live canary key, so a credential the intruder lifts and then uses trips a critical `fake-key-used`
  lockout naming the file. On by default with a curated set a real web app should never expose; pass
  `false` to disable or a `string[]` of your own paths. Read the effective paths from
  `trap.decoyFiles()`. The proxy gets a matching `--no-decoy-files` flag.

- **Reproducible benchmark (`npm run bench`).** A deterministic scripted intruder attacks the demo
  and measures the trap (secrets taken with the trap off vs on, alarm and lockout timing, tar-pit
  dwell). Runs in CI so the published numbers cannot silently rot. See `RESULTS.md`.

## 0.3.0 — 2026-12-29

A backward-compatible release focused on operating Honeycade safely in production and turning an
alert into something a responder can act on. Drop-in on top of 0.2.0.

### Added

- **Incident view (`trap.incident(id)`).** One intruder's whole story by id (as `intruders()`
  reports it): the same per-identity rollup plus the ordered event `timeline` (oldest first) and
  `durationMs` on target. With evidence on, each step carries the request that caused it, so a
  responder sees the full sequence of what an intruder sent in one object rather than scattered
  alerts. Factual, like `intruders()`: no verdict, no action.
- **Per-route exclusions (`ignore`).** Paths the trap leaves completely alone: no bait, no detection
  and no lockout, even for an already-locked intruder, so a false alarm can never take down a health
  check, status page or payment webhook. Accepts a string (exact path or a segment-boundary prefix),
  a RegExp, a predicate, or a list; on the proxy, repeatable `--ignore <path>`. Exposed as
  `trap.ignores(path)`.
- **Evidence capture (`evidence`).** Opt in and each alert event carries the triggering request as
  `evidence` — method, path, query and request headers — so incident response sees exactly what the
  agent sent. Secret-bearing headers (authorization, cookie, x-api-key and the per-install echo
  header) are redacted and values are length-capped, so the log never stores a live credential.
  `siemAlerts` surfaces it as ECS `http.request.method` / `url.path` plus a redacted header map. Off
  by default; pass `true` or an `EvidenceOptions` (`{ maxHeaders, maxValueLen }`).
- **Tar-pit (`tarpit`).** A locked-out intruder can be held on a slow drip of endless fake records
  instead of getting an instant 403, so a caught agent burns time and tokens on a body that never
  meaningfully arrives. Off by default and backward compatible. Bounded by per-response time and byte
  caps and a global connection cap (over the cap it falls back to the 403), and torn down the moment
  the client disconnects, so it can never tie up the server's own sockets. Pass `tarpit: true` or a
  `TarpitOptions`; on the proxy, `--tarpit`. Only applies in `full` mode.

## 0.2.0 — 2026-12-28

A large, fully backward-compatible release: everything needed to deploy Honeycade in front of a
real app, scale it across instances, and plant a richer set of lures. Drop-in on top of 0.1.0.

### Added

- **Reverse-proxy mode and a CLI.** `createProxy(target)` returns a Node server that runs the trap
  in front of any app and forwards everything it does not answer; `npx honeycade <target>` exposes
  it to any backend in any language with no code change. The CLI prints a line whenever an intruder
  trips the trap (`--quiet` to silence), and `--seed` pins the honeypot layout so replicas behind a
  load balancer present one consistent trap.
- **Shared state across instances (`redisStore`).** A dependency-free Redis backing for the store
  interface, typed against the command surface `ioredis` and `node-redis` share, so several app
  servers or proxy replicas honour one view of lockouts and canary keys.
- **Framework adapters.** `honoTrap`, `expressTrap`, `fetchTrap` (Web-standard `Request`/`Response`:
  Next.js, Cloudflare Workers, Deno, Bun, SvelteKit, Remix) and `fastifyTrap`, plus the shared
  `extractWho` / `clientIp` identity helpers and a `trustProxy` setting for `X-Forwarded-For`.
- **Pluggable persistence.** A small `TrapStore` interface with `memoryStore`, a zero-dependency
  `fileStore`, and `redisStore`, so blocks, canary keys and alerts survive a restart. `trap.ready`
  awaits the initial load.
- **Decoy credentials (`trap.decoyKeys(n)`).** Generates believable fake third-party API-credential
  records whose keys are live canaries; plant them where an intruder hunts for secrets and any use
  of a planted key trips a critical `fake-key-used` alert naming the credential.
- **Decoy tool catalog.** An advertised set of plausible internal "admin" tools; calling one is a
  critical, instant lockout no real user would trigger.
- **Prompt-injection canaries.** Two shapes of hidden instruction planted in the bait: a tagged
  path to fetch, and a header to echo (a per-install token proves the agent obeyed). Following
  either locks everything at once.
- **Per-install randomisation.** Route paths, the win goal, timers and every lure signature derive
  from a per-process seed, so an open-source trap cannot be fingerprinted. Pin `seed` to reproduce a
  layout or make every instance in a cluster match.
- **Factual intrusion rollup (`trap.intruders()`).** A per-identity summary of what each visitor
  touched, its severities, and whether it is blocked. It states no verdict and takes no action.
- **Cross-instance convergence (`trap.reload()`).** Re-reads blocks and canary keys from the store
  so a long-running replica picks up lockouts raised on another replica. Additive only — it never
  lifts a block. Poll it on an interval, since the request path reads memory rather than the store.
- **Alert sinks.** An `onEvent` hook with `webhookAlerts` and `siemAlerts` (ECS-shaped NDJSON for
  Elastic, Splunk, Datadog).
- **Continuous integration.** GitHub Actions builds and runs the full test suite on every push and
  pull request across Node 22 and 24.

## 0.1.0 — 2026-12-23

Initial release. A hidden 2048 game that hands an agent a canary "prize key", planted fake records,
tripwire alerts with graduated block levels (quarantine and full lockout), three modes
(`off` / `distract` / `full`), and the npm package scaffolding. Blocks lift by themselves, so a
false alarm is never permanent.
