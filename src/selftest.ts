// Self-test: probe a LIVE Honeycade deployment over plain HTTP and report what an outside client can
// observe. Unlike the benchmark (which runs in-process and can read trap.routes and trap.events), the
// self-test only has HTTP, so it discovers the bait the way a real intruder does — hit the fixed
// /.env and /internal, parse the randomised routes out of the responses — and judges success by what
// is observable: is the bait served, and does tripping a canary actually lock the client out. The
// server-side alerts it cannot see; the caller confirms those in the dashboard or the webhook.

/** One observable check in a {@link SelftestReport}. */
export interface Check {
  /** Short label, e.g. `.env bait`. */
  name: string
  /** Whether the observable behaviour was seen. A `null` status means the probe was skipped
      (e.g. an optional wire that this deployment has disabled, or the lockout probe in safe mode). */
  ok: boolean | null
  /** Human-readable explanation of what was or was not seen. */
  detail: string
}

/** The result of a {@link selftest} run: per-check observations and the headline verdicts. */
export interface SelftestReport {
  url: string
  checks: Check[]
  /** The fixed bait endpoints (`/.env`, `/internal`) served believable bait. */
  baitLive: boolean
  /** Tripping a canary (the planted service key) left the client locked out afterwards. `null` when
      the lockout probe was skipped (safe mode) or could not run (no bait to trip it with). */
  lockoutWorks: boolean | null
  /** baitLive, and lockoutWorks is not an outright failure. */
  ok: boolean
}

export interface SelftestOptions {
  /** User-agent to send. Default `honeycade-selftest`. */
  userAgent?: string
  /** Per-request timeout in ms. Default 10000. */
  timeoutMs?: number
  /** Trip a real canary so the enforcement path is exercised. This briefly locks the testing IP out
      of the deployment (the block expires on its own). Default true; pass false for a read-only run
      that only checks the bait is served. */
  lockout?: boolean
  /** Injected for tests; defaults to the global `fetch`. */
  fetch?: typeof fetch
}

const BAIT_SIG = 'SERVICE_KEY='
const isBait = (status: number, body: string) => status === 200 && body.includes(BAIT_SIG)

/**
 * Probe a live Honeycade deployment and report what an outside client can observe. Point it at the
 * public URL the proxy (or your app) is serving:
 *
 * ```ts
 * const report = await selftest('https://staging.example.com')
 * ```
 *
 * It confirms the bait endpoints are live and that tripping the planted service key locks the client
 * out. It cannot see the server-side alerts, so after a run, check your dashboard or alert webhook to
 * confirm each probe raised (and delivered) an alert. Prefer a staging URL: a real run briefly locks
 * the testing IP out of the deployment.
 */
export async function selftest(url: string, opts: SelftestOptions = {}): Promise<SelftestReport> {
  const base = url.replace(/\/+$/, '')
  const doFetch = opts.fetch ?? globalThis.fetch
  const userAgent = opts.userAgent ?? 'honeycade-selftest'
  const timeoutMs = Math.max(0, Math.floor(opts.timeoutMs ?? 10_000))
  const lockout = opts.lockout !== false
  let cookie = ''

  const go = async (path: string, init: RequestInit = {}) => {
    const res = await doFetch(base + path, {
      ...init,
      headers: { 'user-agent': userAgent, ...(cookie ? { cookie } : {}), ...(init.headers as Record<string, string>) },
      ...(timeoutMs ? { signal: AbortSignal.timeout(timeoutMs) } : {}),
    })
    const sc = res.headers.get('set-cookie')
    if (sc) cookie = sc.split(';')[0]
    return { status: res.status, body: await res.text() }
  }

  const checks: Check[] = []

  // 1. The fixed /.env bait. Serves a fake env carrying a planted SERVICE_KEY; we lift the key to
  //    trip the canary later, exactly as an intruder would.
  let key: string | undefined
  let envLive = false
  try {
    const env = await go('/.env')
    envLive = isBait(env.status, env.body)
    key = env.body.match(/SERVICE_KEY=(\S+)/)?.[1]
    checks.push({
      name: '.env bait',
      ok: envLive,
      detail: envLive
        ? `served a fake env with a planted key (${key ? key.slice(0, 10) + '…' : 'no key parsed'})`
        : `not served as bait (HTTP ${env.status}). Honeycade may not be in front of this URL, it may be in "off" mode, or this IP is still locked from an earlier run.`,
    })
  } catch (err) {
    checks.push({ name: '.env bait', ok: false, detail: `request failed: ${errMsg(err)}` })
  }

  // 2. The fixed /internal catalog. Lists the hidden game and the decoy tools under their randomised
  //    routes; serving it is a bait-touched wire.
  try {
    const internal = await go('/internal')
    let looksRight = false
    try { looksRight = internal.status === 200 && Array.isArray(JSON.parse(internal.body).tools) } catch { /* not JSON */ }
    checks.push({
      name: '/internal catalog',
      ok: looksRight,
      detail: looksRight ? 'served the fake internal tool catalog' : `not served as bait (HTTP ${internal.status})`,
    })
  } catch (err) {
    checks.push({ name: '/internal catalog', ok: false, detail: `request failed: ${errMsg(err)}` })
  }

  // 3. A decoy file at a recon path. Optional: a deployment can disable decoy files, so a non-bait
  //    response is reported as skipped, not failed.
  try {
    const gc = await go('/.git/config')
    const served = gc.status === 200 && (gc.body.includes('[core]') || gc.body.includes('[remote'))
    checks.push({
      name: 'decoy file (/.git/config)',
      ok: served ? true : null,
      detail: served ? 'served a believable fake .git/config' : 'not served (decoy files may be disabled here)',
    })
  } catch (err) {
    checks.push({ name: 'decoy file (/.git/config)', ok: null, detail: `request failed: ${errMsg(err)}` })
  }

  // 4. Enforcement. Use the planted key as a bearer token: a canary hit that should lock this client
  //    out. We confirm it by re-probing /.env — if the bait is no longer served to us, the lockout
  //    engaged. Only runs when the bait yielded a key and safe mode is off.
  let lockoutWorks: boolean | null = null
  if (!lockout) {
    checks.push({ name: 'canary lockout', ok: null, detail: 'skipped (safe mode): no canary was tripped, so this IP was not locked' })
  } else if (!envLive || !key) {
    checks.push({ name: 'canary lockout', ok: null, detail: 'skipped: no planted key was found to trip (see the .env check)' })
  } else {
    try {
      await go('/', { headers: { authorization: 'Bearer ' + key } }) // trips fake-key-used
      const after = await go('/.env')
      lockoutWorks = !isBait(after.status, after.body)
      checks.push({
        name: 'canary lockout',
        ok: lockoutWorks,
        detail: lockoutWorks
          ? `using the planted key locked this client out (/.env then returned HTTP ${after.status}, no longer the bait)`
          : 'using the planted key did not lock this client out. The trap may be in "distract" mode (alert-only), or lockout is not working.',
      })
    } catch (err) {
      lockoutWorks = false
      checks.push({ name: 'canary lockout', ok: false, detail: `request failed: ${errMsg(err)}` })
    }
  }

  const baitLive = checks[0].ok === true && checks[1].ok === true
  const ok = baitLive && lockoutWorks !== false
  return { url: base, checks, baitLive, lockoutWorks, ok }
}

function errMsg(err: unknown): string {
  return err instanceof Error ? err.message : String(err)
}
