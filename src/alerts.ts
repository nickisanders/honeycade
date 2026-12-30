import type { Severity, TrapEvent } from './trap.ts'

const RANK: Record<Severity, number> = { notice: 0, high: 1, critical: 2 }

/** Tuning for {@link webhookAlerts}. Every field has a safe default; pass only what you want to change. */
export interface WebhookOptions {
  /** Lowest severity to send. Default `'high'`, so routine scanner noise (a bot hitting `/.env`,
      which is a `notice`) never pages you. Set `'notice'` to forward everything, or `'critical'`
      for confirmed lockouts only. */
  min?: Severity
  /** Extra request headers, e.g. an auth token for a custom receiver (`{ authorization: 'Bearer …' }`). */
  headers?: Record<string, string>
  /** Abort a slow POST after this many ms, so a wedged receiver never piles up requests. Default
      5000. Pass 0 to disable the timeout. */
  timeoutMs?: number
}

/**
 * Posts alerts to an incoming webhook, so an operator hears about a caught intruder in real time
 * instead of only seeing it in the store or dashboard. Opt in via `onEvent`:
 *
 * ```ts
 * const trap = createTrap({ onEvent: webhookAlerts(process.env.ALERT_WEBHOOK) })
 * const trap = createTrap({ onEvent: webhookAlerts(url, { min: 'critical' }) })
 * ```
 *
 * One body fits the common receivers: Slack reads `text`, Discord reads `content`, and anything
 * generic can read the structured `event`. The payload is strictly factual (who, what path, which
 * lure, the mitigation already taken); it states no verdict and triggers no action of its own.
 *
 * Fire-and-forget: it never delays or throws into the request path. A non-2xx response or a network
 * error is logged and dropped. Use {@link fanout} to run it alongside a console logger or a SIEM
 * sink, since `onEvent` holds a single handler.
 */
export function webhookAlerts(url: string | undefined, opts: WebhookOptions = {}) {
  const min = RANK[opts.min ?? 'high']
  const timeoutMs = Math.max(0, Math.floor(opts.timeoutMs ?? 5000))
  return (e: TrapEvent) => {
    if (!url || RANK[e.severity] < min) return
    const who = e.who.userId ? `account ${e.who.userId}` : `visitor at ${e.who.ip}`
    const summary = `[${e.severity.toUpperCase()}] ${e.detail} (${who}). Action: ${e.action}`
    const body = JSON.stringify({
      // Slack renders `text`; Discord renders `content`; both ignore the rest. A generic receiver
      // reads `event` for the structured, factual record.
      text: summary,
      content: summary,
      source: 'honeycade',
      event: {
        id: e.id, at: e.at, severity: e.severity, kind: e.kind,
        ip: e.who.ip, userAgent: e.who.userAgent,
        ...(e.who.userId ? { userId: e.who.userId } : {}),
        detail: e.detail, action: e.action,
      },
    })
    fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', ...opts.headers },
      body,
      ...(timeoutMs ? { signal: AbortSignal.timeout(timeoutMs) } : {}),
    }).then(r => { if (!r.ok) console.error('alert webhook returned', r.status) })
      .catch(err => console.error('alert webhook failed:', err?.message ?? err))
  }
}

/**
 * Compose several `onEvent` sinks into one, so a single trap can log to the console, post a
 * {@link webhookAlerts} and ship to a SIEM at once (the trap takes one `onEvent` handler):
 *
 * ```ts
 * createTrap({ onEvent: fanout(logToConsole, webhookAlerts(url), siemAlerts()) })
 * ```
 *
 * Each sink is called in order; one that throws is caught and logged so it never stops the others or
 * breaks the request path.
 */
export function fanout(...sinks: ((e: TrapEvent) => void)[]) {
  return (e: TrapEvent) => {
    for (const sink of sinks) {
      try { sink(e) } catch (err) { console.error('honeycade alert sink failed', err) }
    }
  }
}
