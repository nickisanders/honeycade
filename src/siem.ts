import type { Severity, TrapEvent } from './trap.ts'

export interface SiemOptions {
  /** Where to write each NDJSON line. Default: stdout. Point it at a file stream, a log
      shipper, or a transport that forwards to your SIEM. Called once per emitted event. */
  write?: (line: string) => void
  /** Lowest severity to emit. Default `'notice'` (everything), because a SIEM wants the full
      signal for correlation. Raise to `'high'` or `'critical'` to cut volume. */
  minSeverity?: Severity
  /** Value for `service.name` / `observer.product`. Default `'honeycade'`. */
  service?: string
}

const RANK: Record<Severity, number> = { notice: 0, high: 1, critical: 2 }
// ECS recommends a rising numeric scale; keep it stable so dashboards can threshold on it.
const ECS_SEVERITY: Record<Severity, number> = { notice: 21, high: 73, critical: 99 }

/**
 * A structured alert sink, sibling to {@link webhookAlerts}, for a SIEM to ingest. Each event
 * becomes one line of NDJSON shaped to the Elastic Common Schema (ECS), so Elastic, Splunk,
 * Datadog and friends map the fields without custom parsing. Opt in via `onEvent`:
 *
 * ```ts
 * const trap = createTrap({ onEvent: siemAlerts() })                       // NDJSON to stdout
 * const trap = createTrap({ onEvent: siemAlerts({ minSeverity: 'high' }) })
 * ```
 *
 * ### Emitted schema (one JSON object per line)
 * - `@timestamp` — ISO time of the event (`event.at`)
 * - `message` — human-readable summary (`event.detail`)
 * - `event.kind` `"alert"`; `event.category` `["intrusion_detection"]`
 * - `event.type` — `["denied"]` when the intruder was blocked, else `["info"]`
 * - `event.id`, `event.action` (the trap `kind`, e.g. `fake-key-used`), `event.severity` (number),
 *   `event.outcome` `"success"`, `event.reason` (the mitigation taken)
 * - `source.ip` — client IP; `user_agent.original`; `user.id` when known
 * - `observer.product`/`service.name` — the service name
 * - `labels.honeycade_severity` and a `honeycade` object carrying the raw `severity`, `kind`,
 *   `action` and hashed `session_id` for precise querying
 *
 * Never delays or throws into the request path; a failing `write` is swallowed and logged.
 */
export function siemAlerts(opts: SiemOptions = {}) {
  const write = opts.write ?? ((line: string) => process.stdout.write(line + '\n'))
  const service = opts.service ?? 'honeycade'
  const min = RANK[opts.minSeverity ?? 'notice']
  return (e: TrapEvent) => {
    if (RANK[e.severity] < min) return
    const blocked = e.action.startsWith('quarantine') || e.action.startsWith('locked')
    const record = {
      '@timestamp': e.at,
      message: e.detail,
      event: {
        kind: 'alert',
        category: ['intrusion_detection'],
        type: [blocked ? 'denied' : 'info'],
        id: e.id,
        action: e.kind,
        severity: ECS_SEVERITY[e.severity],
        outcome: 'success',
        reason: e.action,
        provider: service,
        module: service,
      },
      source: { ip: e.who.ip },
      user_agent: { original: e.who.userAgent },
      ...(e.who.userId ? { user: { id: e.who.userId } } : {}),
      // Captured request, when evidence is on: ECS http.request/url for the method and path a SIEM
      // already indexes, plus the redacted header map under the honeycade object.
      ...(e.evidence
        ? {
            http: { request: { method: e.evidence.method } },
            url: { path: e.evidence.path, ...(e.evidence.query ? { query: e.evidence.query } : {}) },
          }
        : {}),
      service: { name: service },
      observer: { product: service, vendor: service, type: 'ids' },
      labels: { honeycade_severity: e.severity },
      honeycade: {
        severity: e.severity,
        kind: e.kind,
        action: e.action,
        ...(e.who.sessionId ? { session_id: e.who.sessionId } : {}),
        ...(e.evidence ? { request_headers: e.evidence.headers } : {}),
      },
    }
    try { write(JSON.stringify(record)) }
    catch (err) { console.error('honeycade siem sink failed', err) }
  }
}
