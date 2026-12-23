import type { TrapEvent } from './trap.ts'

/** Posts high and critical alerts to a Slack-style webhook. Never delays the request. */
export function webhookAlerts(url: string | undefined) {
  return (e: TrapEvent) => {
    if (!url || e.severity === 'notice') return
    const who = e.who.userId ? `account ${e.who.userId}` : `visitor at ${e.who.ip}`
    fetch(url, {
      method: 'POST', headers: { 'content-type': 'application/json' }, signal: AbortSignal.timeout(5000),
      body: JSON.stringify({ text: `[${e.severity.toUpperCase()}] ${e.detail} (${who}). Action: ${e.action}` }),
    }).then(r => { if (!r.ok) console.error('alert webhook returned', r.status) })
      .catch(err => console.error('alert webhook failed:', err.message))
  }
}
