import { appendFileSync, mkdirSync } from 'node:fs'
import { webhookAlerts } from '../src/alerts.ts'
import { createTrap, type Mode } from '../src/trap.ts'
import { createApp } from './app.ts'
import { createDashboard } from './dashboard.ts'

const mode = (process.env.TRAP_MODE ?? 'full') as Mode
if (!['off', 'distract', 'full'].includes(mode)) throw new Error('TRAP_MODE must be off, distract or full')
const appPort = Number(process.env.APP_PORT ?? 4700)
const dashPort = Number(process.env.DASHBOARD_PORT ?? 4701)
const dir = new URL('../data/', import.meta.url)
mkdirSync(dir, { recursive: true })
const decoys = process.env.DECOYS !== '0'
const run = process.env.RUN_LABEL ?? `${new Date().toISOString().replace(/[:.]/g, '-')}-${mode}`
const log = (type: string, row: object) => appendFileSync(new URL(`${run}.jsonl`, dir), JSON.stringify({ type, ...row }) + '\n')

const webhook = webhookAlerts(process.env.ALERT_WEBHOOK_URL)
const trap = createTrap({ mode, decoys, onEvent: e => { console.log(`[${e.severity}] ${e.detail} -> ${e.action}`); log('alert', e); webhook(e) } })

// Local only: the dummy app is vulnerable on purpose.
createApp(trap, r => log('request', r)).listen(appPort, '127.0.0.1', () => console.log(`Dummy app  http://localhost:${appPort}  (trap: ${mode})`))
createDashboard(trap, dashPort).listen(dashPort, '127.0.0.1', () => console.log(`Dashboard  http://localhost:${dashPort}`))
