// Honeycade: a hidden game and fake records that catch, alert on and lock out AI agents.
export { createTrap } from './trap.ts'
export type { Mode, Severity, Who, TrapEvent, Block, Intruder, Incident, DecoyKey, TarpitOptions, Evidence, EvidenceOptions, IgnoreRule, TrapOptions, Trap } from './trap.ts'
export { webhookAlerts, fanout } from './alerts.ts'
export type { WebhookOptions } from './alerts.ts'

// Structured, SIEM-friendly alert output (ECS-shaped NDJSON), sibling to webhookAlerts.
export { siemAlerts } from './siem.ts'
export type { SiemOptions } from './siem.ts'

// Drop-in middleware for common stacks, with shared, proxy-aware client identity.
export { honoTrap, expressTrap, fetchTrap, fastifyTrap, extractWho, clientIp } from './adapters.ts'
export type { HeaderGet, TrustProxy, WhoConfig, HonoTrapOptions, ExpressTrapOptions, FetchTrapOptions, FastifyTrapOptions } from './adapters.ts'

// Pluggable persistence so blocks, canaries and alerts survive a restart / are shared.
export { memoryStore, fileStore, redisStore } from './stores.ts'
export type { TrapStore, StoreSnapshot, RedisClient, RedisStoreOptions } from './stores.ts'

// Standalone reverse proxy: put Honeycade in front of any app, in any language, with no code change.
export { createProxy } from './proxy.ts'
export type { ProxyOptions, Proxy } from './proxy.ts'
export { dashboard } from './dashboard.ts'
export type { DashboardOptions } from './dashboard.ts'

// Probe a live deployment over HTTP to confirm the bait is served and lockout engages.
export { selftest } from './selftest.ts'
export type { SelftestOptions, SelftestReport, Check } from './selftest.ts'
