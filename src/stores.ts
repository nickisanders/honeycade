import { promises as fs } from 'node:fs'
import type { Block, TrapEvent } from './trap.ts'

/** A point-in-time copy of the security-critical state, as returned by {@link TrapStore.load}
    and used to hydrate a trap on start-up. Every field is optional so a partial store is fine. */
export interface StoreSnapshot {
  /** Active lockouts, keyed by visitor/session/user. Expired ones may be included; the trap
      drops any whose `until` has passed. */
  blocks?: Block[]
  /** Minted canary (fake) keys and where each was planted. A canary stays a tripwire forever. */
  canaries?: { key: string; origin: string }[]
  /** Past alert events, newest first (same order as `trap.events()`). */
  events?: TrapEvent[]
}

/**
 * Durable backing for the state Honeycade must not lose on a restart: the lockouts it has
 * applied, the canary keys it has handed out, and the alerts it has raised. Game state is
 * deliberately left out — it is cheap to recreate and expires on its own.
 *
 * Every method may be synchronous or return a promise. Writes are fire-and-forget from the
 * request's point of view: the trap never awaits them, so a slow or failing store never slows
 * or breaks a response (failures are logged). `load()` is the one call the trap awaits, via
 * `trap.ready`, before it should serve traffic.
 *
 * Implement this against Redis, Postgres, Supabase or anything else. A backend with TTL support
 * should expire canaries and blocks on its own; the trap only ever deletes a block explicitly
 * (on `release`), so expired blocks left in the store are harmless and are pruned on the next
 * `load`. {@link memoryStore} is a reference implementation; {@link fileStore} is a zero-dependency
 * store that survives a restart on a single instance.
 */
export interface TrapStore {
  /** Return everything to hydrate a fresh trap. Called once, awaited via `trap.ready`. */
  load(): StoreSnapshot | Promise<StoreSnapshot>
  /** A lockout was created or escalated. Key is `block.key`. */
  putBlock(block: Block): void | Promise<void>
  /** A lockout was released (lifted early). Never called for natural expiry. */
  dropBlock(key: string): void | Promise<void>
  /** A canary key was minted. Keys never change, so this is insert-only. */
  putCanary(key: string, origin: string): void | Promise<void>
  /** An alert event was raised. Newest events matter most; older ones may be trimmed. */
  putEvent(event: TrapEvent): void | Promise<void>
}

const DEFAULT_MAX_EVENTS = 500

/**
 * A reference store that keeps everything in process memory. It does **not** survive a restart —
 * it mirrors the trap's own default behaviour — and exists to document the interface, to seed a
 * trap with known state, and for tests. For durability use {@link fileStore} or a real backend.
 */
export function memoryStore(seed: StoreSnapshot = {}): TrapStore & { snapshot(): StoreSnapshot } {
  const blocks = new Map<string, Block>((seed.blocks ?? []).map(b => [b.key, b]))
  const canaries = new Map<string, string>((seed.canaries ?? []).map(c => [c.key, c.origin]))
  const events: TrapEvent[] = [...(seed.events ?? [])]
  const snapshot = (): StoreSnapshot => ({
    blocks: [...blocks.values()],
    canaries: [...canaries].map(([key, origin]) => ({ key, origin })),
    events: [...events],
  })
  return {
    load: snapshot,
    putBlock: b => { blocks.set(b.key, b) },
    dropBlock: key => { blocks.delete(key) },
    putCanary: (key, origin) => { canaries.set(key, origin) },
    putEvent: e => { events.unshift(e); if (events.length > DEFAULT_MAX_EVENTS) events.pop() },
    snapshot,
  }
}

/**
 * A zero-dependency store that persists to a single JSON file, so blocks, canaries and alerts
 * survive a restart. Good for a single instance; for several instances sharing state, back the
 * {@link TrapStore} interface with Redis, Postgres or Supabase instead — a file is not safe for
 * concurrent writers. Expired blocks are pruned when the file is loaded.
 */
export function fileStore(path: string, opts: { maxEvents?: number } = {}): TrapStore & { flushed(): Promise<void> } {
  const maxEvents = opts.maxEvents ?? DEFAULT_MAX_EVENTS
  const blocks = new Map<string, Block>()
  const canaries = new Map<string, string>()
  let events: TrapEvent[] = []
  // Serialize writes so a burst of mutations cannot interleave and corrupt the file.
  let chain: Promise<void> = Promise.resolve()
  const snapshot = (): StoreSnapshot => ({
    blocks: [...blocks.values()],
    canaries: [...canaries].map(([key, origin]) => ({ key, origin })),
    events,
  })
  const flush = () => {
    chain = chain
      .then(async () => {
        // Write to a sibling temp file then rename over the target: rename is atomic on POSIX,
        // so a crash mid-write can never leave a truncated, unparseable state file behind.
        const tmp = `${path}.${process.pid}.tmp`
        try {
          await fs.writeFile(tmp, JSON.stringify(snapshot()))
          await fs.rename(tmp, path)
        } catch (err) {
          await fs.rm(tmp, { force: true }).catch(() => {})
          throw err
        }
      })
      .catch((err: unknown) => console.error('honeycade fileStore write failed', err))
    return chain
  }
  return {
    async load() {
      try {
        const raw = JSON.parse(await fs.readFile(path, 'utf8')) as StoreSnapshot
        const now = Date.now()
        for (const b of raw.blocks ?? []) if (b.until > now) blocks.set(b.key, b)
        for (const c of raw.canaries ?? []) canaries.set(c.key, c.origin)
        events = (raw.events ?? []).slice(0, maxEvents)
      } catch (err) {
        if ((err as NodeJS.ErrnoException)?.code !== 'ENOENT') console.error('honeycade fileStore load failed', err)
      }
      return snapshot()
    },
    putBlock(b) { blocks.set(b.key, b); return flush() },
    dropBlock(key) { blocks.delete(key); return flush() },
    putCanary(key, origin) { canaries.set(key, origin); return flush() },
    putEvent(e) { events.unshift(e); if (events.length > maxEvents) events.pop(); return flush() },
    /** Resolves when every write queued so far has reached disk. Useful in tests or before a
        deliberate shutdown; the trap itself never needs to await it. */
    flushed: () => chain,
  }
}

/** The minimal Redis command surface {@link redisStore} uses. Both `ioredis` and `node-redis` v4
    satisfy it as-is (these five methods share the same names and promise returns on both), so pass
    your connected client straight in without an adapter. */
export interface RedisClient {
  get(key: string): Promise<string | null>
  set(key: string, value: string): Promise<unknown>
  del(key: string): Promise<unknown>
  keys(pattern: string): Promise<string[]>
  expire(key: string, seconds: number): Promise<unknown>
}

export interface RedisStoreOptions {
  /** Namespace for every key this store writes. Default `honeycade:`. Give each app its own. */
  prefix?: string
  /** Most recent events to keep. Default 500. */
  maxEvents?: number
}

/**
 * A Redis-backed {@link TrapStore}, so several instances behind a load balancer (or several copies
 * of the `honeycade` proxy) share one view of the security-critical state, which a single-instance
 * {@link fileStore} cannot do. Every instance loads the shared blocks and canary keys at start-up
 * and persists its own, so canary keys (minted at start-up) are honoured everywhere, and a restart
 * or a newly-scaled replica inherits the current lockouts. A block raised at RUNTIME on one replica
 * is persisted here but does not reach an already-running replica on its own (the request path reads
 * memory, not the store); call `trap.reload()` on an interval for near-live convergence, or route a
 * client to one replica. Pass a connected `ioredis` or `node-redis` client:
 *
 * ```ts
 * import { Redis } from 'ioredis'
 * import { createTrap, redisStore } from 'honeycade'
 * const trap = createTrap({ store: redisStore(new Redis(process.env.REDIS_URL)) })
 * await trap.ready
 * ```
 *
 * Blocks and canaries are the shared source of truth. Each block carries a TTL matching its own
 * expiry, so Redis sweeps lapsed lockouts on its own; a block left without a TTL (e.g. a crash
 * between the write and the expire) is still pruned on the next `load`. Canaries never expire.
 * Events are kept as a best-effort capped list on one key; for a guaranteed-complete, centralised
 * alert log across instances use `onEvent` with {@link siemAlerts} or a webhook, which is the right
 * tool for a fan-in stream.
 */
export function redisStore(client: RedisClient, opts: RedisStoreOptions = {}): TrapStore {
  const prefix = opts.prefix ?? 'honeycade:'
  const maxEvents = opts.maxEvents ?? DEFAULT_MAX_EVENTS
  const bKey = (k: string) => `${prefix}block:${k}`
  const cKey = (k: string) => `${prefix}canary:${k}`
  const eKey = `${prefix}events`
  // Serialize the read-modify-write of the event list within this instance, so a local burst does
  // not interleave and lose events; across instances the list is best-effort (see the doc above).
  let chain: Promise<void> = Promise.resolve()
  const read = async <T>(key: string): Promise<T | undefined> => {
    const v = await client.get(key)
    if (v == null) return undefined
    try { return JSON.parse(v) as T } catch { return undefined }
  }
  return {
    async load() {
      const now = Date.now()
      const [blockKeys, canaryKeys] = await Promise.all([client.keys(bKey('*')), client.keys(cKey('*'))])
      const blocks: Block[] = []
      for (const k of blockKeys) { const b = await read<Block>(k); if (b && b.until > now) blocks.push(b) }
      const canaries: { key: string; origin: string }[] = []
      for (const k of canaryKeys) { const c = await read<{ key: string; origin: string }>(k); if (c) canaries.push(c) }
      const events = (await read<TrapEvent[]>(eKey))?.slice(0, maxEvents) ?? []
      return { blocks, canaries, events }
    },
    async putBlock(b) {
      await client.set(bKey(b.key), JSON.stringify(b))
      // TTL is housekeeping only: load() prunes by `until` regardless, so a failed expire is harmless.
      const ttl = Math.max(1, Math.ceil((b.until - Date.now()) / 1000))
      await client.expire(bKey(b.key), ttl).catch(() => {})
    },
    dropBlock(key) { return client.del(bKey(key)).then(() => {}) },
    putCanary(key, origin) { return client.set(cKey(key), JSON.stringify({ key, origin })).then(() => {}) },
    putEvent(e) {
      chain = chain.then(async () => {
        const events = (await read<TrapEvent[]>(eKey)) ?? []
        events.unshift(e)
        if (events.length > maxEvents) events.length = maxEvents
        await client.set(eKey, JSON.stringify(events))
      }).catch((err: unknown) => console.error('honeycade redisStore event write failed', err))
      return chain
    },
  }
}
