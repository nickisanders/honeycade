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
