import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createTrap } from '../src/trap.ts'
import { fileStore, memoryStore, redisStore, type RedisClient, type TrapStore } from '../src/stores.ts'

// An in-memory fake of the minimal Redis surface redisStore uses. `expires` records TTLs set.
function fakeRedis() {
  const data = new Map<string, string>()
  const expires: Record<string, number> = {}
  const client: RedisClient = {
    async get(k) { return data.has(k) ? data.get(k)! : null },
    async set(k, v) { data.set(k, String(v)); return 'OK' },
    async del(k) { return data.delete(k) ? 1 : 0 },
    async keys(pattern) { const pre = pattern.replace(/\*$/, ''); return [...data.keys()].filter(k => k.startsWith(pre)) },
    async expire(k, sec) { expires[k] = sec; return data.has(k) ? 1 : 0 },
  }
  return { client, data, expires }
}
const anEvent = (id: string, sec: number) => ({ id, at: new Date(Date.UTC(2020, 0, 1, 0, 0, sec)).toISOString(), severity: 'notice' as const, kind: 'k', who: { ip: '1', userAgent: 'a' }, detail: 'd', action: 'logged' })

function tmpFile(t: TestContext): { path: string; track: <S extends { flushed(): Promise<void> }>(store: S) => S } {
  const dir = mkdtempSync(join(tmpdir(), 'honeycade-'))
  const stores: { flushed(): Promise<void> }[] = []
  // Await every tracked store's pending write-then-rename before removing the dir. A fire-and-forget
  // fileStore write still in flight (e.g. the bait canary a "restart" store mints on construction,
  // which flushes after trap.ready but is never awaited by the test) would otherwise repopulate the
  // dir and make rmSync throw ENOTEMPTY. maxRetries stays as a belt-and-suspenders for any straggler.
  t.after(async () => {
    await Promise.allSettled(stores.map(s => s.flushed()))
    rmSync(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 50 })
  })
  return { path: join(dir, 'state.json'), track: s => { stores.push(s); return s } }
}

const who = { ip: '10.0.0.1', userAgent: 'agent' }

test('no store means zero-config behaviour and an immediately-resolved ready', async () => {
  const trap = createTrap({ moveDelayMs: 0 })
  await trap.ready
  assert.equal(trap.blocks().length, 0)
})

test('memoryStore receives write-through for blocks, canaries and events', async () => {
  const store = memoryStore()
  const trap = createTrap({ moveDelayMs: 0, store })
  await trap.ready
  const key = trap.touchedDecoy(who, 'note 1') // blocks (quarantine) + mints a canary + emits
  await Promise.resolve() // let the fire-and-forget writes settle
  const snap = store.snapshot()
  assert.equal(snap.blocks!.length, 1, 'block persisted')
  assert.ok(snap.canaries!.some(c => c.key === key), 'canary persisted')
  assert.equal(snap.events!.length, 1, 'event persisted')
  assert.equal(snap.events![0].kind, 'decoy-opened')
})

test('a trap hydrates blocks from the store so a lockout survives a restart', async () => {
  const store = memoryStore()
  const first = createTrap({ moveDelayMs: 0, store })
  await first.ready
  first.touchedDecoy(who, 'note 1')
  await Promise.resolve()
  assert.equal(first.blocks().length, 1)

  // A brand-new trap backed by the same store should start already blocking that visitor.
  const second = createTrap({ moveDelayMs: 0, store })
  await second.ready
  assert.equal(second.blocks().length, 1, 'block loaded on start-up')
  assert.equal(second.blocks()[0].key, first.blocks()[0].key)
})

test('expired blocks are not resurrected on hydrate', async () => {
  // Seed the store with a block that has already expired.
  const store = memoryStore({ blocks: [{ key: 'user:x', level: 'locked', since: 0, until: Date.now() - 1000, reason: 'old' }] })
  const trap = createTrap({ moveDelayMs: 0, store })
  await trap.ready
  assert.equal(trap.blocks().length, 0, 'lapsed lockout dropped')
})

test('a canary loaded from the store is still a tripwire after restart', async t => {
  const store = memoryStore()
  const first = createTrap({ moveDelayMs: 0, store })
  await first.ready
  const key = first.touchedDecoy(who, 'account admin')
  await Promise.resolve()

  const second = createTrap({ moveDelayMs: 0, store })
  await second.ready
  // Using the key the previous run minted must trip a critical alert on the new trap.
  const res: any = { writeHead() { return res }, end() { return res } }
  const req: any = { method: 'GET', url: '/', headers: { authorization: 'Bearer ' + key } }
  await second.handle(req, res, { ip: '9.9.9.9', userAgent: 'other' })
  assert.equal(second.events()[0].severity, 'critical')
  assert.equal(second.events()[0].kind, 'fake-key-used')
})

test('fileStore persists to disk and survives a fresh process-like restart', async t => {
  const { path, track } = tmpFile(t)
  const storeA = track(fileStore(path))
  const trapA = createTrap({ moveDelayMs: 0, store: storeA })
  await trapA.ready
  trapA.touchedDecoy(who, 'note 1')
  await storeA.flushed() // wait for the serialized disk writes to land

  // Simulate a restart: a new store + trap reading the same file.
  const trapB = createTrap({ moveDelayMs: 0, store: track(fileStore(path)) })
  await trapB.ready
  assert.equal(trapB.blocks().length, 1, 'block restored from disk')
  assert.equal(trapB.events().length, 1, 'alert restored from disk')
})

test('fileStore.load tolerates a missing file', async t => {
  const { path, track } = tmpFile(t)
  const store = track(fileStore(path))
  const snap = await store.load()
  assert.deepEqual(snap, { blocks: [], canaries: [], events: [] })
})

test('a store whose load() rejects still starts and keeps persisting', async () => {
  const backing = memoryStore()
  // A store that fails to load but can still accept writes (e.g. a backend down only at boot).
  const flaky: TrapStore = { ...backing, load: () => Promise.reject(new Error('backend down')) }
  const trap = createTrap({ moveDelayMs: 0, store: flaky })
  await trap.ready // must resolve, not reject, despite the failed load
  trap.touchedDecoy(who, 'note 1')
  await Promise.resolve()
  assert.equal(backing.snapshot().blocks!.length, 1, 'held writes still flush after a failed load')
})

test('redisStore write-through persists blocks, canaries and events', async () => {
  const { client } = fakeRedis()
  const trap = createTrap({ moveDelayMs: 0, store: redisStore(client) })
  await trap.ready
  const key = trap.touchedDecoy(who, 'note 1') // blocks + mints a canary + emits
  await new Promise(r => setTimeout(r, 20)) // let the fire-and-forget async writes settle
  const snap = await redisStore(client).load()
  assert.equal(snap.blocks!.length, 1, 'block persisted')
  assert.ok(snap.canaries!.some(c => c.key === key), 'canary persisted')
  assert.ok(snap.events!.some(e => e.kind === 'decoy-opened'), 'event persisted')
})

test('a second trap over the same Redis hydrates the lockout and the canary tripwire', async () => {
  const { client } = fakeRedis()
  const first = createTrap({ moveDelayMs: 0, store: redisStore(client) })
  await first.ready
  const key = first.touchedDecoy(who, 'account admin')
  await new Promise(r => setTimeout(r, 20))

  const second = createTrap({ moveDelayMs: 0, store: redisStore(client) })
  await second.ready
  assert.equal(second.blocks().length, 1, 'lockout shared across instances')
  // The key minted on the first instance must still trip on the second.
  const res: any = { writeHead() { return res }, end() { return res } }
  await second.handle({ method: 'GET', url: '/', headers: { authorization: 'Bearer ' + key } } as any, res, { ip: '9.9.9.9', userAgent: 'other' })
  assert.equal(second.events()[0].kind, 'fake-key-used')
})

test('redisStore prunes an expired block on load', async () => {
  const { client } = fakeRedis()
  const store = redisStore(client)
  await store.putBlock({ key: 'user:x', level: 'locked', since: 0, until: Date.now() - 1000, reason: 'old' })
  assert.equal((await store.load()).blocks!.length, 0, 'lapsed lockout not resurrected')
})

test('redisStore gives each block a positive TTL so Redis sweeps lapsed lockouts', async () => {
  const { client, expires } = fakeRedis()
  await redisStore(client).putBlock({ key: 'user:y', level: 'locked', since: 0, until: Date.now() + 60_000, reason: 'x' })
  assert.ok(expires['honeycade:block:user:y'] >= 1, 'a TTL was set on the block key')
})

test('redisStore namespaces keys by prefix', async () => {
  const { client } = fakeRedis()
  const a = redisStore(client, { prefix: 'a:' })
  const b = redisStore(client, { prefix: 'b:' })
  await a.putCanary('k1', 'origin-a')
  assert.equal((await b.load()).canaries!.length, 0, 'prefix b does not see prefix a')
  assert.equal((await a.load()).canaries!.length, 1)
})

test('redisStore dropBlock removes the key', async () => {
  const { client, data } = fakeRedis()
  const store = redisStore(client)
  await store.putBlock({ key: 'user:z', level: 'locked', since: 0, until: Date.now() + 60_000, reason: 'x' })
  assert.ok([...data.keys()].some(k => k.endsWith('block:user:z')))
  await store.dropBlock('user:z')
  assert.ok(![...data.keys()].some(k => k.endsWith('block:user:z')), 'block key deleted')
})

test('redisStore keeps the event list capped and newest-first', async () => {
  const { client } = fakeRedis()
  const store = redisStore(client, { maxEvents: 2 })
  for (let i = 0; i < 4; i++) await store.putEvent(anEvent(String(i), i))
  const events = (await store.load()).events!
  assert.equal(events.length, 2, 'capped at maxEvents')
  assert.equal(events[0].id, '3', 'newest first')
})

test('a generated decoy key persists to the store so it survives a restart', async () => {
  const store = memoryStore()
  const first = createTrap({ moveDelayMs: 0, store })
  await first.ready
  const [cred] = first.decoyKeys(1)
  await Promise.resolve()
  assert.ok(store.snapshot().canaries!.some(c => c.key === cred.key), 'decoy canary persisted')

  // A fresh trap over the same store must still treat the planted key as a tripwire.
  const second = createTrap({ moveDelayMs: 0, store })
  await second.ready
  const res: any = { writeHead() { return res }, end() { return res } }
  await second.handle({ method: 'GET', url: '/', headers: { authorization: 'Bearer ' + cred.key } } as any, res, who)
  assert.equal(second.events()[0].kind, 'fake-key-used')
})

test('a honeytoken persists to the store so it survives a restart', async () => {
  const store = memoryStore()
  const first = createTrap({ moveDelayMs: 0, store, honeytokens: ['planted-token-in-a-gist'] })
  await first.ready
  await Promise.resolve()
  assert.ok(store.snapshot().canaries!.some(c => c.key === 'planted-token-in-a-gist'), 'honeytoken persisted')

  // A fresh trap over the same store must still treat the planted token as a tripwire.
  const second = createTrap({ moveDelayMs: 0, store })
  await second.ready
  const res: any = { writeHead() { return res }, end() { return res } }
  await second.handle({ method: 'GET', url: '/', headers: { authorization: 'Bearer planted-token-in-a-gist' } } as any, res, who)
  assert.equal(second.events()[0].kind, 'fake-key-used')
})

test('reload converges a running instance on another instance’s runtime lockout', async () => {
  const store = memoryStore()
  const a = createTrap({ moveDelayMs: 0, store })
  const b = createTrap({ moveDelayMs: 0, store })
  await Promise.all([a.ready, b.ready])

  // A blocks a visitor at runtime, after B is already running.
  a.touchedDecoy(who, 'secret')
  const key = a.blocks()[0].key
  assert.ok(key, 'A raised a block')

  // B's request path reads memory, not the store, so it has not seen A's runtime block.
  assert.equal(b.blocks().some(x => x.key === key), false, 'not propagated live')

  // reload re-reads the shared state and converges, without pulling in A's alert events.
  const eventsBefore = b.events().length
  await b.reload()
  assert.ok(b.blocks().some(x => x.key === key), 'reload picked up the shared lockout')
  assert.equal(b.events().length, eventsBefore, 'reload syncs blocks and canaries, not events')
})

test('release drops the block from the store too', async t => {
  const store = memoryStore()
  const trap = createTrap({ moveDelayMs: 0, store })
  await trap.ready
  trap.touchedDecoy(who, 'note 1')
  await Promise.resolve()
  const key = store.snapshot().blocks![0].key
  trap.release(key)
  await Promise.resolve()
  assert.equal(store.snapshot().blocks!.length, 0, 'dropped from store')
})
