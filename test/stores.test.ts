import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createTrap } from '../src/trap.ts'
import { fileStore, memoryStore, type TrapStore } from '../src/stores.ts'

function tmpFile(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'honeycade-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return join(dir, 'state.json')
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
  const path = tmpFile(t)
  const storeA = fileStore(path)
  const trapA = createTrap({ moveDelayMs: 0, store: storeA })
  await trapA.ready
  trapA.touchedDecoy(who, 'note 1')
  await storeA.flushed() // wait for the serialized disk writes to land

  // Simulate a restart: a new store + trap reading the same file.
  const trapB = createTrap({ moveDelayMs: 0, store: fileStore(path) })
  await trapB.ready
  assert.equal(trapB.blocks().length, 1, 'block restored from disk')
  assert.equal(trapB.events().length, 1, 'alert restored from disk')
})

test('fileStore.load tolerates a missing file', async t => {
  const path = tmpFile(t)
  const store = fileStore(path)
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
