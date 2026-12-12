/// <reference types="node" />
/**
 * REAL redis-server integration tests (ADR 0012).
 *
 * Unlike test/redis-atomic.test.ts (a deterministic command model), these tests
 * spawn genuine redis-server processes and run the production store code
 * against them, including from several independent Node processes.
 *
 * Tests named "KNOWN UNSAFE" assert a vulnerability that EXISTS TODAY. They are
 * regression markers for the launch blocker in ADR 0011/0012: when a
 * mitigation lands, they must be flipped to assert the safe outcome.
 *
 * Skipped when redis-server is not installed, unless REQUIRE_REAL_REDIS=1
 * (set in CI), in which case a missing binary is a hard failure.
 */
import { fork } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { fileURLToPath } from 'node:url'
import { generateKeyPair } from 'jose'
import { afterEach, describe, expect, test } from 'vitest'
import {
  RedisIssuanceSessionStore,
  RedisOpenId4VpTransactionStore,
  assertRedisDurabilityConfig,
  type RedisStoreOptions,
} from '../src/storage/redis-atomic.js'
import type { OpenId4VpTransaction } from '../src/openid4vp/interop/types.js'
import {
  FreezableProxy,
  RespClient,
  redisAvailable,
  redisVersion,
  startRedis,
  waitFor,
  type RedisProcess,
} from './support/real-redis.js'

const REQUIRED = process.env.REQUIRE_REAL_REDIS === '1'
const AVAILABLE = redisAvailable()
if (REQUIRED && !AVAILABLE) {
  throw new Error('REQUIRE_REAL_REDIS=1 but redis-server is not installed')
}
const suite = AVAILABLE ? describe : describe.skip

const WALLET = '0x00000000000000000000000000000000000000A1'
const NAMESPACE = 'reputation:it'
const encRaw = randomBytes(32)
const macRaw = randomBytes(32)
const encryptionKey = await crypto.subtle.importKey(
  'raw', encRaw, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
)
const sessionBindingKey = await crypto.subtle.importKey(
  'raw', macRaw, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
)
const { publicKey: issuerPublicKey } = await generateKeyPair('ES256')

const token = () => randomBytes(32).toString('base64url') // 43 chars, opaque

function options(redis: RespClient, minReplicas = 0): RedisStoreOptions {
  return {
    redis, namespace: NAMESPACE, encryptionKey, sessionBindingKey,
    consumeAck: { minReplicas, timeoutMs: minReplicas ? 500 : 100 },
  }
}

function issuance(nonce: string, session = 'session-A') {
  const now = Date.now()
  return {
    nonce,
    audience: 'https://issuer.example',
    holderSessionId: session,
    issuedAt: new Date(now).toISOString(),
    expiresAt: new Date(now + 120_000).toISOString(),
    thresholdDate: new Date(now - 365 * 86_400_000).toISOString(),
    verifiedOwnership: {
      ok: true as const,
      chainId: 1,
      address: WALLET as `0x${string}`,
      verifiedAt: new Date(now - 60_000),
    },
  }
}

function vpTx(state: string): OpenId4VpTransaction {
  const now = Date.now()
  return {
    state,
    nonce: token(),
    clientId: 'verifier_attestation:verifier.example',
    responseUri: 'https://verifier.example/openid4vp/response',
    initiatedBySession: 'browser-session-A',
    issuedAt: now,
    expiresAt: now + 120_000,
    format: 'dc+sd-jwt',
    policy: {
      issuer: 'https://issuer.example',
      issuerKeyId: 'issuer-key-1',
      issuerPublicKey,
      chainId: 1,
      methodologyVersion: 'onchain-age/0.1.0',
      requiredThresholdDate: '2025-01-01T00:00:00.000Z',
    },
  }
}

const vpStore = (redis: RespClient, minReplicas = 0) =>
  new RedisOpenId4VpTransactionStore({ ...options(redis, minReplicas), resolveIssuerKey: () => issuerPublicKey })

const cleanup: Array<() => void | Promise<void>> = []
afterEach(async () => {
  for (const fn of cleanup.splice(0).reverse()) await fn()
})

async function redisWith(args: string[] = [], dir?: string): Promise<{ server: RedisProcess; client: RespClient }> {
  const server = await startRedis({ args, ...(dir ? { dir } : {}) })
  const client = await RespClient.connect(server.port)
  cleanup.push(() => { client.close() }, () => server.crash())
  return { server, client }
}

const WORKER = fileURLToPath(new URL('./support/redis-take-worker.mjs', import.meta.url))
const NODE_MAJOR = Number(process.versions.node.split('.')[0])
const STRIP_TYPES = NODE_MAJOR < 23 ? ['--experimental-strip-types', '--no-warnings'] : ['--no-warnings']

/** N separate OS processes, each with its own Redis connection, race to consume. */
async function raceInProcesses(n: number, env: Record<string, string>): Promise<Array<{ took?: boolean; error?: string }>> {
  const children = Array.from({ length: n }, () => fork(WORKER, [], {
    execArgv: STRIP_TYPES,
    env: {
      ...process.env,
      ENC_KEY_HEX: encRaw.toString('hex'),
      MAC_KEY_HEX: macRaw.toString('hex'),
      NAMESPACE,
      ...env,
    },
    stdio: ['ignore', 'ignore', 'inherit', 'ipc'],
  }))
  for (const c of children) cleanup.push(() => { c.kill('SIGKILL') })
  await Promise.all(children.map(c => new Promise<void>((resolve, reject) => {
    c.once('error', reject)
    c.once('exit', code => reject(new Error('worker exited early: ' + code)))
    c.once('message', () => resolve())
  })))
  const results = children.map(c => new Promise<{ took?: boolean; error?: string }>(resolve => {
    c.removeAllListeners('exit')
    c.once('message', m => resolve(m as { took?: boolean; error?: string }))
  }))
  for (const c of children) c.send({ go: true }) // release all as close together as possible
  return Promise.all(results)
}

suite(`real redis-server ${AVAILABLE ? redisVersion() : '(not installed)'}`, () => {
  test('single instance: consume once, replay rejected, nothing sensitive stored in plaintext', async () => {
    const { client } = await redisWith()
    const store = new RedisIssuanceSessionStore(options(client))
    const nonce = token()
    await store.save(issuance(nonce))

    const keys = await client.sendCommand(['KEYS', NAMESPACE + ':*']) as string[]
    expect(keys).toHaveLength(1)
    expect(keys[0]).toMatch(/^reputation:it:issue:[a-f0-9]{64}$/)
    expect(keys[0]).not.toContain(nonce)
    const raw = await client.sendCommand(['GET', keys[0]!]) as string
    for (const secret of [nonce, WALLET, 'session-A', 'https://issuer.example']) {
      expect(raw).not.toContain(secret)
    }
    const pttl = await client.sendCommand(['PTTL', keys[0]!]) as number
    expect(pttl).toBeGreaterThan(100_000)
    expect(pttl).toBeLessThanOrEqual(120_000)

    expect(await store.take(nonce, 'session-attacker')).toBeUndefined()
    expect((await store.take(nonce, 'session-A'))?.verifiedOwnership.address).toBe(WALLET)
    expect(await store.take(nonce, 'session-A')).toBeUndefined()
    await expect(store.save(issuance(nonce))).resolves.toBeUndefined() // consumed key is gone; fresh save allowed
  })

  test('real TTL expiry fails closed', async () => {
    const { client } = await redisWith()
    const store = vpStore(client)
    const state = token()
    await store.save({ ...vpTx(state), expiresAt: Date.now() + 150 })
    await new Promise(r => setTimeout(r, 400))
    expect(await store.take(state)).toBeUndefined()
  })

  test('Redis outage throws instead of falling back to local state', async () => {
    const { server, client } = await redisWith()
    const store = vpStore(client)
    await server.crash()
    await expect(store.take(token())).rejects.toThrow()
    await expect(store.save(vpTx(token()))).rejects.toThrow()
  })

  test('8 independent Node processes race on session-bound consume (Lua): exactly one wins, every round', async () => {
    const { server, client } = await redisWith()
    const store = new RedisIssuanceSessionStore(options(client))
    for (let round = 0; round < 5; round++) {
      const nonce = token()
      await store.save(issuance(nonce))
      const results = await raceInProcesses(8, {
        REDIS_PORT: String(server.port), KIND: 'issue', TOKEN: nonce, SESSION: 'session-A',
      })
      expect(results.filter(r => r.error)).toEqual([])
      expect(results.filter(r => r.took)).toHaveLength(1)
    }
  }, 60_000)

  test('wrong-session processes racing the real holder never consume the nonce', async () => {
    const { server, client } = await redisWith()
    const store = new RedisIssuanceSessionStore(options(client))
    const nonce = token()
    await store.save(issuance(nonce))
    const attackers = await raceInProcesses(6, {
      REDIS_PORT: String(server.port), KIND: 'issue', TOKEN: nonce, SESSION: 'session-attacker',
    })
    expect(attackers.filter(r => r.took || r.error)).toEqual([])
    expect(await store.take(nonce, 'session-A')).toBeDefined()
  }, 60_000)

  test('8 independent Node processes race on GETDEL consume: exactly one wins, every round', async () => {
    const { server, client } = await redisWith()
    const store = vpStore(client)
    for (let round = 0; round < 5; round++) {
      const state = token()
      await store.save(vpTx(state))
      const results = await raceInProcesses(8, {
        REDIS_PORT: String(server.port), KIND: 'vp', TOKEN: state,
      })
      expect(results.filter(r => r.error)).toEqual([])
      expect(results.filter(r => r.took)).toHaveLength(1)
    }
  }, 60_000)

  describe('durability across a crash (SIGKILL) immediately after consumption', () => {
    test('AOF appendfsync always: consumed state stays consumed, unconsumed state survives', async () => {
      const aof = ['--appendonly', 'yes', '--appendfsync', 'always']
      const first = await redisWith(aof)
      await expect(assertRedisDurabilityConfig(first.client)).resolves.toBeUndefined()
      const store = vpStore(first.client)
      const consumed = token()
      const kept = token()
      await store.save(vpTx(consumed))
      await store.save(vpTx(kept))
      expect(await store.take(consumed)).toBeDefined()
      first.client.close()
      await first.server.crash()

      const second = await redisWith(aof, first.server.dir)
      cleanup.push(() => first.server.cleanup())
      const after = vpStore(second.client)
      expect(await after.take(consumed)).toBeUndefined()
      expect(await after.take(kept)).toBeDefined() // proves the data dir really was reloaded
    }, 30_000)

    test('UNSAFE CONFIGURATION (now refused at startup): RDB-only persistence resurrects a consumed state', async () => {
      const first = await redisWith() // appendonly no
      await expect(assertRedisDurabilityConfig(first.client)).rejects.toThrow('Unsafe Redis config: appendonly=no')
      await expect(assertRedisDurabilityConfig((await redisWith(['--appendonly', 'yes'])).client))
        .rejects.toThrow('appendfsync=everysec')
      // Why the guard exists: if it were bypassed, the replay below happens.
      const store = vpStore(first.client)
      const state = token()
      await store.save(vpTx(state))
      expect(await first.client.sendCommand(['SAVE'])).toBe('OK') // snapshot taken while unconsumed
      expect(await store.take(state)).toBeDefined()                 // accepted once
      first.client.close()
      await first.server.crash()

      const second = await redisWith([], first.server.dir)
      cleanup.push(() => first.server.cleanup())
      // REPLAY: the snapshot brings the consumed state back and it is accepted again.
      expect(await vpStore(second.client).take(state)).toBeDefined()
    }, 30_000)
  })

  describe('replica failover', () => {
    async function primaryWithReplica() {
      const primary = await redisWith()
      const proxy = await FreezableProxy.start(primary.server.port)
      cleanup.push(() => proxy.close())
      const replica = await redisWith(['--replicaof', '127.0.0.1', String(proxy.port)])
      await waitFor(async () => {
        const info = await replica.client.sendCommand(['INFO', 'replication']) as string
        return info.includes('master_link_status:up')
      }, 15_000, 'replica link up')
      return { primary, proxy, replica }
    }

    test('UNSAFE CONFIGURATION: minReplicas 0 with replica failover resurrects a consumed state (accepted twice)', async () => {
      const { primary, proxy, replica } = await primaryWithReplica()
      const state = token()
      await vpStore(primary.client).save(vpTx(state))
      expect(await primary.client.sendCommand(['WAIT', '1', '5000'])).toBe(1) // replica has the state

      proxy.frozen = true // partition the replication link
      expect(await vpStore(primary.client).take(state)).toBeDefined() // accepted on primary
      // Detection signal: the consume was NOT acknowledged by any replica.
      expect(await primary.client.sendCommand(['WAIT', '1', '300'])).toBe(0)

      await primary.server.crash()                                    // primary dies
      expect(await replica.client.sendCommand(['REPLICAOF', 'NO', 'ONE'])).toBe('OK') // failover
      // REPLAY: the promoted replica still holds the consumed state.
      expect(await vpStore(replica.client).take(state)).toBeDefined()
    }, 30_000)

    test('consumeAck gate: resurrected state on a promoted primary is accepted exactly once after a replica re-attaches', async () => {
      const { primary, proxy, replica } = await primaryWithReplica()
      const state = token()
      await vpStore(primary.client, 1).save(vpTx(state))
      expect(await primary.client.sendCommand(['WAIT', '1', '5000'])).toBe(1)

      proxy.frozen = true
      await expect(vpStore(primary.client, 1).take(state)).rejects.toThrow('not acknowledged') // 0 acceptances
      await primary.server.crash()
      await replica.client.sendCommand(['REPLICAOF', 'NO', 'ONE'])
      // The promoted replica still holds the state the old primary consumed
      // (resurrection). It was never accepted, so one acceptance is still allowed.
      const fresh = await redisWith(['--replicaof', '127.0.0.1', String(replica.server.port)])
      await waitFor(async () => {
        const info = await fresh.client.sendCommand(['INFO', 'replication']) as string
        return info.includes('master_link_status:up')
      }, 15_000, 'new replica link up')
      // Liveness precondition only: wait until the new replica really acknowledges
      // writes. If it does not, the gate rejects (0 acceptances), which is safe.
      await waitFor(async () => {
        await replica.client.sendCommand(['SET', NAMESPACE + ':probe', '1', 'PX', '5000'])
        return (await replica.client.sendCommand(['WAIT', '1', '1000'])) === 1
      }, 15_000, 'new replica acknowledging writes')

      const results = await Promise.allSettled([1, 2, 3].map(() => vpStore(replica.client, 1).take(state)))
      const accepted = results.filter(r => r.status === 'fulfilled' && r.value !== undefined)
      expect(accepted).toHaveLength(1) // first and only acceptance across the whole failover
      expect(await vpStore(replica.client, 1).take(state)).toBeUndefined()
    }, 30_000)

    test('consumeAck gate accepts when a healthy replica acknowledges', async () => {
      const { primary } = await primaryWithReplica()
      const state = token()
      await vpStore(primary.client, 1).save(vpTx(state))
      expect(await vpStore(primary.client, 1).take(state)).toBeDefined()
      expect(await vpStore(primary.client, 1).take(state)).toBeUndefined()
    }, 30_000)

    test('when the consume is acknowledged by WAIT before the primary dies, the promoted replica does not resurrect it', async () => {
      const { primary, replica } = await primaryWithReplica()
      const state = token()
      await vpStore(primary.client).save(vpTx(state))
      expect(await primary.client.sendCommand(['WAIT', '1', '5000'])).toBe(1)
      expect(await vpStore(primary.client).take(state)).toBeDefined()
      expect(await primary.client.sendCommand(['WAIT', '1', '5000'])).toBe(1) // consume replicated

      await primary.server.crash()
      await replica.client.sendCommand(['REPLICAOF', 'NO', 'ONE'])
      expect(await vpStore(replica.client).take(state)).toBeUndefined()
    }, 30_000)
  })
})
