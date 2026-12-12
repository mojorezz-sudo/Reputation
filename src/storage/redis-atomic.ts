import { base64url } from 'jose'
import type { IssuanceSessionStore, PrivateIssuanceSession } from '../issuance/secure-session.js'
import type { OpenId4VpTransaction, OpenId4VpTransactionStore } from '../openid4vp/interop/types.js'
import type { PendingVerifiedPresentation, VerifiedPresentationStore } from '../openid4vp/interop/response.js'

/**
 * Redis >=6.2. Production connector MUST use TLS, auth, least-privilege ACL,
 * no eviction for these keys, bounded timeouts and redacted logs.
 */
export interface RedisAtomicClient {
  sendCommand(command: readonly string[]): Promise<unknown>
}
export type RedisStoreOptions = Readonly<{
  redis: RedisAtomicClient
  namespace: string
  /** Non-extractable AES-256-GCM key provisioned by KMS / secure server config. */
  encryptionKey: CryptoKey
  /** Independent non-extractable HMAC-SHA256 session-binding key. */
  sessionBindingKey: CryptoKey
  clock?: () => number
  /**
   * REQUIRED, explicit consume-acknowledgement policy (ADR 0012/0013).
   *
   * After a one-time state is consumed on the primary, the store issues
   * `WAIT minReplicas timeoutMs`. If fewer replicas acknowledge, the consume is
   * treated as NOT durable and the request is REJECTED (fail closed): the state
   * is already gone on the primary, so the caller must restart the flow, and a
   * replica that missed the delete never yields a SECOND acceptance.
   *
   * minReplicas = 0 is only for a single-node deployment verified with
   * assertRedisDurabilityConfig (AOF appendfsync always, noeviction). With any
   * replica-based failover, 0 is a known replay risk (ADR 0012 test 10).
   */
  consumeAck: Readonly<{ minReplicas: number; timeoutMs: number }>
}>
const CONSUME_FOR_SESSION = [
  "local value = redis.call('GET', KEYS[1])",
  "if not value then return false end",
  "local ok, item = pcall(cjson.decode, value)",
  "if not ok or type(item) ~= 'table' then return false end",
  "if item.sessionBinding ~= ARGV[1] then return false end",
  "redis.call('DEL', KEYS[1])",
  "return value",
].join('\n')
const MAX_TTL = 10 * 60_000
const MAX_ACK_TIMEOUT = 5_000
const MAX_ACK_REPLICAS = 16
const MAX_PLAINTEXT = 8192
const MAX_ENVELOPE = 20_000
const encoder = new TextEncoder()

function object(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === 'object' && !Array.isArray(value)
}

export class RedisAtomicEnvelope {
  readonly #client: RedisAtomicClient
  readonly #prefix: string
  readonly #clock: () => number
  readonly #encryptionKey: CryptoKey
  readonly #bindingKey: CryptoKey
  readonly #ackReplicas: number
  readonly #ackTimeout: number

  constructor(options: RedisStoreOptions) {
    if (!/^[a-zA-Z0-9:_-]{3,80}$/.test(options.namespace)) {
      throw new Error('Invalid Redis namespace')
    }
    const encryption = options.encryptionKey
    const binding = options.sessionBindingKey
    if (!encryption || !binding ||
        encryption.algorithm.name !== 'AES-GCM' ||
        !('length' in encryption.algorithm) ||
        encryption.algorithm.length !== 256 ||
        encryption.extractable ||
        !encryption.usages.includes('encrypt') ||
        !encryption.usages.includes('decrypt') ||
        binding.algorithm.name !== 'HMAC' ||
        !('hash' in binding.algorithm) ||
        (binding.algorithm as HmacKeyAlgorithm).hash.name !== 'SHA-256' ||
        binding.extractable ||
        !binding.usages.includes('sign')) {
      throw new Error('Redis storage requires nonextractable AES-256-GCM and HMAC-SHA256 keys')
    }
    const ack = options.consumeAck
    if (!ack || !Number.isSafeInteger(ack.minReplicas) ||
        ack.minReplicas < 0 || ack.minReplicas > MAX_ACK_REPLICAS ||
        !Number.isSafeInteger(ack.timeoutMs) ||
        ack.timeoutMs < 1 || ack.timeoutMs > MAX_ACK_TIMEOUT) {
      throw new Error('Redis storage requires an explicit consumeAck policy')
    }
    this.#ackReplicas = ack.minReplicas
    this.#ackTimeout = ack.timeoutMs
    this.#encryptionKey = options.encryptionKey
    this.#bindingKey = options.sessionBindingKey
    this.#client = options.redis
    this.#prefix = options.namespace
    this.#clock = options.clock ?? (() => Date.now())
  }

  async #key(kind: string, token: string): Promise<string> {
    if (!/^[a-zA-Z0-9_-]{32,128}$/.test(token)) {
      throw new Error('Invalid opaque nonce/state')
    }
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(token))
    const hex = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
    return this.#prefix + ':' + kind + ':' + hex
  }

  async #sessionTag(redisKey: string, session: string): Promise<string> {
    const tag = await crypto.subtle.sign(
      'HMAC', this.#bindingKey, encoder.encode(redisKey + '\0' + session),
    )
    return base64url.encode(new Uint8Array(tag))
  }

  async save(kind: string, token: string, expiresAt: number, record: object): Promise<void> {
    const ttl = Math.floor(expiresAt - this.#clock())
    if (!Number.isSafeInteger(ttl) || ttl < 1 || ttl > MAX_TTL) {
      throw new Error('Invalid nonce lifetime')
    }
    const plaintext = JSON.stringify(record)
    if (plaintext.length > MAX_PLAINTEXT) throw new Error('Oversized nonce envelope')
    const key = await this.#key(kind, token)
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const ciphertext = await crypto.subtle.encrypt({
      name: 'AES-GCM',
      iv,
      additionalData: encoder.encode(key),
      tagLength: 128,
    }, this.#encryptionKey, encoder.encode(plaintext))
    const rec = record as Record<string, unknown>
    const session = typeof rec.holderSessionId === 'string' ? rec.holderSessionId :
      typeof rec.initiatedBySession === 'string' ? rec.initiatedBySession : undefined
    const sessionBinding = session === undefined ? undefined : await this.#sessionTag(key, session)
    const envelope = JSON.stringify({
      v: 1,
      iv: base64url.encode(iv),
      ciphertext: base64url.encode(new Uint8Array(ciphertext)),
      sessionBinding,
    })
    if (envelope.length > MAX_ENVELOPE) throw new Error('Oversized encrypted nonce envelope')
    const answer = await this.#client.sendCommand([
      'SET', key, envelope, 'PX', String(ttl), 'NX',
    ])
    if (answer !== 'OK') throw new Error('Atomic store collision or unavailable Redis')
  }

  async take(kind: string, token: string, session?: string): Promise<unknown> {
    const key = await this.#key(kind, token)
    if (session !== undefined && !session.trim()) throw new Error('Session required')
    const binding = session === undefined ? undefined : await this.#sessionTag(key, session)
    const answer = binding === undefined
      ? await this.#client.sendCommand(['GETDEL', key])
      : await this.#client.sendCommand([
          'EVAL', CONSUME_FOR_SESSION, '1', key, binding,
        ])
    if (answer === null || answer === false) return undefined
    if (typeof answer !== 'string' || answer.length > MAX_ENVELOPE) {
      throw new Error('Corrupt Redis response')
    }
    // The state is now deleted on the primary. Accept it only once the delete
    // is acknowledged by the required replicas; otherwise reject (fail closed).
    if (this.#ackReplicas > 0) {
      let acked: unknown
      try {
        acked = await this.#client.sendCommand([
          'WAIT', String(this.#ackReplicas), String(this.#ackTimeout),
        ])
      } catch {
        throw new Error('Consume not acknowledged by replicas; rejected')
      }
      if (typeof acked !== 'number' || !Number.isSafeInteger(acked) ||
          acked < this.#ackReplicas) {
        throw new Error('Consume not acknowledged by replicas; rejected')
      }
    }
    const envelope: unknown = JSON.parse(answer)
    if (!object(envelope) || envelope.v !== 1 ||
        typeof envelope.iv !== 'string' ||
        typeof envelope.ciphertext !== 'string' ||
        (binding !== undefined && envelope.sessionBinding !== binding)) {
      throw new Error('Invalid protected Redis envelope')
    }
    let decoded: unknown
    try {
      const iv = Uint8Array.from(base64url.decode(envelope.iv))
      if (iv.length !== 12) throw new Error('Invalid nonce')
      const plaintext = await crypto.subtle.decrypt({
        name: 'AES-GCM',
        iv,
        additionalData: encoder.encode(key),
        tagLength: 128,
      }, this.#encryptionKey, Uint8Array.from(base64url.decode(envelope.ciphertext)))
      decoded = JSON.parse(new TextDecoder().decode(plaintext)) as unknown
    } catch {
      throw new Error('Encrypted Redis envelope authentication failed')
    }
    if (!object(decoded) || (session !== undefined &&
        decoded.holderSessionId !== session &&
        decoded.initiatedBySession !== session)) {
      throw new Error('Corrupt or wrong-session encrypted Redis record')
    }
    return decoded
  }
}

/**
 * Stores just trusted server-owned issuance state. Wrong holder session never
 * consumes the challenge, including under concurrent multi-replica requests.
 */
export class RedisIssuanceSessionStore implements IssuanceSessionStore {
  readonly #db: RedisAtomicEnvelope
  constructor(config: RedisStoreOptions) { this.#db = new RedisAtomicEnvelope(config) }

  async save(session: PrivateIssuanceSession): Promise<void> {
    await this.#db.save('issue', session.nonce, Date.parse(session.expiresAt), {
      ...session,
      verifiedOwnership: {
        ...session.verifiedOwnership,
        verifiedAt: session.verifiedOwnership.verifiedAt.toISOString(),
      },
    })
  }

  async take(nonce: string, holderSessionId: string): Promise<PrivateIssuanceSession | undefined> {
    const value = await this.#db.take('issue', nonce, holderSessionId)
    if (value === undefined) return undefined
    if (!object(value) || !object(value.verifiedOwnership) ||
        value.nonce !== nonce || value.holderSessionId !== holderSessionId ||
        typeof value.audience !== 'string' || typeof value.issuedAt !== 'string' ||
        typeof value.expiresAt !== 'string' || typeof value.thresholdDate !== 'string' ||
        value.verifiedOwnership.ok !== true ||
        typeof value.verifiedOwnership.address !== 'string' ||
        typeof value.verifiedOwnership.chainId !== 'number' ||
        typeof value.verifiedOwnership.verifiedAt !== 'string' ||
        !Number.isFinite(Date.parse(value.verifiedOwnership.verifiedAt))) {
      throw new Error('Corrupt issuance session')
    }
    return {
      nonce,
      holderSessionId,
      audience: value.audience,
      issuedAt: value.issuedAt,
      expiresAt: value.expiresAt,
      thresholdDate: value.thresholdDate,
      verifiedOwnership: {
        ok: true,
        address: value.verifiedOwnership.address as PrivateIssuanceSession['verifiedOwnership']['address'],
        chainId: value.verifiedOwnership.chainId,
        verifiedAt: new Date(value.verifiedOwnership.verifiedAt),
      },
    }
  }
}

export class RedisVerifiedPresentationStore implements VerifiedPresentationStore {
  readonly #db: RedisAtomicEnvelope
  constructor(config: RedisStoreOptions) { this.#db = new RedisAtomicEnvelope(config) }

  async save(value: PendingVerifiedPresentation): Promise<void> {
    await this.#db.save('confirm', value.code, value.expiresAt, value)
  }

  async take(code: string, initiatedBySession: string): Promise<PendingVerifiedPresentation | undefined> {
    const value = await this.#db.take('confirm', code, initiatedBySession)
    if (value === undefined) return undefined
    if (!object(value) || value.code !== code ||
        value.initiatedBySession !== initiatedBySession ||
        typeof value.expiresAt !== 'number' ||
        !object(value.result) || value.result.status !== 'satisfied' ||
        typeof value.result.chainId !== 'number' ||
        !Number.isSafeInteger(value.result.chainId) ||
        typeof value.result.thresholdDate !== 'string') {
      throw new Error('Corrupt verified presentation')
    }
    return {
      code, initiatedBySession, expiresAt: value.expiresAt,
      result: {
        status: 'satisfied',
        chainId: value.result.chainId,
        thresholdDate: value.result.thresholdDate,
      },
    }
  }
}

/** Key registry is trusted server config; NEVER loaded from untrusted Redis. */
export type TrustedIssuerKeyResolver = (
  issuer: string, kid: string,
) => Promise<CryptoKey | undefined> | CryptoKey | undefined

/**
 * JSON cannot safely serialize a CryptoKey. Only issuer + kid are persisted;
 * the pinned issuer public key is resolved from a server-controlled registry.
 */
export class RedisOpenId4VpTransactionStore implements OpenId4VpTransactionStore {
  readonly #db: RedisAtomicEnvelope
  readonly #resolve: TrustedIssuerKeyResolver
  constructor(options: RedisStoreOptions & { resolveIssuerKey: TrustedIssuerKeyResolver }) {
    this.#db = new RedisAtomicEnvelope(options)
    this.#resolve = options.resolveIssuerKey
  }

  async save(tx: OpenId4VpTransaction): Promise<void> {
    const { issuerPublicKey: _key, ...serializablePolicy } = tx.policy
    if (tx.format !== 'jwt_vc_json' && tx.format !== 'dc+sd-jwt') {
      throw new Error('VP credential format must be explicitly pinned')
    }
    await this.#db.save('vp', tx.state, tx.expiresAt, {
      ...tx,
      policy: serializablePolicy,
    })
  }

  async take(state: string): Promise<OpenId4VpTransaction | undefined> {
    const v = await this.#db.take('vp', state)
    if (v === undefined) return undefined
    if (!object(v) || !object(v.policy) ||
        v.state !== state || typeof v.nonce !== 'string' ||
        typeof v.clientId !== 'string' || typeof v.responseUri !== 'string' ||
        typeof v.initiatedBySession !== 'string' ||
        typeof v.issuedAt !== 'number' || typeof v.expiresAt !== 'number' ||
        typeof v.policy.issuer !== 'string' ||
        typeof v.policy.issuerKeyId !== 'string' ||
        typeof v.policy.chainId !== 'number' ||
        typeof v.policy.methodologyVersion !== 'string' ||
        typeof v.policy.requiredThresholdDate !== 'string' ||
        (v.format !== 'jwt_vc_json' && v.format !== 'dc+sd-jwt')) {
      throw new Error('Corrupt VP transaction')
    }
    const key = await this.#resolve(v.policy.issuer, v.policy.issuerKeyId)
    if (!key) throw new Error('Pinned issuer key unavailable')
    return {
      state,
      nonce: v.nonce, clientId: v.clientId, responseUri: v.responseUri,
      initiatedBySession: v.initiatedBySession,
      issuedAt: v.issuedAt, expiresAt: v.expiresAt,
      ...(v.format === 'dc+sd-jwt' ? { format: 'dc+sd-jwt' as const } :
        v.format === 'jwt_vc_json' ? { format: 'jwt_vc_json' as const } : {}),
      policy: {
        issuer: v.policy.issuer,
        issuerKeyId: v.policy.issuerKeyId,
        issuerPublicKey: key,
        chainId: v.policy.chainId,
        methodologyVersion: v.policy.methodologyVersion,
        requiredThresholdDate: v.policy.requiredThresholdDate,
      },
    }
  }
}

function configValue(reply: unknown, name: string): string {
  // RESP2: [name, value]; RESP3 map clients may return an object.
  if (Array.isArray(reply) && reply.length === 2 && reply[0] === name &&
      typeof reply[1] === 'string') return reply[1]
  if (object(reply) && typeof reply[name] === 'string') return reply[name] as string
  throw new Error('Unreadable Redis config ' + name)
}

/**
 * Startup guard (ADR 0013). Fails closed unless the server persists every
 * write before acknowledging it and never evicts replay state:
 *   appendonly yes, appendfsync always, maxmemory-policy noeviction.
 * RDB-only persistence can resurrect a consumed one-time state after a crash
 * (ADR 0012 test 9). If CONFIG is disabled (common on managed Redis), this
 * throws; verify the equivalent guarantees with the provider instead and do
 * not bypass the check silently.
 */
export async function assertRedisDurabilityConfig(client: RedisAtomicClient): Promise<void> {
  const required: ReadonlyArray<readonly [string, string]> = [
    ['appendonly', 'yes'],
    ['appendfsync', 'always'],
    ['maxmemory-policy', 'noeviction'],
  ]
  for (const [name, want] of required) {
    let reply: unknown
    try {
      reply = await client.sendCommand(['CONFIG', 'GET', name])
    } catch {
      throw new Error('Cannot verify Redis durability config: ' + name)
    }
    const got = configValue(reply, name)
    if (got !== want) {
      throw new Error('Unsafe Redis config: ' + name + '=' + got + ' (require ' + want + ')')
    }
  }
}
