/**
 * Privacy-preserving credential status via IETF Token Status List
 * (draft-ietf-oauth-status-list-21, RFC Editor queue at time of writing).
 * Profile and rationale: ADR 0014.
 *
 * - A credential carries `status.status_list = { idx, uri }`.
 * - The issuer publishes ONE signed, compressed bit array per list
 *   (`typ: statuslist+jwt`). Verifiers fetch the whole list, never a
 *   per-credential URL, so the status provider cannot tell which credential
 *   (or holder, or verifier) is being checked ("herd privacy").
 * - Indices are random and never reused; lists have a large minimum size.
 *
 * NOT solved here (see ADR 0014): the (uri, idx) pair is a stable value inside
 * the signed credential, so colluding verifiers can still link presentations
 * of the SAME credential, exactly as they already can via the issuer JWT bytes.
 */
import { base64url, decodeJwt, decodeProtectedHeader, jwtVerify, SignJWT } from 'jose'
import type { CredentialStatus, CredentialStatusChecker } from '../verifier/types.js'

export const STATUS_LIST_JWT_TYPE = 'statuslist+jwt'
export const STATUS_LIST_DRAFT_VERSION = 'draft-ietf-oauth-status-list-21'
/** Herd-privacy floor: 2^17 entries (the W3C Bitstring Status List minimum). */
export const MIN_STATUS_LIST_ENTRIES = 131_072
export const MAX_STATUS_LIST_ENTRIES = 8_388_608
/** Random allocation stops at half capacity: keeps allocation fast and the list a crowd. */
export const MAX_STATUS_LIST_FILL = 0.5

export const TOKEN_STATUS = Object.freeze({ VALID: 0, INVALID: 1, SUSPENDED: 2 })

export type StatusListReference = Readonly<{ uri: string; idx: number }>
export type StatusClaim = Readonly<{ status_list: StatusListReference }>

const MAX_URI_LENGTH = 512
const MAX_STATUS_TOKEN_BYTES = 256_000
const CLOCK_SKEW_SECONDS = 60

// ---------------------------------------------------------------- encoding

async function pump(stream: ReadableStream<Uint8Array>, maxBytes: number): Promise<Uint8Array> {
  const reader = stream.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  for (;;) {
    const { done, value } = await reader.read()
    if (done) break
    total += value.byteLength
    if (total > maxBytes) {
      await reader.cancel()
      throw new Error('Status list exceeds size limit')
    }
    chunks.push(value)
  }
  const out = new Uint8Array(total)
  let at = 0
  for (const c of chunks) { out.set(c, at); at += c.byteLength }
  return out
}

/** ZLIB (RFC 1950) DEFLATE, as the draft requires for `lst`. */
async function zlibDeflate(bytes: Uint8Array): Promise<Uint8Array> {
  const stream = new Blob([bytes as BlobPart]).stream().pipeThrough(new CompressionStream('deflate'))
  return pump(stream, MAX_STATUS_LIST_ENTRIES)
}

/** Inflate with a hard output cap so a hostile list cannot exhaust memory. */
async function zlibInflate(bytes: Uint8Array, maxBytes: number): Promise<Uint8Array> {
  const stream = new Blob([bytes as BlobPart]).stream().pipeThrough(new DecompressionStream('deflate'))
  return pump(stream, maxBytes)
}

/** Read the status value at `idx`; blocks are packed from the least significant bit. */
export function readStatus(list: Uint8Array, bits: 1 | 2 | 4 | 8, idx: number): number | undefined {
  if (!Number.isSafeInteger(idx) || idx < 0) return undefined
  const perByte = 8 / bits
  const byte = list[Math.floor(idx / perByte)]
  if (byte === undefined) return undefined
  const shift = (idx % perByte) * bits
  return (byte >> shift) & ((1 << bits) - 1)
}

function validEntryCount(n: number): boolean {
  return Number.isSafeInteger(n) && n >= MIN_STATUS_LIST_ENTRIES &&
    n <= MAX_STATUS_LIST_ENTRIES && n % 8 === 0
}

/** Allowed shape for a status-list URI: clean https, no query, fragment or credentials. */
function cleanHttpsUri(value: unknown): value is string {
  if (typeof value !== 'string' || !value || value.length > MAX_URI_LENGTH) return false
  let url: URL
  try { url = new URL(value) } catch { return false }
  return url.protocol === 'https:' && url.href === value &&
    !url.username && !url.password && !url.search && !url.hash
}

function record(value: unknown): Record<string, unknown> | undefined {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? value as Record<string, unknown> : undefined
}

// ---------------------------------------------------------------- issuer side

export interface StatusListIssuer {
  /** Allocate a fresh random index for a new credential; optionally record its source. */
  allocate(input: Readonly<{ credentialId: string; parentCredentialId?: string }>): Promise<StatusListReference>
  /**
   * Mark a credential INVALID. If the ID is a source (parent) credential, every
   * credential derived from it, transitively, is invalidated too. Returns false
   * if the ID is unknown to this issuer.
   */
  revoke(credentialId: string): Promise<boolean>
  /** A freshly signed Status List Token for publication by the Status Provider. */
  signToken(now: Date): Promise<string>
  readonly uri: string
}

export type StatusListIssuerOptions = Readonly<{
  uri: string
  issuer: string
  kid: string
  privateKey: CryptoKey
  entries?: number
  /** RECOMMENDED cache hint for verifiers, seconds. */
  ttlSeconds: number
  /** Token lifetime (exp - iat). Short, so an old snapshot cannot be replayed for long. */
  validitySeconds: number
  /** Test hook; production uses crypto.getRandomValues. */
  random?: (bound: number) => number
}>

function secureRandomBelow(bound: number): number {
  // Rejection sampling over 32-bit values: unbiased for any bound <= 2^32.
  const limit = Math.floor(0x1_0000_0000 / bound) * bound
  const buf = new Uint32Array(1)
  for (;;) {
    crypto.getRandomValues(buf)
    if (buf[0]! < limit) return buf[0]! % bound
  }
}

/**
 * DEVELOPMENT / SINGLE-PROCESS issuer. Index allocation and lineage live in
 * process memory: two processes would allocate the same index, and a restart
 * forgets revocations. Production needs a durable, atomic store behind the
 * same interface (ADR 0014 section E). The published token format and the
 * verifier below do not change when the store does.
 */
export class InMemoryStatusListIssuer implements StatusListIssuer {
  readonly uri: string
  readonly #issuer: string
  readonly #kid: string
  readonly #key: CryptoKey
  readonly #entries: number
  readonly #ttl: number
  readonly #validity: number
  readonly #random: (bound: number) => number
  readonly #bits: Uint8Array
  readonly #allocated: Uint8Array
  #allocatedCount = 0
  readonly #byCredential = new Map<string, number>()
  readonly #children = new Map<string, Set<string>>()

  constructor(options: StatusListIssuerOptions) {
    const entries = options.entries ?? MIN_STATUS_LIST_ENTRIES
    if (!cleanHttpsUri(options.uri)) throw new Error('Status list URI must be a clean https URL')
    if (!options.issuer || !options.kid) throw new Error('Status list issuer and kid are required')
    if (!validEntryCount(entries)) throw new Error('Status list size outside the privacy profile')
    if (!Number.isSafeInteger(options.ttlSeconds) || options.ttlSeconds < 60 ||
        !Number.isSafeInteger(options.validitySeconds) ||
        options.validitySeconds < options.ttlSeconds ||
        options.validitySeconds > 86_400) throw new Error('Invalid status list ttl/validity')
    this.uri = options.uri
    this.#issuer = options.issuer
    this.#kid = options.kid
    this.#key = options.privateKey
    this.#entries = entries
    this.#ttl = options.ttlSeconds
    this.#validity = options.validitySeconds
    this.#random = options.random ?? secureRandomBelow
    this.#bits = new Uint8Array(entries / 8)
    this.#allocated = new Uint8Array(entries / 8)
  }

  async allocate(input: Readonly<{ credentialId: string; parentCredentialId?: string }>): Promise<StatusListReference> {
    if (!input.credentialId || this.#byCredential.has(input.credentialId)) {
      throw new Error('Missing or duplicate credential ID')
    }
    if (this.#allocatedCount + 1 > this.#entries * MAX_STATUS_LIST_FILL) {
      throw new Error('Status list capacity reached; provision a new list')
    }
    let idx: number
    for (;;) {
      idx = this.#random(this.#entries)
      if (!Number.isSafeInteger(idx) || idx < 0 || idx >= this.#entries) throw new Error('Bad random index')
      const mask = 1 << (idx % 8)
      const at = idx >> 3
      if ((this.#allocated[at]! & mask) === 0) {
        this.#allocated[at] = this.#allocated[at]! | mask // never reused, even after expiry
        break
      }
    }
    this.#allocatedCount++
    this.#byCredential.set(input.credentialId, idx)
    if (input.parentCredentialId) {
      const set = this.#children.get(input.parentCredentialId) ?? new Set<string>()
      set.add(input.credentialId)
      this.#children.set(input.parentCredentialId, set)
    }
    return { uri: this.uri, idx }
  }

  async revoke(credentialId: string): Promise<boolean> {
    let known = false
    const seen = new Set<string>()
    const queue = [credentialId]
    while (queue.length) {
      const id = queue.pop()!
      if (seen.has(id)) continue
      seen.add(id)
      const idx = this.#byCredential.get(id)
      if (idx !== undefined) {
        this.#bits[idx >> 3] = this.#bits[idx >> 3]! | (1 << (idx % 8))
        known = true
      }
      const kids = this.#children.get(id)
      if (kids) { known = true; queue.push(...kids) }
    }
    return known
  }

  async signToken(now: Date): Promise<string> {
    const iat = Math.floor(now.getTime() / 1000)
    if (!Number.isSafeInteger(iat)) throw new Error('Invalid time')
    const lst = base64url.encode(await zlibDeflate(this.#bits))
    return new SignJWT({
      ttl: this.#ttl,
      status_list: { bits: 1, lst },
    })
      .setProtectedHeader({ typ: STATUS_LIST_JWT_TYPE, alg: 'ES256', kid: this.#kid })
      .setIssuer(this.#issuer)
      .setSubject(this.uri)
      .setIssuedAt(iat)
      .setExpirationTime(iat + this.#validity)
      .sign(this.#key)
  }
}

// ---------------------------------------------------------------- verifier side

export type TokenStatusListCheckerOptions = Readonly<{
  /** The only issuer whose credentials and status lists this checker accepts. */
  trustedIssuer: string
  /** Pinned status-list signing keys by kid. May differ from credential keys. */
  statusListKeys: ReadonlyMap<string, CryptoKey>
  /** Every status list URI must start with this clean https prefix. */
  allowedUriPrefix: string
  /**
   * Fetch the Status List Token at `uri`. MUST be a plain GET with no cookies,
   * credentials, Referer or per-presentation identifiers; never follow
   * redirects to other hosts. Prefer scheduled prefetching so request timing
   * does not reveal when a presentation happened.
   */
  fetchToken: (uri: string) => Promise<string>
  clock?: () => number
  /** Upper bound on how long a list is cached, whatever ttl says. Default 3600 s. */
  maxCacheSeconds?: number
  /** Upper bound on exp - iat accepted from the issuer. Default 86400 s. */
  maxTokenLifetimeSeconds?: number
}>

type CachedList = Readonly<{
  list: Uint8Array
  bits: 1 | 2 | 4 | 8
  iat: number
  exp: number
  refreshAt: number
}>

/**
 * Verifier-side status check. It must only be called on a credential whose
 * signature and issuer the caller has ALREADY verified; it reads the `status`
 * claim from that credential. Every failure returns 'unknown' (fail closed):
 * a stale, unsigned, rolled-back, oversized or unreachable list never yields
 * 'valid'.
 */
export class TokenStatusListChecker implements CredentialStatusChecker {
  readonly #o: Required<Omit<TokenStatusListCheckerOptions, 'clock'>> & { clock: () => number }
  readonly #cache = new Map<string, CachedList>()
  readonly #newestIat = new Map<string, number>()
  readonly #inFlight = new Map<string, Promise<CachedList>>()

  constructor(options: TokenStatusListCheckerOptions) {
    if (!options.trustedIssuer || !options.statusListKeys.size ||
        typeof options.fetchToken !== 'function' ||
        !cleanHttpsUri(options.allowedUriPrefix) || !options.allowedUriPrefix.endsWith('/')) {
      throw new Error('Invalid status list checker configuration')
    }
    const maxCache = options.maxCacheSeconds ?? 3600
    const maxLifetime = options.maxTokenLifetimeSeconds ?? 86_400
    if (!Number.isSafeInteger(maxCache) || maxCache < 1 || maxCache > 86_400 ||
        !Number.isSafeInteger(maxLifetime) || maxLifetime < 60 || maxLifetime > 7 * 86_400) {
      throw new Error('Invalid status list cache bounds')
    }
    this.#o = {
      trustedIssuer: options.trustedIssuer,
      statusListKeys: options.statusListKeys,
      allowedUriPrefix: options.allowedUriPrefix,
      fetchToken: options.fetchToken,
      clock: options.clock ?? (() => Date.now()),
      maxCacheSeconds: maxCache,
      maxTokenLifetimeSeconds: maxLifetime,
    }
  }

  /** Warm the cache ahead of presentations, decoupling fetch timing from use. */
  async prefetch(uri: string): Promise<void> {
    if (!this.#allowedUri(uri)) throw new Error('Status list URI not allowed')
    await this.#load(uri, true)
  }

  async check(input: { credentialJwt: string; issuer: string; issuerKeyId: string }): Promise<CredentialStatus> {
    try {
      if (input.issuer !== this.#o.trustedIssuer) return 'unknown'
      const claim = record(decodeJwt(input.credentialJwt).status)
      const ref = record(claim?.status_list)
      if (!ref || typeof ref.idx !== 'number' || !Number.isSafeInteger(ref.idx) || ref.idx < 0 ||
          !this.#allowedUri(ref.uri)) return 'unknown'
      const cached = await this.#load(ref.uri, false)
      const value = readStatus(cached.list, cached.bits, ref.idx)
      if (value === TOKEN_STATUS.VALID) return 'valid'
      if (value === TOKEN_STATUS.INVALID) return 'revoked'
      return 'unknown' // SUSPENDED and application values are not in this profile
    } catch {
      return 'unknown'
    }
  }

  #allowedUri(uri: unknown): uri is string {
    return cleanHttpsUri(uri) && uri.startsWith(this.#o.allowedUriPrefix) &&
      uri.length > this.#o.allowedUriPrefix.length
  }

  async #load(uri: string, force: boolean): Promise<CachedList> {
    const now = this.#o.clock() / 1000
    const hit = this.#cache.get(uri)
    if (!force && hit && now < hit.refreshAt && now < hit.exp) return hit
    const pending = this.#inFlight.get(uri)
    if (pending) return pending
    const job = this.#fetchAndVerify(uri).finally(() => this.#inFlight.delete(uri))
    this.#inFlight.set(uri, job)
    try {
      return await job
    } catch (e) {
      // Never fall back to a stale copy: an outage or an attack yields 'unknown'.
      this.#cache.delete(uri)
      throw e
    }
  }

  async #fetchAndVerify(uri: string): Promise<CachedList> {
    const token = await this.#o.fetchToken(uri)
    if (typeof token !== 'string' || token.length > MAX_STATUS_TOKEN_BYTES ||
        token.split('.').length !== 3) throw new Error('Malformed status list token')
    const header = decodeProtectedHeader(token)
    const key = typeof header.kid === 'string' ? this.#o.statusListKeys.get(header.kid) : undefined
    if (!key) throw new Error('Untrusted status list key')
    const now = this.#o.clock()
    const { payload } = await jwtVerify(token, key, {
      typ: STATUS_LIST_JWT_TYPE,
      algorithms: ['ES256'],
      issuer: this.#o.trustedIssuer,
      subject: uri,
      currentDate: new Date(now),
      requiredClaims: ['iat', 'exp', 'sub'],
    })
    const seconds = now / 1000
    const iat = payload.iat!
    const exp = payload.exp!
    const ttl = payload.ttl
    const sl = record(payload.status_list)
    const bits = sl?.bits
    if (payload.sub !== uri ||
        !Number.isSafeInteger(iat) || !Number.isSafeInteger(exp) ||
        iat > seconds + CLOCK_SKEW_SECONDS || exp <= iat ||
        exp - iat > this.#o.maxTokenLifetimeSeconds ||
        typeof ttl !== 'number' || !Number.isSafeInteger(ttl) || ttl < 1 ||
        !sl || (bits !== 1 && bits !== 2 && bits !== 4 && bits !== 8) ||
        typeof sl.lst !== 'string' || !/^[A-Za-z0-9_-]+$/.test(sl.lst)) {
      throw new Error('Invalid status list token claims')
    }
    // Anti-rollback: never accept an older snapshot than one already seen.
    const newest = this.#newestIat.get(uri)
    if (newest !== undefined && iat < newest) throw new Error('Status list rollback')
    const list = await zlibInflate(base64url.decode(sl.lst), MAX_STATUS_LIST_ENTRIES)
    if (!validEntryCount((list.byteLength * 8) / bits)) throw new Error('Status list size outside profile')
    this.#newestIat.set(uri, iat)
    const cached: CachedList = {
      list, bits, iat, exp,
      refreshAt: seconds + Math.min(ttl, this.#o.maxCacheSeconds),
    }
    this.#cache.set(uri, cached)
    return cached
  }
}

/** Shape check for issuers before embedding a status reference in a credential. */
export function statusClaim(ref: StatusListReference): StatusClaim {
  if (!cleanHttpsUri(ref.uri) || !Number.isSafeInteger(ref.idx) || ref.idx < 0) {
    throw new Error('Invalid status list reference')
  }
  return { status_list: { idx: ref.idx, uri: ref.uri } }
}
