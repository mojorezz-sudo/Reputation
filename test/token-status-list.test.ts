/// <reference types="node" />
/**
 * Token Status List (ADR 0014): wire format, herd privacy, lineage, caching
 * and fail-closed verification. Cross-checks the encoding with node:zlib,
 * independently of the WHATWG CompressionStream used by the implementation.
 */
import { deflateSync, inflateSync } from 'node:zlib'
import { base64url, decodeJwt, decodeProtectedHeader, generateKeyPair, SignJWT } from 'jose'
import { describe, expect, test } from 'vitest'
import {
  InMemoryStatusListIssuer,
  MIN_STATUS_LIST_ENTRIES,
  TokenStatusListChecker,
  readStatus,
  statusClaim,
  type StatusListReference,
} from '../src/status/index.js'
import { auditJwtPresentationCorrelation } from '../src/privacy/index.js'

const ISSUER = 'https://issuer.reputation.test'
const PREFIX = ISSUER + '/status/'
const URI = PREFIX + '1'
const KID = ISSUER + '/keys/status-1'
const T0 = Date.parse('2026-12-13T12:00:00.000Z')
const TTL = 300

async function setup(options: { entries?: number; random?: (n: number) => number } = {}) {
  const keys = await generateKeyPair('ES256')
  const credentialKeys = await generateKeyPair('ES256')
  const issuer = new InMemoryStatusListIssuer({
    uri: URI, issuer: ISSUER, kid: KID, privateKey: keys.privateKey,
    ttlSeconds: TTL, validitySeconds: 3600,
    ...(options.entries ? { entries: options.entries } : {}),
    ...(options.random ? { random: options.random } : {}),
  })
  const clock = { now: T0 }
  const fetched: string[] = []
  let serve: (uri: string) => Promise<string> = () => issuer.signToken(new Date(clock.now))
  const checker = new TokenStatusListChecker({
    trustedIssuer: ISSUER,
    statusListKeys: new Map([[KID, keys.publicKey]]),
    allowedUriPrefix: PREFIX,
    fetchToken: async uri => { fetched.push(uri); return serve(uri) },
    clock: () => clock.now,
  })
  /** A credential JWT carrying a status reference (signature is irrelevant to the checker). */
  const credential = async (ref: StatusListReference | Record<string, unknown> | undefined) =>
    new SignJWT(ref ? { status: { status_list: ref } } : {})
      .setProtectedHeader({ alg: 'ES256', typ: 'dc+sd-jwt' })
      .setIssuer(ISSUER)
      .sign(credentialKeys.privateKey)
  const check = async (jwt: string) => checker.check({ credentialJwt: jwt, issuer: ISSUER, issuerKeyId: 'k' })
  /** Sign an arbitrary status list token with the trusted key, for hostile-server tests. */
  const forge = async (claims: Record<string, unknown>, header: Record<string, unknown> = {}) =>
    new SignJWT(claims)
      .setProtectedHeader({ alg: 'ES256', typ: 'statuslist+jwt', kid: KID, ...header })
      .sign(keys.privateKey)
  const lst = (bytes: Uint8Array) => base64url.encode(deflateSync(bytes, { level: 9 }))
  const sec = () => Math.floor(clock.now / 1000)
  return {
    issuer, checker, clock, fetched, credential, check, forge, lst, sec, keys,
    serveWith: (fn: (uri: string) => Promise<string>) => { serve = fn },
    expireCache: () => { clock.now += (TTL + 1) * 1000 },
  }
}

describe('Token Status List encoding (draft-ietf-oauth-status-list-21)', () => {
  test('bit packing matches the draft examples (LSB first)', () => {
    // 1-bit example: statuses 1,0,0,1,1,1,0,1, 1,1,0,0,0,1,0,1 -> 0xB9 0xA3
    const one = Uint8Array.from([0xb9, 0xa3])
    expect(Array.from({ length: 16 }, (_, i) => readStatus(one, 1, i)))
      .toEqual([1, 0, 0, 1, 1, 1, 0, 1, 1, 1, 0, 0, 0, 1, 0, 1])
    // 2-bit example: statuses 1,2,0,3, 0,1,0,1, 1,2,3,3 -> 0xC9 0x44 0xF9
    const two = Uint8Array.from([0xc9, 0x44, 0xf9])
    expect(Array.from({ length: 12 }, (_, i) => readStatus(two, 2, i)))
      .toEqual([1, 2, 0, 3, 0, 1, 0, 1, 1, 2, 3, 3])
    expect(readStatus(one, 1, 16)).toBeUndefined()
    expect(readStatus(one, 1, -1)).toBeUndefined()
  })

  test('signed token has the required header and claims and a zlib-deflated list', async () => {
    const x = await setup()
    const ref = await x.issuer.allocate({ credentialId: 'urn:uuid:a' })
    await x.issuer.revoke('urn:uuid:a')
    const token = await x.issuer.signToken(new Date(T0))
    expect(decodeProtectedHeader(token)).toEqual({ alg: 'ES256', typ: 'statuslist+jwt', kid: KID })
    const claims = decodeJwt(token)
    expect(claims).toMatchObject({ iss: ISSUER, sub: URI, iat: T0 / 1000, exp: T0 / 1000 + 3600, ttl: TTL })
    const sl = claims.status_list as { bits: number; lst: string }
    expect(sl.bits).toBe(1)
    const raw = new Uint8Array(inflateSync(base64url.decode(sl.lst))) // independent zlib decoder
    expect(raw.byteLength).toBe(MIN_STATUS_LIST_ENTRIES / 8)
    expect(readStatus(raw, 1, ref.idx)).toBe(1)
    expect(raw.reduce((n, b) => n + (b ? 1 : 0), 0)).toBe(1) // only that one bit set
  })

  test('statusClaim refuses unsafe references', () => {
    expect(statusClaim({ uri: URI, idx: 7 })).toEqual({ status_list: { idx: 7, uri: URI } })
    for (const bad of [
      { uri: 'http://issuer.reputation.test/status/1', idx: 1 },
      { uri: URI + '?holder=alice', idx: 1 },
      { uri: URI + '#x', idx: 1 },
      { uri: URI, idx: -1 },
      { uri: URI, idx: 1.5 },
    ]) expect(() => statusClaim(bad)).toThrow()
  })
})

describe('issuer: herd privacy and lineage', () => {
  test('lists below the privacy floor are refused', async () => {
    const keys = await generateKeyPair('ES256')
    expect(() => new InMemoryStatusListIssuer({
      uri: URI, issuer: ISSUER, kid: KID, privateKey: keys.privateKey,
      ttlSeconds: TTL, validitySeconds: 3600, entries: 1024,
    })).toThrow('privacy profile')
  })

  test('indices are random, unique, never sequential, and collisions are retried', async () => {
    const x = await setup()
    const refs = await Promise.all(Array.from({ length: 200 }, (_, i) =>
      x.issuer.allocate({ credentialId: 'urn:uuid:' + i })))
    const idx = refs.map(r => r.idx)
    expect(new Set(idx).size).toBe(200)
    expect(new Set(refs.map(r => r.uri))).toEqual(new Set([URI])) // one shared list, no per-credential URL
    const sequentialPairs = idx.slice(1).filter((v, i) => v === idx[i]! + 1).length
    expect(sequentialPairs).toBeLessThan(5)

    const scripted = [5, 5, 5, 9]
    const y = await setup({ random: () => scripted.shift()! })
    expect((await y.issuer.allocate({ credentialId: 'a' })).idx).toBe(5)
    expect((await y.issuer.allocate({ credentialId: 'b' })).idx).toBe(9) // 5 is taken twice, retried
    await expect(y.issuer.allocate({ credentialId: 'a' })).rejects.toThrow('duplicate')
  })

  test('allocation stops at half capacity so the list stays a crowd', async () => {
    let next = 0
    const x = await setup({ random: () => next++ })
    for (let i = 0; i < MIN_STATUS_LIST_ENTRIES / 2; i++) await x.issuer.allocate({ credentialId: 'c' + i })
    await expect(x.issuer.allocate({ credentialId: 'overflow' })).rejects.toThrow('capacity')
  })

  test('revoking a source cascades transitively; siblings and unrelated credentials stay valid', async () => {
    const x = await setup()
    const child = await x.issuer.allocate({ credentialId: 'child', parentCredentialId: 'source' })
    const grandchild = await x.issuer.allocate({ credentialId: 'grandchild', parentCredentialId: 'child' })
    const other = await x.issuer.allocate({ credentialId: 'other', parentCredentialId: 'source-2' })
    expect(await x.issuer.revoke('unknown')).toBe(false)
    expect(await x.issuer.revoke('source')).toBe(true)
    expect(await x.check(await x.credential(child))).toBe('revoked')
    expect(await x.check(await x.credential(grandchild))).toBe('revoked')
    expect(await x.check(await x.credential(other))).toBe('valid')
  })
})

describe('verifier: caching, privacy and freshness', () => {
  test('one list fetch serves many credentials and concurrent checks; the URI identifies no credential', async () => {
    const x = await setup()
    const refs = await Promise.all(['a', 'b', 'c'].map(id => x.issuer.allocate({ credentialId: id })))
    const jwts = await Promise.all(refs.map(r => x.credential(r)))
    const results = await Promise.all([...jwts, ...jwts, ...jwts].map(j => x.check(j)))
    expect(results.every(r => r === 'valid')).toBe(true)
    expect(x.fetched).toEqual([URI]) // exactly one request, for the shared list only
  })

  test('revocation shows after ttl; within ttl the cached list is used (bounded staleness)', async () => {
    const x = await setup()
    const jwt = await x.credential(await x.issuer.allocate({ credentialId: 'a' }))
    expect(await x.check(jwt)).toBe('valid')
    await x.issuer.revoke('a')
    expect(await x.check(jwt)).toBe('valid')
    x.expireCache()
    expect(await x.check(jwt)).toBe('revoked')
    expect(x.fetched).toHaveLength(2)
  })

  test('prefetch warms the cache so a presentation causes no request', async () => {
    const x = await setup()
    const jwt = await x.credential(await x.issuer.allocate({ credentialId: 'a' }))
    await x.checker.prefetch(URI)
    expect(x.fetched).toHaveLength(1)
    expect(await x.check(jwt)).toBe('valid')
    expect(x.fetched).toHaveLength(1)
    await expect(x.checker.prefetch('https://tracker.example/status/1')).rejects.toThrow()
  })

  test('an outage after expiry yields unknown, never the stale cached valid', async () => {
    const x = await setup()
    const jwt = await x.credential(await x.issuer.allocate({ credentialId: 'a' }))
    expect(await x.check(jwt)).toBe('valid')
    x.serveWith(async () => { throw new Error('offline') })
    x.expireCache()
    expect(await x.check(jwt)).toBe('unknown')
  })

  test('a rolled-back older snapshot is refused after a newer one was seen', async () => {
    const x = await setup()
    const jwt = await x.credential(await x.issuer.allocate({ credentialId: 'a' }))
    const old = await x.issuer.signToken(new Date(T0))            // before revocation
    x.clock.now += 60_000
    await x.issuer.revoke('a')
    expect(await x.check(jwt)).toBe('revoked')                     // newer snapshot seen
    x.serveWith(async () => old)                                   // CDN/attacker serves the old one
    x.expireCache()
    expect(await x.check(jwt)).toBe('unknown')
  })
})

describe('verifier fails closed', () => {
  test('credential side: missing claim, bad index, foreign or unclean URI, other issuer', async () => {
    const x = await setup()
    const ref = await x.issuer.allocate({ credentialId: 'a' })
    expect(await x.check(await x.credential(undefined))).toBe('unknown')
    expect(await x.check(await x.credential({ uri: URI, idx: MIN_STATUS_LIST_ENTRIES }))).toBe('unknown')
    expect(await x.check(await x.credential({ uri: URI, idx: '5' }))).toBe('unknown')
    expect(await x.check(await x.credential({ uri: 'https://tracker.example/status/1', idx: ref.idx }))).toBe('unknown')
    expect(await x.check(await x.credential({ uri: URI + '?who=alice', idx: ref.idx }))).toBe('unknown')
    expect(await x.check(await x.credential({ uri: PREFIX, idx: ref.idx }))).toBe('unknown')
    expect(x.fetched).toEqual([URI]) // only the in-range check reached the network; foreign URIs never fetched
    expect(await x.checker.check({
      credentialJwt: await x.credential(ref), issuer: 'https://evil.example', issuerKeyId: 'k',
    })).toBe('unknown')
  })

  test('status list side: every malformed or untrusted token yields unknown', async () => {
    const x = await setup()
    const jwt = await x.credential(await x.issuer.allocate({ credentialId: 'a' }))
    const goodList = x.lst(new Uint8Array(MIN_STATUS_LIST_ENTRIES / 8))
    const iat = x.sec()
    const base = { iss: ISSUER, sub: URI, iat, exp: iat + 3600, ttl: TTL, status_list: { bits: 1, lst: goodList } }
    const otherKey = await generateKeyPair('ES256')

    const hostile: Array<[string, (f: Awaited<ReturnType<typeof setup>>) => Promise<string>]> = [
      ['valid control', f => f.forge(base)],
      ['wrong signing key', () => new SignJWT(base).setProtectedHeader({ alg: 'ES256', typ: 'statuslist+jwt', kid: KID }).sign(otherKey.privateKey)],
      ['unknown kid', f => f.forge(base, { kid: 'other' })],
      ['wrong typ', f => f.forge(base, { typ: 'JWT' })],
      ['sub for another list', f => f.forge({ ...base, sub: PREFIX + '2' })],
      ['other issuer', f => f.forge({ ...base, iss: 'https://evil.example' })],
      ['expired', f => f.forge({ ...base, iat: iat - 7200, exp: iat - 1 })],
      ['no exp', f => f.forge({ ...base, exp: undefined })],
      ['lifetime over 24h', f => f.forge({ ...base, exp: iat + 2 * 86_400 })],
      ['issued in the future', f => f.forge({ ...base, iat: iat + 3600, exp: iat + 7200 })],
      ['no ttl', f => f.forge({ ...base, ttl: undefined })],
      ['bits 3', f => f.forge({ ...base, status_list: { bits: 3, lst: goodList } })],
      ['list below privacy floor', f => f.forge({ ...base, status_list: { bits: 1, lst: x.lst(new Uint8Array(16)) } })],
      ['not zlib', f => f.forge({ ...base, status_list: { bits: 1, lst: base64url.encode(new Uint8Array(64)) } })],
      ['decompression bomb', f => f.forge({ ...base, status_list: { bits: 1, lst: x.lst(new Uint8Array(16 * 1024 * 1024)) } })],
      ['not a JWT', async () => 'garbage'],
    ]
    for (const [name, make] of hostile) {
      const y = await setup()
      const cred = await y.credential({ uri: URI, idx: 3 })
      const token = await make(y)
      y.serveWith(async () => token)
      const expected = name === 'valid control' ? 'valid' : 'unknown'
      expect({ name, status: await y.check(cred) }).toEqual({ name, status: expected })
    }
    expect(await x.check(jwt)).toBe('valid')
  })

  test('SUSPENDED and application-specific values are not treated as valid', async () => {
    const x = await setup()
    const bytes = new Uint8Array(MIN_STATUS_LIST_ENTRIES / 4) // bits = 2
    bytes[0] = 0b0011_1001 // idx0 = 1 (INVALID), idx1 = 2 (SUSPENDED), idx2 = 3 (application)
    const iat = x.sec()
    x.serveWith(async () => x.forge({
      iss: ISSUER, sub: URI, iat, exp: iat + 3600, ttl: TTL, status_list: { bits: 2, lst: x.lst(bytes) },
    }))
    expect(await x.check(await x.credential({ uri: URI, idx: 0 }))).toBe('revoked')
    expect(await x.check(await x.credential({ uri: URI, idx: 1 }))).toBe('unknown')
    expect(await x.check(await x.credential({ uri: URI, idx: 2 }))).toBe('unknown')
    expect(await x.check(await x.credential({ uri: URI, idx: 3 }))).toBe('valid')
  })
})

describe('privacy audit', () => {
  test('two presentations of the same credential are flagged by their shared status entry', async () => {
    const x = await setup()
    const ref = await x.issuer.allocate({ credentialId: 'a' })
    const other = await x.issuer.allocate({ credentialId: 'b' })
    const audit = await auditJwtPresentationCorrelation(await x.credential(ref), await x.credential(ref))
    expect(audit).toMatchObject({ sameStatusListEntry: true, triviallyLinkable: true })
    const distinct = await auditJwtPresentationCorrelation(await x.credential(ref), await x.credential(other))
    expect(distinct.sameStatusListEntry).toBe(false)
  })
})
