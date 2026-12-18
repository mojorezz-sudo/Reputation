/// <reference types="node" />
import { generateKeyPair } from 'jose'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { describe, expect, test } from 'vitest'

import { presentLendingRecord, type IssuedLendingRecord } from '../src/credentials/index.js'
import { createIssuanceKeyProof } from '../src/issuance/index.js'
import { createDaoPilot, type DemoScenario } from '../src/pilot/index.js'

const ORIGIN = 'http://localhost:8787'
const DAY = 86_400_000
const NOW = new Date('2026-12-18T20:00:00.000Z')

async function pilot(over: Partial<Parameters<typeof createDaoPilot>[0]> = {}) {
  const clock = { now: NOW.getTime() }
  const p = await createDaoPilot({
    origin: ORIGIN,
    policy: { repaidBorrowBefore: new Date(NOW.getTime() - 100 * DAY).toISOString(), maxLiquidationCoverageAgeMs: 7 * DAY },
    clock: () => new Date(clock.now),
    ...over,
  })
  return { ...p, clock }
}

/** A browser-like client: keeps its own cookie, sends JSON with the page's Origin. */
function client(p: Awaited<ReturnType<typeof pilot>>) {
  let cookie = ''
  return {
    get cookie() { return cookie },
    async post(path: string, body: unknown, extra: Record<string, string> = {}) {
      const res = await p.handle(new Request(ORIGIN + path, {
        method: 'POST',
        headers: { 'content-type': 'application/json', origin: ORIGIN, ...(cookie ? { cookie } : {}), ...extra },
        body: JSON.stringify(body),
      }))
      const set = res.headers.get('set-cookie')
      if (set) cookie = set.split(';')[0]!
      return { status: res.status, headers: res.headers, body: await res.json() as Record<string, unknown> }
    },
  }
}

async function holderGetsCredential(p: Awaited<ReturnType<typeof pilot>>, scenario: DemoScenario = 'clean') {
  const wallet = privateKeyToAccount(generatePrivateKey())
  const holder = await generateKeyPair('ES256')
  const c = client(p)
  const ch = await c.post('/api/issuer/ownership-challenge', { address: wallet.address })
  const signature = await wallet.signMessage({ message: ch.body.message as string })
  const ver = await c.post('/api/issuer/ownership-verify', { message: ch.body.message, signature })
  expect(ver.body).toMatchObject({ ok: true, address: wallet.address })
  const req = await c.post('/api/issuer/issuance-request', { demoScenario: scenario })
  const proofJwt = await createIssuanceKeyProof({
    request: req.body as never, holderPrivateKey: holder.privateKey, holderPublicKey: holder.publicKey, now: new Date(p.clock.now),
  })
  const cred = await c.post('/api/issuer/credential', { proofJwt })
  return { c, wallet, holder, cred }
}

async function enterDao(p: Awaited<ReturnType<typeof pilot>>, credential: IssuedLendingRecord, holderKey: CryptoKey,
  disclose: Array<'repaidBorrow' | 'noKnownLiquidation'> = ['repaidBorrow', 'noKnownLiquidation']) {
  const dao = client(p)
  const ch = await dao.post('/api/dao/challenge', {})
  const presentation = await presentLendingRecord({
    credential, disclose, holderPrivateKey: holderKey,
    nonce: ch.body.nonce as string, audience: ch.body.audience as string, now: new Date(p.clock.now),
  })
  return { dao, presentation, result: await dao.post('/api/dao/enter', { presentation }) }
}

describe('DAO pilot: end to end (demo data)', () => {
  test('wallet proves ownership, gets a LendingRecord, and is let into the DAO', async () => {
    const p = await pilot()
    expect(p.dataMode).toBe('demo')
    const { cred, holder } = await holderGetsCredential(p)
    expect(cred.body).toMatchObject({ status: 'issued', dataMode: 'demo', claims: ['repaidBorrow', 'noKnownLiquidation'] })
    expect(JSON.stringify(cred.body)).not.toContain('privateCredentialId')
    expect(JSON.stringify(cred.body)).not.toContain('urn:uuid')

    const { result } = await enterDao(p, cred.body.credential as IssuedLendingRecord, holder.privateKey)
    expect(result.body).toMatchObject({ access: 'granted' })
  })

  test('a liquidated wallet gets a credential without the liquidation fact and is denied', async () => {
    const p = await pilot()
    const { cred, holder } = await holderGetsCredential(p, 'liquidated')
    expect(cred.body).toMatchObject({ status: 'issued', claims: ['repaidBorrow'] })
    const { result } = await enterDao(p, cred.body.credential as IssuedLendingRecord, holder.privateKey, ['repaidBorrow'])
    expect(result.body).toEqual({ access: 'denied', reason: 'missing_required_disclosure' })
  })

  test('a wallet that never repaid and was never liquidated only gets the liquidation fact', async () => {
    const p = await pilot()
    const { cred } = await holderGetsCredential(p, 'never_repaid')
    expect(cred.body).toMatchObject({ status: 'issued', claims: ['noKnownLiquidation'] })
  })

  test('the same presentation cannot be replayed at the gate', async () => {
    const p = await pilot()
    const { cred, holder } = await holderGetsCredential(p)
    const { dao, presentation, result } = await enterDao(p, cred.body.credential as IssuedLendingRecord, holder.privateKey)
    expect(result.body.access).toBe('granted')
    expect((await dao.post('/api/dao/enter', { presentation })).body).toEqual({ access: 'denied', reason: 'challenge_not_found_or_consumed' })
  })

  test('revocation by the issuer locks the member out after the status cache window', async () => {
    const p = await pilot()
    const { cred, holder, wallet } = await holderGetsCredential(p)
    expect((await enterDao(p, cred.body.credential as IssuedLendingRecord, holder.privateKey)).result.body.access).toBe('granted')
    expect(await p.revokeCredentialsOf(wallet.address)).toBe(1)
    // Inside the 60 s status cache the gate may still admit (bounded staleness, ADR 0014) ...
    p.clock.now += 61_000
    expect((await enterDao(p, cred.body.credential as IssuedLendingRecord, holder.privateKey)).result.body)
      .toEqual({ access: 'denied', reason: 'credential_revoked' })
  })
})

describe('DAO pilot: abuse cases', () => {
  test('issuance requires a verified wallet in the SAME session', async () => {
    const p = await pilot()
    const a = client(p)
    expect((await a.post('/api/issuer/issuance-request', {})).status).toBe(401)

    const wallet = privateKeyToAccount(generatePrivateKey())
    const ch = await a.post('/api/issuer/ownership-challenge', { address: wallet.address })
    const signature = await wallet.signMessage({ message: ch.body.message as string })
    // Another session tries to redeem the first session's signed challenge.
    const b = client(p)
    const stolen = await b.post('/api/issuer/ownership-verify', { message: ch.body.message, signature })
    expect(stolen).toMatchObject({ status: 401, body: { error: 'challenge_not_found_or_consumed' } })
    // ... and the legitimate session still can (the attempt did not burn it).
    expect((await a.post('/api/issuer/ownership-verify', { message: ch.body.message, signature })).body).toMatchObject({ ok: true })
  })

  test('a signature by another wallet is refused', async () => {
    const p = await pilot()
    const c = client(p)
    const wallet = privateKeyToAccount(generatePrivateKey())
    const other = privateKeyToAccount(generatePrivateKey())
    const ch = await c.post('/api/issuer/ownership-challenge', { address: wallet.address })
    const signature = await other.signMessage({ message: ch.body.message as string })
    expect((await c.post('/api/issuer/ownership-verify', { message: ch.body.message, signature })).status).toBe(401)
  })

  test('issuance nonce is single use and bound to the session; a key proof for another session fails', async () => {
    const p = await pilot()
    const { c, holder } = await holderGetsCredential(p)
    const req = await c.post('/api/issuer/issuance-request', {})
    const proofJwt = await createIssuanceKeyProof({ request: req.body as never, holderPrivateKey: holder.privateKey, holderPublicKey: holder.publicKey, now: new Date(p.clock.now) })
    const intruder = client(p)
    expect((await intruder.post('/api/issuer/credential', { proofJwt })).body).toEqual({ error: 'invalid_or_consumed_session' })
    expect((await c.post('/api/issuer/credential', { proofJwt })).body.status).toBe('issued')
    expect((await c.post('/api/issuer/credential', { proofJwt })).body).toEqual({ error: 'invalid_or_consumed_session' })
  })

  test('stale ownership (> 10 min) blocks issuance', async () => {
    const p = await pilot()
    const wallet = privateKeyToAccount(generatePrivateKey())
    const holder = await generateKeyPair('ES256')
    const c = client(p)
    const ch = await c.post('/api/issuer/ownership-challenge', { address: wallet.address })
    await c.post('/api/issuer/ownership-verify', { message: ch.body.message, signature: await wallet.signMessage({ message: ch.body.message as string }) })
    p.clock.now += 11 * 60_000
    const req = await c.post('/api/issuer/issuance-request', {})
    const proofJwt = await createIssuanceKeyProof({ request: req.body as never, holderPrivateKey: holder.privateKey, holderPublicKey: holder.publicKey, now: new Date(p.clock.now) })
    expect((await c.post('/api/issuer/credential', { proofJwt }))).toMatchObject({ status: 401, body: { error: 'ownership_stale' } })
  })

  test('a presentation signed by a different holder key is denied', async () => {
    const p = await pilot()
    const { cred } = await holderGetsCredential(p)
    const thief = await generateKeyPair('ES256')
    const { result } = await enterDao(p, cred.body.credential as IssuedLendingRecord, thief.privateKey)
    expect(result.body).toEqual({ access: 'denied', reason: 'invalid_key_binding' })
  })

  test('an expired DAO challenge is refused', async () => {
    const p = await pilot()
    const { cred, holder } = await holderGetsCredential(p)
    const dao = client(p)
    const ch = await dao.post('/api/dao/challenge', {})
    p.clock.now += 6 * 60_000
    const presentation = await presentLendingRecord({
      credential: cred.body.credential as IssuedLendingRecord, disclose: ['repaidBorrow', 'noKnownLiquidation'],
      holderPrivateKey: holder.privateKey, nonce: ch.body.nonce as string, audience: ch.body.audience as string, now: new Date(p.clock.now),
    })
    expect((await dao.post('/api/dao/enter', { presentation })).body).toEqual({ access: 'denied', reason: 'challenge_not_found_or_consumed' })
  })

  test('HTTP hygiene: CSRF/origin, content type, body size, cookie flags, security headers', async () => {
    const p = await pilot()
    const c = client(p)
    expect((await c.post('/api/dao/challenge', {}, { origin: 'https://evil.example' })).status).toBe(403)
    const form = await p.handle(new Request(ORIGIN + '/api/dao/challenge', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: '{}' }))
    expect(form.status).toBe(415)
    expect((await c.post('/api/dao/enter', { presentation: 'x'.repeat(70_000) })).status).toBe(413)
    const first = await client(p).post('/api/dao/challenge', {})
    const set = first.headers.get('set-cookie')!
    expect(set).toMatch(/HttpOnly/)
    expect(set).toMatch(/SameSite=Strict/)
    expect(first.headers.get('content-security-policy')).toContain("frame-ancestors 'none'")
    expect(first.headers.get('cache-control')).toBe('no-store')
  })

  test('mainnet mode: no demo scenarios, and a data-source outage is a 503, never a negative claim', async () => {
    const p = await pilot({ source: { getHolderEvents: async () => { throw new Error('rpc down') } } })
    expect(p.dataMode).toBe('mainnet')
    const wallet = privateKeyToAccount(generatePrivateKey())
    const holder = await generateKeyPair('ES256')
    const c = client(p)
    const ch = await c.post('/api/issuer/ownership-challenge', { address: wallet.address })
    await c.post('/api/issuer/ownership-verify', { message: ch.body.message, signature: await wallet.signMessage({ message: ch.body.message as string }) })
    expect((await c.post('/api/issuer/issuance-request', { demoScenario: 'clean' })).status).toBe(400)
    const req = await c.post('/api/issuer/issuance-request', {})
    const proofJwt = await createIssuanceKeyProof({ request: req.body as never, holderPrivateKey: holder.privateKey, holderPublicKey: holder.publicKey, now: new Date(p.clock.now) })
    expect(await c.post('/api/issuer/credential', { proofJwt })).toMatchObject({ status: 503, body: { error: 'data_source_unavailable' } })
  })
})
