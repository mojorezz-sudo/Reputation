import { base64url, decodeJwt, exportJWK, generateKeyPair, SignJWT } from 'jose'
import { getAddress, keccak256, toBytes, type Address } from 'viem'
import { describe, expect, test } from 'vitest'

import {
  LENDING_RECORD_SD_SLOTS,
  LendingRecordCredentialIssuer,
  presentLendingRecord,
  verifyLendingRecord,
  type LendingRecordPolicy,
} from '../src/credentials/index.js'
import {
  AAVE_V3_ETHEREUM_CORE,
  LENDING_HISTORY_METHODOLOGY_VERSION,
  NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION,
  type LendingEventHistory,
  type NormalizedLendingEvent,
} from '../src/lending-history/index.js'
import { InMemoryStatusListIssuer, TokenStatusListChecker } from '../src/status/index.js'

const ISSUER = 'https://issuer.reputation.test'
const KID = ISSUER + '/keys/1'
const STATUS_URI = ISSUER + '/status/1'
const AUD = 'https://dao.example'
const NONCE = 'n'.repeat(43)
const HOLDER = getAddress('0x00000000000000000000000000000000000000a1')
const USDC = getAddress('0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48')
const DAY = 86_400_000
const T0 = Date.parse('2024-01-01T00:00:00.000Z')
const NOW = new Date(T0 + 500 * DAY)
const CREATED = 16_300_000n

let seq = 0
const base = (day: number) => ({
  chainId: 1, pool: AAVE_V3_ETHEREUM_CORE.pool, finalized: true,
  blockNumber: 18_000_000n + BigInt(day * 7200), logIndex: ++seq,
  transactionHash: keccak256(toBytes('tx' + seq)), timestamp: new Date(T0 + day * DAY),
})
const borrow = (day: number): NormalizedLendingEvent =>
  ({ ...base(day), kind: 'borrow', reserve: USDC, initiator: HOLDER, onBehalfOf: HOLDER, amount: 1_000_000_000n })
const repay = (day: number): NormalizedLendingEvent =>
  ({ ...base(day), kind: 'repay', reserve: USDC, user: HOLDER, repayer: HOLDER, amount: 1_000_000_000n, useATokens: false })
const liquidation = (day: number): NormalizedLendingEvent =>
  ({ ...base(day), kind: 'liquidation', collateralAsset: USDC, debtAsset: USDC, user: HOLDER, debtToCover: 1n, liquidator: USDC })

function history(events: NormalizedLendingEvent[], complete = true): LendingEventHistory {
  return {
    holder: HOLDER, events,
    coverage: {
      providerId: 'fixture', marketId: AAVE_V3_ETHEREUM_CORE.marketId, chainId: 1, pool: AAVE_V3_ETHEREUM_CORE.pool,
      fromBlock: CREATED, throughBlock: 21_000_000n, throughTimestamp: new Date(NOW.getTime() - 60_000),
      fetchedAt: NOW, complete,
      poolCreation: { blockNumber: CREATED, transactionHash: keccak256(toBytes('created')), logIndex: 1 },
    },
  }
}

async function setup(events: NormalizedLendingEvent[] = [borrow(10), repay(40)], complete = true) {
  const issuerKeys = await generateKeyPair('ES256')
  const holderKeys = await generateKeyPair('ES256')
  const statusKeys = await generateKeyPair('ES256')
  const statusList = new InMemoryStatusListIssuer({
    uri: STATUS_URI, issuer: ISSUER, kid: KID + '#status', privateKey: statusKeys.privateKey,
    ttlSeconds: 300, validitySeconds: 3600,
  })
  const clock = { now: NOW.getTime() }
  const statusChecker = new TokenStatusListChecker({
    trustedIssuer: ISSUER, statusListKeys: new Map([[KID + '#status', statusKeys.publicKey]]),
    allowedUriPrefix: ISSUER + '/status/', fetchToken: async () => statusList.signToken(new Date(clock.now)),
    clock: () => clock.now,
  })
  const queried: Address[] = []
  const issuer = new LendingRecordCredentialIssuer({
    issuer: ISSUER, issuerKid: KID, issuerPrivateKey: issuerKeys.privateKey, issuerPublicKey: issuerKeys.publicKey,
    source: { getHolderEvents: async ({ holder }) => { queried.push(holder); return history(events, complete) } },
    statusList, clock: () => NOW,
  })
  const ownership = { ok: true as const, address: HOLDER, chainId: 1, verifiedAt: new Date(NOW.getTime() - 60_000) }
  const holderPublicJwk = await exportJWK(holderKeys.publicKey)
  const policy = (require: LendingRecordPolicy['require'], over: Partial<LendingRecordPolicy> = {}): LendingRecordPolicy => ({
    issuer: ISSUER, issuerKid: KID, issuerPublicKey: issuerKeys.publicKey, audience: AUD, nonce: NONCE, now: NOW,
    statusChecker, require,
    methodology: { lendingHistory: LENDING_HISTORY_METHODOLOGY_VERSION, noKnownLiquidation: NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION },
    ...over,
  })
  return { issuer, ownership, holderPublicJwk, holderKeys, issuerKeys, statusList, clock, policy, queried }
}

const BOTH = { repaidBorrowBefore: new Date(T0 + 365 * DAY).toISOString(), noKnownLiquidationThrough: new Date(T0 + 480 * DAY).toISOString() }

describe('LendingRecord SD-JWT VC: issuance', () => {
  test('issues both facts for a clean history; the signed token reveals nothing about the wallet', async () => {
    const x = await setup()
    const r = await x.issuer.issue({ ownership: x.ownership, holderPublicJwk: x.holderPublicJwk, repaidBorrowBefore: new Date(T0 + 365 * DAY) })
    if (r.status !== 'issued') throw new Error('expected issued')
    expect(r.claims).toEqual(['repaidBorrow', 'noKnownLiquidation'])
    expect(x.queried).toEqual([HOLDER])

    const payload = decodeJwt(r.credential.issuerSignedJwt)
    expect(payload).toMatchObject({ vct: 'https://reputation.example/vct/lending-record-v0.1', market: 'aave-v3-ethereum-core', chainId: 1 })
    expect((payload._sd as string[]).length).toBe(LENDING_RECORD_SD_SLOTS)
    expect([...(payload._sd as string[])]).toEqual([...(payload._sd as string[])].sort())
    expect(payload.exp! - payload.iat!).toBe(24 * 60 * 60)
    const signed = JSON.stringify(payload).toLowerCase()
    for (const secret of [HOLDER.toLowerCase().slice(2), USDC.toLowerCase().slice(2), '"jti"', r.credential.privateCredentialId]) {
      expect(signed).not.toContain(secret.toLowerCase())
    }
    expect(signed).not.toMatch(/0x[0-9a-f]{64}/) // no transaction hashes
    // Operator-only evidence exists but is not part of the credential.
    expect(r.evaluations.lendingHistory?.status).toBe('satisfied')
  })

  test('only satisfied facts are included; nothing satisfied -> not issued', async () => {
    const liq = await setup([borrow(10), repay(40), liquidation(60)])
    const r = await liq.issuer.issue({ ownership: liq.ownership, holderPublicJwk: liq.holderPublicJwk, repaidBorrowBefore: new Date(T0 + 365 * DAY) })
    expect(r.status === 'issued' && r.claims).toEqual(['repaidBorrow'])
    // Decoys keep the digest count fixed whatever is inside.
    expect(r.status === 'issued' && (decodeJwt(r.credential.issuerSignedJwt)._sd as string[]).length).toBe(LENDING_RECORD_SD_SLOTS)

    const none = await setup([borrow(10), liquidation(20)])
    const n = await none.issuer.issue({ ownership: none.ownership, holderPublicJwk: none.holderPublicJwk, repaidBorrowBefore: new Date(T0 + 365 * DAY) })
    expect(n).toMatchObject({ status: 'not_issued', reason: 'no_satisfied_claim' })

    const incomplete = await setup([borrow(10), repay(40)], false)
    const i = await incomplete.issuer.issue({ ownership: incomplete.ownership, holderPublicJwk: incomplete.holderPublicJwk, repaidBorrowBefore: new Date(T0 + 365 * DAY) })
    expect(i).toMatchObject({ status: 'not_issued' }) // unverifiable is never issued
  })

  test('refuses stale ownership, another chain, a future threshold and private key material', async () => {
    const x = await setup()
    const issue = (over: object) => x.issuer.issue({ ownership: x.ownership, holderPublicJwk: x.holderPublicJwk, ...over })
    await expect(issue({ ownership: { ...x.ownership, verifiedAt: new Date(NOW.getTime() - 11 * 60_000) } })).rejects.toThrow('fresh')
    await expect(issue({ ownership: { ...x.ownership, chainId: 8453 } })).rejects.toThrow('chain')
    await expect(issue({ repaidBorrowBefore: new Date(NOW.getTime() + DAY) })).rejects.toThrow('future')
    const priv = await exportJWK((await generateKeyPair('ES256', { extractable: true })).privateKey)
    await expect(issue({ holderPublicJwk: priv })).rejects.toThrow('private')
    expect(x.queried).toEqual([]) // all refused before touching the chain data source
  })

  test('a data-source outage propagates instead of becoming a negative claim', async () => {
    const x = await setup()
    const broken = new LendingRecordCredentialIssuer({
      issuer: ISSUER, issuerKid: KID, issuerPrivateKey: x.issuerKeys.privateKey, issuerPublicKey: x.issuerKeys.publicKey,
      source: { getHolderEvents: async () => { throw new Error('rpc down') } }, statusList: x.statusList, clock: () => NOW,
    })
    await expect(broken.issue({ ownership: x.ownership, holderPublicJwk: x.holderPublicJwk })).rejects.toThrow('rpc down')
  })
})

describe('LendingRecord SD-JWT VC: presentation and verification', () => {
  async function issued() {
    const x = await setup()
    const r = await x.issuer.issue({ ownership: x.ownership, holderPublicJwk: x.holderPublicJwk, repaidBorrowBefore: new Date(T0 + 365 * DAY) })
    if (r.status !== 'issued') throw new Error('expected issued')
    const present = (disclose: Array<'repaidBorrow' | 'noKnownLiquidation'>, over: object = {}) => presentLendingRecord({
      credential: r.credential, disclose, holderPrivateKey: x.holderKeys.privateKey, nonce: NONCE, audience: AUD, now: NOW, ...over,
    })
    return { ...x, credential: r.credential, present }
  }

  test('DAO policy "repaid before a date AND no liquidation recently" is satisfied', async () => {
    const x = await issued()
    expect(await verifyLendingRecord(await x.present(['repaidBorrow', 'noKnownLiquidation']), x.policy(BOTH)))
      .toEqual({ status: 'satisfied', ...BOTH, repaidBorrowBefore: new Date(T0 + 365 * DAY).toISOString(), noKnownLiquidationThrough: new Date(NOW.getTime() - 60_000).toISOString() })
  })

  test('minimal disclosure: one fact can be shown without the other', async () => {
    const x = await issued()
    const r = await verifyLendingRecord(await x.present(['noKnownLiquidation']), x.policy({ noKnownLiquidationThrough: BOTH.noKnownLiquidationThrough }))
    expect(r.status).toBe('satisfied')
    expect('repaidBorrowBefore' in r).toBe(false)
    expect(await verifyLendingRecord(await x.present(['noKnownLiquidation']), x.policy(BOTH)))
      .toEqual({ status: 'unverifiable', reason: 'missing_required_disclosure' })
  })

  test('policy outcomes: too-late threshold, stale liquidation coverage, other methodology', async () => {
    const x = await issued()
    const p = await x.present(['repaidBorrow', 'noKnownLiquidation'])
    expect(await verifyLendingRecord(p, x.policy({ repaidBorrowBefore: new Date(T0 + 100 * DAY).toISOString() })))
      .toEqual({ status: 'not_satisfied', reason: 'policy_not_met' })
    expect(await verifyLendingRecord(p, x.policy({ noKnownLiquidationThrough: NOW.toISOString() })))
      .toEqual({ status: 'not_satisfied', reason: 'policy_not_met' })
    expect(await verifyLendingRecord(p, x.policy(BOTH, { methodology: { lendingHistory: 'lending-history/x/9.9.9', noKnownLiquidation: NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION } })))
      .toEqual({ status: 'not_satisfied', reason: 'policy_not_met' })
  })

  test('replay to another verifier, wrong nonce, tampered disclosure and forged issuer fail closed', async () => {
    const x = await issued()
    const p = await x.present(['repaidBorrow', 'noKnownLiquidation'])
    const reason = async (pres: string, over: Partial<LendingRecordPolicy> = {}) => {
      const r = await verifyLendingRecord(pres, x.policy(BOTH, over))
      return r.status === 'unverifiable' ? r.reason : r.status
    }
    expect(await reason(p, { audience: 'https://other.example' })).toBe('invalid_key_binding')
    expect(await reason(p, { nonce: 'm'.repeat(43) })).toBe('invalid_key_binding')

    // A holder-forged disclosure claiming an earlier date is not committed by the issuer.
    const [jwt, , d2, kb] = p.split('~')
    const forged = base64url.encode(JSON.stringify(['s'.repeat(22), 'repaidBorrow', { before: '2020-01-01T00:00:00.000Z', methodologyVersion: LENDING_HISTORY_METHODOLOGY_VERSION }]))
    expect(await reason([jwt, forged, d2, kb].join('~'))).toBe('uncommitted_disclosure')

    // Same disclosure twice.
    const [, d1] = p.split('~')
    expect(await reason([jwt, d1, d1, kb].join('~'))).toBe('invalid_disclosure')

    // A token signed by another key under our kid.
    const evil = await generateKeyPair('ES256')
    const fakeJwt = await new SignJWT(decodeJwt(jwt!)).setProtectedHeader({ alg: 'ES256', typ: 'dc+sd-jwt', kid: KID }).sign(evil.privateKey)
    expect(await reason([fakeJwt, d1, d2, kb].join('~'))).toBe('invalid_issuer_signature_or_claims')

    // Expired credential.
    expect(await reason(p, { now: new Date(NOW.getTime() + 2 * DAY) })).toBe('invalid_issuer_signature_or_claims')
  })

  test('revocation through the status list is enforced after the cache window', async () => {
    const x = await issued()
    const p = await x.present(['repaidBorrow', 'noKnownLiquidation'])
    expect((await verifyLendingRecord(p, x.policy(BOTH))).status).toBe('satisfied')
    await x.statusList.revoke(x.credential.privateCredentialId)
    x.clock.now += 301_000
    expect(await verifyLendingRecord(p, x.policy(BOTH))).toEqual({ status: 'unverifiable', reason: 'credential_revoked' })
  })

  test('presenting a fact the credential does not hold is refused at the holder', async () => {
    const x = await setup([borrow(10), repay(40), liquidation(60)])
    const r = await x.issuer.issue({ ownership: x.ownership, holderPublicJwk: x.holderPublicJwk, repaidBorrowBefore: new Date(T0 + 365 * DAY) })
    if (r.status !== 'issued') throw new Error('expected issued')
    await expect(presentLendingRecord({
      credential: r.credential, disclose: ['noKnownLiquidation'], holderPrivateKey: x.holderKeys.privateKey, nonce: NONCE, audience: AUD, now: NOW,
    })).rejects.toThrow('does not contain')
  })
})
