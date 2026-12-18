/**
 * LendingRecord SD-JWT VC (ADR 0016): a holder-bound credential carrying the
 * Aave V3 Ethereum Core facts from ADR 0015, each selectively disclosable.
 *
 *  - Issued directly by the issuer after FRESH wallet-ownership verification;
 *    the issuer runs the evaluation itself (no caller-supplied results).
 *  - Only `satisfied` facts are included. Nothing else about the wallet —
 *    no address, transaction hashes, amounts, reserves or counts — is signed.
 *  - `_sd` is always padded with decoy digests to a fixed size and sorted, so
 *    a verifier cannot tell which or how many facts the credential holds.
 *  - Revocation via the Token Status List (ADR 0014).
 *
 * Not an unlinkability claim: the issuer JWT, holder key and status entry are
 * stable per credential (ADR 0011/0014). Keep credentials short-lived.
 */
import {
  base64url,
  exportJWK,
  importJWK,
  jwtVerify,
  SignJWT,
  type JWK,
  type JWTPayload,
} from 'jose'

import {
  evaluateLendingHistory,
  evaluateNoKnownLiquidation,
  type LendingEventHistory,
  type LendingHistoryResult,
  type NoKnownLiquidationResult,
} from '../lending-history/index.js'
import { AAVE_V3_ETHEREUM_CORE } from '../lending-history/aave-v3-ethereum-core.js'
import { statusClaim, type StatusListIssuer } from '../status/token-status-list.js'
import type { CredentialStatusChecker } from '../verifier/types.js'
import type { SuccessfulOwnershipVerification } from './onchain-age-issuer.js'

export const LENDING_RECORD_VCT = 'https://reputation.example/vct/lending-record-v0.1' as const
export const LENDING_RECORD_MEDIA_TYPE = 'application/dc+sd-jwt' as const
/** Fixed `_sd` length: real digests + decoys. Hides which facts are present. */
export const LENDING_RECORD_SD_SLOTS = 4
export const MAX_LENDING_RECORD_VALIDITY_SECONDS = 24 * 60 * 60

export type LendingRecordClaimName = 'repaidBorrow' | 'noKnownLiquidation'
const CLAIM_NAMES: readonly LendingRecordClaimName[] = ['repaidBorrow', 'noKnownLiquidation']

const MAX_TOKEN_SIZE = 32_768
const MAX_PROOF_SECONDS = 120
const CLOCK_SKEW_SECONDS = 30

export interface LendingHistorySource {
  getHolderEvents(input: Readonly<{ holder: `0x${string}` }>): Promise<LendingEventHistory>
}

export type IssuedLendingRecord = Readonly<{
  mediaType: typeof LENDING_RECORD_MEDIA_TYPE
  issuerSignedJwt: string
  /** Encoded disclosures, only for facts that were satisfied. */
  disclosures: Readonly<Partial<Record<LendingRecordClaimName, string>>>
  /** Issuer-side registry/status identifier. NEVER include it in a presentation. */
  privateCredentialId: string
}>

export type LendingRecordIssuanceResult =
  | Readonly<{
      status: 'issued'
      credential: IssuedLendingRecord
      claims: readonly LendingRecordClaimName[]
      /** Operator-only evidence (tx hashes etc.). Never sent to holder or verifier. */
      evaluations: Readonly<{ lendingHistory?: LendingHistoryResult; noKnownLiquidation: NoKnownLiquidationResult }>
    }>
  | Readonly<{
      status: 'not_issued'
      reason: 'no_satisfied_claim'
      evaluations: Readonly<{ lendingHistory?: LendingHistoryResult; noKnownLiquidation: NoKnownLiquidationResult }>
    }>

export type LendingRecordIssuerOptions = Readonly<{
  issuer: string
  issuerKid: string
  issuerPrivateKey: CryptoKey
  issuerPublicKey: CryptoKey
  source: LendingHistorySource
  statusList: StatusListIssuer
  clock?: () => Date
  maxOwnershipVerificationAgeMs?: number
  validitySeconds?: number
}>

/** Issuance boundary: starts from a fresh, server-side ownership verification. */
export class LendingRecordCredentialIssuer {
  readonly #o: Required<Omit<LendingRecordIssuerOptions, 'clock'>> & { clock: () => Date }

  constructor(options: LendingRecordIssuerOptions) {
    if (!httpsUrl(options.issuer) || !httpsUrl(options.issuerKid)) {
      throw new Error('issuer and issuerKid must be https URLs')
    }
    const maxAge = options.maxOwnershipVerificationAgeMs ?? 10 * 60_000
    const validity = options.validitySeconds ?? MAX_LENDING_RECORD_VALIDITY_SECONDS
    if (!Number.isSafeInteger(maxAge) || maxAge <= 0 || maxAge > 60 * 60_000) {
      throw new Error('maxOwnershipVerificationAgeMs out of range')
    }
    if (!Number.isSafeInteger(validity) || validity < 60 || validity > MAX_LENDING_RECORD_VALIDITY_SECONDS) {
      throw new Error('validitySeconds out of range')
    }
    this.#o = {
      ...options,
      clock: options.clock ?? (() => new Date()),
      maxOwnershipVerificationAgeMs: maxAge,
      validitySeconds: validity,
    }
  }

  async issue(input: Readonly<{
    ownership: SuccessfulOwnershipVerification
    holderPublicJwk: JWK
    /** Ask for LendingHistory at this threshold; omit to request only NoKnownLiquidation. */
    repaidBorrowBefore?: Date
  }>): Promise<LendingRecordIssuanceResult> {
    const now = new Date(this.#o.clock())
    if (!Number.isFinite(now.getTime())) throw new Error('Invalid clock')
    const age = now.getTime() - input.ownership.verifiedAt.getTime()
    if (!(age >= 0 && age <= this.#o.maxOwnershipVerificationAgeMs)) {
      throw new Error('wallet ownership verification is not fresh enough for issuance')
    }
    if (input.ownership.chainId !== AAVE_V3_ETHEREUM_CORE.chainId) {
      throw new Error('ownership was verified for a different chain')
    }
    if (input.repaidBorrowBefore && (!Number.isFinite(input.repaidBorrowBefore.getTime()) ||
        input.repaidBorrowBefore.getTime() > now.getTime())) {
      throw new Error('repaidBorrowBefore must be a valid date not in the future')
    }
    const holderJwk = await normalizePublicP256Jwk(input.holderPublicJwk)

    // Provider failures propagate: an unreachable source is never a negative claim.
    const history = await this.#o.source.getHolderEvents({ holder: input.ownership.address })
    const noKnownLiquidation = evaluateNoKnownLiquidation({ holderAddress: input.ownership.address, history })
    const lendingHistory = input.repaidBorrowBefore
      ? evaluateLendingHistory({ holderAddress: input.ownership.address, thresholdDate: input.repaidBorrowBefore, history })
      : undefined
    const evaluations = lendingHistory ? { lendingHistory, noKnownLiquidation } : { noKnownLiquidation }

    const facts: Array<{ name: LendingRecordClaimName; value: Record<string, string> }> = []
    if (lendingHistory?.status === 'satisfied') {
      facts.push({ name: 'repaidBorrow', value: {
        before: lendingHistory.thresholdDate.toISOString(),
        methodologyVersion: lendingHistory.methodologyVersion,
      } })
    }
    if (noKnownLiquidation.status === 'satisfied') {
      facts.push({ name: 'noKnownLiquidation', value: {
        through: noKnownLiquidation.coverage.throughTimestamp.toISOString(),
        methodologyVersion: noKnownLiquidation.methodologyVersion,
      } })
    }
    if (!facts.length) return { status: 'not_issued', reason: 'no_satisfied_claim', evaluations }

    const disclosures: Partial<Record<LendingRecordClaimName, string>> = {}
    const digests: string[] = []
    for (const fact of facts) {
      const encoded = base64url.encode(JSON.stringify([randomSalt(), fact.name, fact.value]))
      disclosures[fact.name] = encoded
      digests.push(await sha256(encoded))
    }
    while (digests.length < LENDING_RECORD_SD_SLOTS) digests.push(await sha256(randomSalt() + randomSalt()))
    digests.sort()

    const credentialId = 'urn:uuid:' + crypto.randomUUID()
    const status = statusClaim(await this.#o.statusList.allocate({ credentialId }))
    const iat = Math.floor(now.getTime() / 1000)
    const issuerSignedJwt = await new SignJWT({
      vct: LENDING_RECORD_VCT,
      market: AAVE_V3_ETHEREUM_CORE.marketId,
      chainId: AAVE_V3_ETHEREUM_CORE.chainId,
      cnf: { jwk: holderJwk },
      _sd_alg: 'sha-256',
      _sd: digests,
      status,
    })
      .setProtectedHeader({ typ: 'dc+sd-jwt', alg: 'ES256', kid: this.#o.issuerKid })
      .setIssuer(this.#o.issuer)
      .setIssuedAt(iat)
      .setExpirationTime(iat + this.#o.validitySeconds)
      .sign(this.#o.issuerPrivateKey)
    // Pin our own key: catch signing-key misconfiguration before handing it out.
    await jwtVerify(issuerSignedJwt, this.#o.issuerPublicKey, {
      issuer: this.#o.issuer, typ: 'dc+sd-jwt', algorithms: ['ES256'], currentDate: now,
    })

    return {
      status: 'issued',
      credential: { mediaType: LENDING_RECORD_MEDIA_TYPE, issuerSignedJwt, disclosures, privateCredentialId: credentialId },
      claims: facts.map(f => f.name),
      evaluations,
    }
  }
}

/** Holder side: reveal only the chosen facts, bound to this verifier's nonce and audience. */
export async function presentLendingRecord(input: Readonly<{
  credential: IssuedLendingRecord
  disclose: readonly LendingRecordClaimName[]
  holderPrivateKey: CryptoKey
  nonce: string
  audience: string
  now: Date
}>): Promise<string> {
  if (!/^[A-Za-z0-9_-]{32,128}$/.test(input.nonce) || !input.audience.trim() ||
      !Number.isFinite(input.now.getTime()) || !input.disclose.length ||
      new Set(input.disclose).size !== input.disclose.length) {
    throw new Error('Invalid presentation request')
  }
  const parts = [input.credential.issuerSignedJwt]
  for (const name of input.disclose) {
    const d = input.credential.disclosures[name]
    if (!d) throw new Error(`Credential does not contain ${name}`)
    parts.push(d)
  }
  const sdJwt = parts.join('~') + '~'
  const iat = Math.floor(input.now.getTime() / 1000)
  const keyBinding = await new SignJWT({ nonce: input.nonce, sd_hash: await sha256(sdJwt) })
    .setProtectedHeader({ alg: 'ES256', typ: 'kb+jwt' })
    .setAudience(input.audience)
    .setIssuedAt(iat)
    .setExpirationTime(iat + MAX_PROOF_SECONDS)
    .sign(input.holderPrivateKey)
  return sdJwt + keyBinding
}

export type LendingRecordPolicy = Readonly<{
  issuer: string
  issuerKid: string
  issuerPublicKey: CryptoKey
  audience: string
  nonce: string
  now: Date
  statusChecker: CredentialStatusChecker
  /** Accepted methodology versions; anything else is not_satisfied. */
  methodology: Readonly<{ lendingHistory: string; noKnownLiquidation: string }>
  require: Readonly<{
    /** The holder repaid a qualifying borrow at or before this instant. */
    repaidBorrowBefore?: string
    /** No liquidation known through at least this instant (freshness floor). */
    noKnownLiquidationThrough?: string
  }>
}>

export type LendingRecordVerification =
  | Readonly<{ status: 'satisfied'; repaidBorrowBefore?: string; noKnownLiquidationThrough?: string }>
  | Readonly<{ status: 'not_satisfied'; reason: 'policy_not_met' }>
  | Readonly<{ status: 'unverifiable'; reason: string }>

/**
 * Stateless verifier. It does NOT consume the nonce: callers must use an
 * atomic transaction store before treating the result as a fresh proof.
 */
export async function verifyLendingRecord(
  presentation: string,
  policy: LendingRecordPolicy,
): Promise<LendingRecordVerification> {
  const fail = (reason: string): LendingRecordVerification => ({ status: 'unverifiable', reason })
  const req = policy.require
  if (typeof presentation !== 'string' || presentation.length > MAX_TOKEN_SIZE ||
      !Number.isFinite(policy.now.getTime()) || !policy.issuer || !policy.issuerKid || !policy.audience ||
      !/^[A-Za-z0-9_-]{32,128}$/.test(policy.nonce) ||
      (!req.repaidBorrowBefore && !req.noKnownLiquidationThrough) ||
      (req.repaidBorrowBefore !== undefined && !iso(req.repaidBorrowBefore)) ||
      (req.noKnownLiquidationThrough !== undefined && !iso(req.noKnownLiquidationThrough))) {
    return fail('invalid_input')
  }

  const segments = presentation.split('~')
  if (segments.length < 3 || segments.length > 2 + CLAIM_NAMES.length || segments.some(s => !s)) {
    return fail('invalid_sd_jwt_serialization')
  }
  const issuerJwt = segments[0]!
  const kbJwt = segments[segments.length - 1]!
  const encodedDisclosures = segments.slice(1, -1)
  const signedPart = segments.slice(0, -1).join('~') + '~'

  let payload: JWTPayload
  let holderKey: CryptoKey
  try {
    const verified = await jwtVerify(issuerJwt, policy.issuerPublicKey, {
      issuer: policy.issuer, typ: 'dc+sd-jwt', algorithms: ['ES256'], currentDate: policy.now,
    })
    if (verified.protectedHeader.kid !== policy.issuerKid) return fail('untrusted_issuer_key')
    payload = verified.payload
    const sd = payload._sd
    const cnf = payload.cnf
    if (payload.vct !== LENDING_RECORD_VCT ||
        payload.market !== AAVE_V3_ETHEREUM_CORE.marketId ||
        payload.chainId !== AAVE_V3_ETHEREUM_CORE.chainId ||
        payload._sd_alg !== 'sha-256' ||
        !Array.isArray(sd) || sd.length !== LENDING_RECORD_SD_SLOTS || new Set(sd).size !== sd.length ||
        !sd.every(d => typeof d === 'string' && /^[A-Za-z0-9_-]{43}$/.test(d)) ||
        !record(cnf) || !holderJwk(cnf.jwk) ||
        !Number.isSafeInteger(payload.iat) || !Number.isSafeInteger(payload.exp) ||
        payload.iat! > policy.now.getTime() / 1000 + CLOCK_SKEW_SECONDS ||
        payload.exp! <= payload.iat! ||
        payload.exp! - payload.iat! > MAX_LENDING_RECORD_VALIDITY_SECONDS) {
      return fail('invalid_signed_credential')
    }
    holderKey = await importJWK(cnf.jwk as JWK, 'ES256') as CryptoKey
  } catch {
    return fail('invalid_issuer_signature_or_claims')
  }

  const disclosed = new Map<LendingRecordClaimName, Record<string, unknown>>()
  try {
    for (const encoded of encodedDisclosures) {
      if (!(payload._sd as string[]).includes(await sha256(encoded))) return fail('uncommitted_disclosure')
      const raw = JSON.parse(new TextDecoder().decode(base64url.decode(encoded))) as unknown
      if (!Array.isArray(raw) || raw.length !== 3 || typeof raw[0] !== 'string' || raw[0].length < 16 ||
          !CLAIM_NAMES.includes(raw[1] as LendingRecordClaimName) || disclosed.has(raw[1] as LendingRecordClaimName) ||
          !record(raw[2])) return fail('invalid_disclosure')
      const name = raw[1] as LendingRecordClaimName
      const v = raw[2]
      const dateKey = name === 'repaidBorrow' ? 'before' : 'through'
      if (Object.keys(v).sort().join(',') !== [dateKey, 'methodologyVersion'].sort().join(',') ||
          !iso(v[dateKey]) || typeof v.methodologyVersion !== 'string') return fail('invalid_disclosure')
      disclosed.set(name, v)
    }
  } catch {
    return fail('invalid_disclosure')
  }

  try {
    const { payload: kb } = await jwtVerify(kbJwt, holderKey, {
      typ: 'kb+jwt', algorithms: ['ES256'], audience: policy.audience, currentDate: policy.now,
    })
    if (kb.nonce !== policy.nonce || kb.sd_hash !== await sha256(signedPart) ||
        !Number.isSafeInteger(kb.iat) || !Number.isSafeInteger(kb.exp) ||
        kb.exp! <= kb.iat! || kb.exp! - kb.iat! > MAX_PROOF_SECONDS ||
        kb.iat! > policy.now.getTime() / 1000 + CLOCK_SKEW_SECONDS) return fail('invalid_key_binding')
  } catch {
    return fail('invalid_key_binding')
  }

  // Requirements: only disclosed, issuer-committed facts can satisfy a policy.
  const repaid = disclosed.get('repaidBorrow')
  const nkl = disclosed.get('noKnownLiquidation')
  if (req.repaidBorrowBefore) {
    if (!repaid) return fail('missing_required_disclosure')
    if (repaid.methodologyVersion !== policy.methodology.lendingHistory ||
        Date.parse(repaid.before as string) > Date.parse(req.repaidBorrowBefore)) {
      return { status: 'not_satisfied', reason: 'policy_not_met' }
    }
  }
  if (req.noKnownLiquidationThrough) {
    if (!nkl) return fail('missing_required_disclosure')
    if (nkl.methodologyVersion !== policy.methodology.noKnownLiquidation ||
        Date.parse(nkl.through as string) < Date.parse(req.noKnownLiquidationThrough)) {
      return { status: 'not_satisfied', reason: 'policy_not_met' }
    }
  }

  let status: string
  try {
    status = await policy.statusChecker.check({ credentialJwt: issuerJwt, issuer: policy.issuer, issuerKeyId: policy.issuerKid })
  } catch {
    status = 'unknown'
  }
  if (status !== 'valid') return fail(status === 'revoked' ? 'credential_revoked' : 'credential_status_unknown')

  return {
    status: 'satisfied',
    ...(repaid ? { repaidBorrowBefore: repaid.before as string } : {}),
    ...(nkl ? { noKnownLiquidationThrough: nkl.through as string } : {}),
  }
}

// ------------------------------------------------------------ helpers

function record(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === 'object' && !Array.isArray(v)
}
function holderJwk(v: unknown): boolean {
  return record(v) && v.kty === 'EC' && v.crv === 'P-256' &&
    typeof v.x === 'string' && typeof v.y === 'string' && v.d === undefined && v.k === undefined
}
function iso(v: unknown): v is string {
  if (typeof v !== 'string') return false
  const d = new Date(v)
  return Number.isFinite(d.getTime()) && d.toISOString() === v
}
function httpsUrl(v: string): boolean {
  try { return new URL(v).protocol === 'https:' } catch { return false }
}
async function sha256(value: string): Promise<string> {
  const bytes = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(value))
  return base64url.encode(new Uint8Array(bytes))
}
function randomSalt(): string {
  return base64url.encode(crypto.getRandomValues(new Uint8Array(16)))
}
async function normalizePublicP256Jwk(jwk: JWK): Promise<JWK> {
  if (!holderJwk(jwk)) throw new Error('holderPublicJwk must be an EC P-256 public key without private material')
  const key = await importJWK(jwk, 'ES256')
  if (!(key instanceof CryptoKey)) throw new Error('holderPublicJwk did not import')
  const out = await exportJWK(key)
  if (out.kty !== 'EC' || out.crv !== 'P-256' || !out.x || !out.y) throw new Error('holderPublicJwk did not normalize')
  return { kty: 'EC', crv: 'P-256', x: out.x, y: out.y }
}
