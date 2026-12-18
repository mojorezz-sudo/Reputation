/**
 * DAO PILOT (ADR 0017): a runnable, local end-to-end flow.
 *
 *   wallet (SIWE)  ->  ISSUER: ownership proof, holder key proof, LendingRecord
 *   holder browser ->  DAO GATE: one-time challenge, SD-JWT+KB presentation,
 *                      policy "repaid before X and no liquidation recently"
 *
 * Both roles run in one process for the pilot, but they share NO state except
 * the issuer's PUBLIC status list and public key (as separate services would).
 * Pure Web-Fetch-API handler (Request -> Response): testable without a network.
 *
 * Development scope: in-memory stores (single process, lost on restart),
 * plain http on localhost. Not for production.
 */
import { base64url, decodeJwt, generateKeyPair } from 'jose'
import { keccak256, toBytes, type Address } from 'viem'

import {
  LendingRecordCredentialIssuer,
  verifyLendingRecord,
  type LendingHistorySource,
  type LendingRecordPolicy,
} from '../credentials/index.js'
import {
  InMemoryIssuanceSessionStore,
  verifyIssuanceKeyProof,
} from '../issuance/index.js'
import {
  AAVE_V3_ETHEREUM_CORE,
  LENDING_HISTORY_METHODOLOGY_VERSION,
  NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION,
  type LendingEventHistory,
  type NormalizedLendingEvent,
} from '../lending-history/index.js'
import { InMemoryStatusListIssuer, TokenStatusListChecker } from '../status/index.js'
import {
  InMemoryOwnershipChallengeStore,
  issueOwnershipChallenge,
  verifyOwnershipProof,
  type MessageSignatureVerifier,
} from '../wallet-ownership/index.js'

export const PILOT_ISSUER = 'https://issuer.pilot.invalid'
const PILOT_KID = PILOT_ISSUER + '/keys/1'
const PILOT_STATUS_KID = PILOT_ISSUER + '/keys/status-1'
const PILOT_STATUS_URI = PILOT_ISSUER + '/status/1'
const MAX_BODY = 64 * 1024
const SESSION_COOKIE = 'pilot_session'
const DAO_CHALLENGE_TTL_MS = 5 * 60_000

export type DemoScenario = 'clean' | 'liquidated' | 'never_repaid'
export const DEMO_SCENARIOS: readonly DemoScenario[] = ['clean', 'liquidated', 'never_repaid']

export type DaoPolicyConfig = Readonly<{
  /** The member must have repaid a qualifying borrow at or before this instant. */
  repaidBorrowBefore: string
  /** "No liquidation" coverage must be at most this old at the gate. */
  maxLiquidationCoverageAgeMs: number
}>

export type DaoPilotOptions = Readonly<{
  /** Trusted origin of this pilot, e.g. http://localhost:8787. Never taken from requests. */
  origin: string
  /** Real chain data; omit for clearly labelled DEMO data. */
  source?: LendingHistorySource
  policy: DaoPolicyConfig
  pages?: Readonly<{ html: string; js: string; css: string }>
  clock?: () => Date
  signatureVerifier?: MessageSignatureVerifier
}>

type Session = { ownership?: { ok: true; address: Address; chainId: number; verifiedAt: Date }; demoScenario?: DemoScenario }
type DaoChallenge = { nonce: string; audience: string; expiresAt: number; require: LendingRecordPolicy['require'] }

export async function createDaoPilot(options: DaoPilotOptions) {
  const origin = new URL(options.origin)
  if (origin.origin !== options.origin) throw new Error('origin must be a bare origin, e.g. http://localhost:8787')
  const clock = options.clock ?? (() => new Date())
  const demo = !options.source
  const daoAudience = options.origin + '/dao'

  // ---- Issuer: keys, status list, credential issuer
  const issuerKeys = await generateKeyPair('ES256')
  const statusKeys = await generateKeyPair('ES256')
  const statusList = new InMemoryStatusListIssuer({
    uri: PILOT_STATUS_URI, issuer: PILOT_ISSUER, kid: PILOT_STATUS_KID,
    privateKey: statusKeys.privateKey, ttlSeconds: 60, validitySeconds: 3600,
  })
  const sessions = new Map<string, Session>()
  const ownershipStore = new InMemoryOwnershipChallengeStore()
  const issuanceStore = new InMemoryIssuanceSessionStore()
  const source: LendingHistorySource = options.source ?? {
    getHolderEvents: async ({ holder }) => demoHistory(holder, demoScenarioFor.get(holder.toLowerCase()) ?? 'clean', clock()),
  }
  const demoScenarioFor = new Map<string, DemoScenario>()
  /** Operator-side registry: wallet -> private credential IDs. Never exposed over HTTP. */
  const issuedFor = new Map<string, string[]>()
  const credentialIssuer = new LendingRecordCredentialIssuer({
    issuer: PILOT_ISSUER, issuerKid: PILOT_KID,
    issuerPrivateKey: issuerKeys.privateKey, issuerPublicKey: issuerKeys.publicKey,
    source, statusList, clock,
  })

  // ---- DAO gate: only the issuer's PUBLIC keys and status list
  const daoChallenges = new Map<string, DaoChallenge>()
  const statusChecker = new TokenStatusListChecker({
    trustedIssuer: PILOT_ISSUER,
    statusListKeys: new Map([[PILOT_STATUS_KID, statusKeys.publicKey]]),
    allowedUriPrefix: PILOT_ISSUER + '/status/',
    // In separate deployments this is a plain GET of the issuer's status URI.
    fetchToken: async uri => {
      if (uri !== PILOT_STATUS_URI) throw new Error('unknown list')
      return statusList.signToken(clock())
    },
    clock: () => clock().getTime(),
  })

  async function handle(req: Request): Promise<Response> {
    const url = new URL(req.url)
    try {
      if (req.method === 'GET' && url.pathname === '/') return page(options.pages?.html ?? '<!doctype html><p>No page configured</p>', 'text/html; charset=utf-8')
      if (req.method === 'GET' && url.pathname === '/app.js') return page(options.pages?.js ?? '', 'text/javascript; charset=utf-8')
      if (req.method === 'GET' && url.pathname === '/app.css') return page(options.pages?.css ?? '', 'text/css; charset=utf-8')
      if (req.method === 'GET' && url.pathname === '/favicon.ico') return new Response(null, { status: 204, headers: headers('image/x-icon') })
      if (req.method === 'GET' && url.pathname === '/api/config') {
        return json({ dataMode: demo ? 'demo' : 'mainnet', demoScenarios: demo ? DEMO_SCENARIOS : [], policy: options.policy, daoAudience })
      }
      if (req.method === 'GET' && url.pathname === '/api/issuer/status/1') {
        return new Response(await statusList.signToken(clock()), { headers: headers('application/statuslist+jwt') })
      }
      if (req.method !== 'POST' || !url.pathname.startsWith('/api/')) return json({ error: 'not_found' }, 404)

      // CSRF: JSON only, same origin only (plus SameSite=Strict cookie).
      if (req.headers.get('content-type')?.split(';')[0]?.trim() !== 'application/json') return json({ error: 'unsupported_media_type' }, 415)
      const reqOrigin = req.headers.get('origin')
      if (reqOrigin !== null && reqOrigin !== options.origin) return json({ error: 'forbidden_origin' }, 403)
      const raw = await req.text()
      if (raw.length > MAX_BODY) return json({ error: 'payload_too_large' }, 413)
      let body: Record<string, unknown>
      try {
        const parsed = JSON.parse(raw || '{}') as unknown
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) throw new Error()
        body = parsed as Record<string, unknown>
      } catch { return json({ error: 'invalid_json' }, 400) }

      const { id: sessionId, cookie } = session(req)
      const s = sessions.get(sessionId) ?? {}
      sessions.set(sessionId, s)
      const reply = (data: unknown, status = 200) => json(data, status, cookie)

      switch (url.pathname) {
        case '/api/issuer/ownership-challenge': {
          if (typeof body.address !== 'string' || !/^0x[0-9a-fA-F]{40}$/.test(body.address)) return reply({ error: 'invalid_address' }, 400)
          const challenge = await issueOwnershipChallenge({
            address: body.address as Address, chainId: AAVE_V3_ETHEREUM_CORE.chainId,
            domain: origin.host, uri: options.origin, holderSessionId: sessionId,
            trustedOrigin: options.origin, now: clock(),
          }, ownershipStore)
          return reply({ message: challenge.message })
        }
        case '/api/issuer/ownership-verify': {
          if (typeof body.message !== 'string' || typeof body.signature !== 'string' || !/^0x[0-9a-fA-F]+$/.test(body.signature)) {
            return reply({ error: 'invalid_request' }, 400)
          }
          const result = await verifyOwnershipProof(
            { message: body.message, signature: body.signature as `0x${string}`, holderSessionId: sessionId, now: clock() },
            ownershipStore, options.signatureVerifier,
          )
          if (!result.ok) return reply({ error: result.reason }, 401)
          s.ownership = result
          return reply({ ok: true, address: result.address })
        }
        case '/api/issuer/issuance-request': {
          if (!s.ownership) return reply({ error: 'ownership_not_verified' }, 401)
          if (demo) {
            const scenario = body.demoScenario ?? 'clean'
            if (!DEMO_SCENARIOS.includes(scenario as DemoScenario)) return reply({ error: 'invalid_demo_scenario' }, 400)
            demoScenarioFor.set(s.ownership.address.toLowerCase(), scenario as DemoScenario)
          } else if (body.demoScenario !== undefined) {
            return reply({ error: 'demo_scenarios_disabled' }, 400)
          }
          const now = clock()
          const nonce = base64url.encode(crypto.getRandomValues(new Uint8Array(32)))
          const request = { nonce, audience: PILOT_ISSUER, issuedAt: now.toISOString(), expiresAt: new Date(now.getTime() + 120_000).toISOString() }
          await issuanceStore.save({ ...request, holderSessionId: sessionId, verifiedOwnership: s.ownership, thresholdDate: options.policy.repaidBorrowBefore })
          return reply(request)
        }
        case '/api/issuer/credential': {
          if (typeof body.proofJwt !== 'string') return reply({ error: 'invalid_key_proof' }, 400)
          let locator: unknown
          try { locator = decodeJwt(body.proofJwt).nonce } catch { return reply({ error: 'invalid_key_proof' }, 400) }
          if (typeof locator !== 'string') return reply({ error: 'invalid_key_proof' }, 400)
          const pending = await issuanceStore.take(locator, sessionId) // atomic, session-bound, single use
          if (!pending) return reply({ error: 'invalid_or_consumed_session' }, 400)
          const now = clock()
          if (now.getTime() >= Date.parse(pending.expiresAt)) return reply({ error: 'session_expired' }, 400)
          const holderPublicJwk = await verifyIssuanceKeyProof({ proofJwt: body.proofJwt, expected: pending, now })
          if (!holderPublicJwk) return reply({ error: 'invalid_key_proof' }, 400)
          let outcome
          try {
            outcome = await credentialIssuer.issue({
              ownership: pending.verifiedOwnership, holderPublicJwk,
              repaidBorrowBefore: new Date(pending.thresholdDate),
            })
          } catch (e) {
            if ((e as Error).message.includes('fresh')) return reply({ error: 'ownership_stale' }, 401)
            return reply({ error: 'data_source_unavailable' }, 503) // never a negative claim
          }
          if (outcome.status !== 'issued') return reply({ status: 'not_issued', reason: outcome.reason, dataMode: demo ? 'demo' : 'mainnet' })
          const owner = pending.verifiedOwnership.address.toLowerCase()
          issuedFor.set(owner, [...(issuedFor.get(owner) ?? []), outcome.credential.privateCredentialId])
          // privateCredentialId and operator evidence stay on the server.
          return reply({
            status: 'issued', dataMode: demo ? 'demo' : 'mainnet', claims: outcome.claims,
            credential: { issuerSignedJwt: outcome.credential.issuerSignedJwt, disclosures: outcome.credential.disclosures },
          })
        }
        case '/api/dao/challenge': {
          const now = clock().getTime()
          for (const [k, v] of daoChallenges) if (v.expiresAt <= now) daoChallenges.delete(k)
          const nonce = base64url.encode(crypto.getRandomValues(new Uint8Array(32)))
          const require = {
            repaidBorrowBefore: options.policy.repaidBorrowBefore,
            noKnownLiquidationThrough: new Date(now - options.policy.maxLiquidationCoverageAgeMs).toISOString(),
          }
          daoChallenges.set(nonce, { nonce, audience: daoAudience, expiresAt: now + DAO_CHALLENGE_TTL_MS, require })
          return reply({ nonce, audience: daoAudience, require, expiresAt: new Date(now + DAO_CHALLENGE_TTL_MS).toISOString() })
        }
        case '/api/dao/enter': {
          if (typeof body.presentation !== 'string' || body.presentation.length > MAX_BODY) return reply({ error: 'invalid_presentation' }, 400)
          let locator: unknown
          try { locator = decodeJwt(body.presentation.split('~').at(-1)!).nonce } catch { return reply({ access: 'denied', reason: 'invalid_presentation' }) }
          if (typeof locator !== 'string') return reply({ access: 'denied', reason: 'invalid_presentation' })
          const challenge = daoChallenges.get(locator)
          daoChallenges.delete(locator) // single use, before any verification work
          const now = clock()
          if (!challenge || challenge.expiresAt <= now.getTime()) return reply({ access: 'denied', reason: 'challenge_not_found_or_consumed' })
          const result = await verifyLendingRecord(body.presentation, {
            issuer: PILOT_ISSUER, issuerKid: PILOT_KID, issuerPublicKey: issuerKeys.publicKey,
            audience: challenge.audience, nonce: challenge.nonce, now, statusChecker,
            methodology: { lendingHistory: LENDING_HISTORY_METHODOLOGY_VERSION, noKnownLiquidation: NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION },
            require: challenge.require,
          })
          if (result.status === 'satisfied') return reply({ access: 'granted', facts: result })
          return reply({ access: 'denied', reason: result.reason })
        }
        default:
          return reply({ error: 'not_found' }, 404)
      }
    } catch {
      return json({ error: 'internal_error' }, 500)
    }
  }

  /** Operator action (not an HTTP route): revoke every credential issued to a wallet. */
  async function revokeCredentialsOf(address: Address): Promise<number> {
    const ids = issuedFor.get(address.toLowerCase()) ?? []
    for (const id of ids) await statusList.revoke(id)
    return ids.length
  }

  return { handle, revokeCredentialsOf, daoAudience, dataMode: demo ? 'demo' as const : 'mainnet' as const }

  function session(req: Request): { id: string; cookie?: string } {
    const m = /(?:^|;\s*)pilot_session=([A-Za-z0-9_-]{43})(?:;|$)/.exec(req.headers.get('cookie') ?? '')
    if (m && sessions.has(m[1]!)) return { id: m[1]! }
    const id = base64url.encode(crypto.getRandomValues(new Uint8Array(32)))
    const secure = origin.protocol === 'https:' ? '; Secure' : ''
    return { id, cookie: `${SESSION_COOKIE}=${id}; HttpOnly; SameSite=Strict; Path=/${secure}` }
  }
}

function headers(contentType: string, cookie?: string): Headers {
  const h = new Headers({
    'content-type': contentType,
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    'content-security-policy': "default-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
  })
  if (cookie) h.append('set-cookie', cookie)
  return h
}
function json(data: unknown, status = 200, cookie?: string): Response {
  return new Response(JSON.stringify(data), { status, headers: headers('application/json', cookie) })
}
function page(body: string, contentType: string): Response {
  return new Response(body, { headers: headers(contentType) })
}

/**
 * DEMO DATA: a synthetic, clearly labelled history for the verified address.
 * It exists so the pilot can be tried without an RPC key; it says nothing
 * about the wallet's real on-chain history.
 */
export function demoHistory(holder: Address, scenario: DemoScenario, now: Date): LendingEventHistory {
  const usdc = '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48' as Address
  const day = 86_400_000
  const t0 = now.getTime() - 500 * day
  let n = 0
  const ev = (d: number) => ({
    chainId: 1, pool: AAVE_V3_ETHEREUM_CORE.pool, finalized: true,
    blockNumber: 18_000_000n + BigInt(d * 7200), logIndex: n++,
    transactionHash: keccak256(toBytes(`demo:${holder}:${n}`)), timestamp: new Date(t0 + d * day),
  })
  const events: NormalizedLendingEvent[] = [
    { ...ev(10), kind: 'borrow', reserve: usdc, initiator: holder, onBehalfOf: holder, amount: 1_000_000_000n },
  ]
  if (scenario !== 'never_repaid') events.push({ ...ev(40), kind: 'repay', reserve: usdc, user: holder, repayer: holder, amount: 1_000_000_000n, useATokens: false })
  if (scenario === 'liquidated') events.push({ ...ev(200), kind: 'liquidation', collateralAsset: usdc, debtAsset: usdc, user: holder, debtToCover: 1n, liquidator: usdc })
  const created = 16_291_127n
  return {
    holder, events,
    coverage: {
      providerId: 'DEMO-DATA', marketId: AAVE_V3_ETHEREUM_CORE.marketId, chainId: 1, pool: AAVE_V3_ETHEREUM_CORE.pool,
      fromBlock: created, throughBlock: 21_000_000n, throughTimestamp: new Date(now.getTime() - 60_000), fetchedAt: now,
      complete: true, poolCreation: { blockNumber: created, transactionHash: keccak256(toBytes('demo:creation')), logIndex: 0 },
    },
  }
}

/** Mainnet sources are slow (ADR 0015 E2): cache each holder's history for a while. */
export function cachedSource(inner: LendingHistorySource, ttlMs = 60 * 60_000, clock: () => number = Date.now): LendingHistorySource {
  const cache = new Map<string, { at: number; value: Promise<LendingEventHistory> }>()
  return {
    getHolderEvents: async ({ holder }) => {
      const key = holder.toLowerCase()
      const hit = cache.get(key)
      if (hit && clock() - hit.at < ttlMs) return hit.value
      const value = inner.getHolderEvents({ holder })
      cache.set(key, { at: clock(), value })
      value.catch(() => cache.delete(key))
      return value
    },
  }
}
