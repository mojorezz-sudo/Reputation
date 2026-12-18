/// <reference types="node" />
/**
 * MAINNET SMOKE TEST (ADR 0015 section F.1). Runs the production adapter and
 * evaluators against REAL Ethereum mainnet through several independent,
 * keyless JSON-RPC endpoints, and requires them to agree.
 *
 * Skipped unless MAINNET_RPC_URLS is set (comma-separated). Run by the manual
 * GitHub Actions workflow `mainnet-smoke.yml`, never in normal CI.
 *
 * Privacy: only addresses discovered from recent public Aave logs are queried,
 * never a real user of this project. Endpoint URLs are never printed.
 */
import { appendFileSync } from 'node:fs'
import { decodeEventLog, type Address, type Hex } from 'viem'
import { describe, expect, test } from 'vitest'

import {
  AAVE_V3_ETHEREUM_CORE,
  AAVE_V3_EVENT_TOPICS,
  AAVE_V3_POOL_EVENTS_ABI,
  AaveV3EthereumCoreRpcProvider,
  evaluateLendingHistory,
  evaluateNoKnownLiquidation,
  type LendingEventHistory,
  type LendingJsonRpcClient,
  type LendingJsonRpcRequest,
} from '../src/lending-history/index.js'

const URLS = (process.env.MAINNET_RPC_URLS ?? '').split(',').map(s => s.trim()).filter(Boolean)
const CHUNK = BigInt(process.env.MAINNET_LOG_CHUNK ?? '10000')
const suite = URLS.length ? describe : describe.skip

type Stats = { name: string; calls: number; errors: number; rateLimited: number; ms: number; ok: boolean; note: string; lastError: string; errorKinds: Record<string, number> }

const PACE_MS = Number(process.env.MAINNET_PACE_MS ?? '300')
const BUDGET_MS = Number(process.env.MAINNET_BUDGET_MIN ?? '40') * 60_000
const T_START = Date.now()
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

/**
 * Transport with pacing and 429 back-off. Rate limiting is a TRANSPORT concern:
 * it must be retried here, never surfaced to the adapter, which would treat
 * any error as "range too large" and split (amplifying the load).
 */
function httpClient(url: string, stats: Stats): LendingJsonRpcClient {
  let id = 0
  let last = 0
  return {
    async request(r: LendingJsonRpcRequest): Promise<unknown> {
      if (Date.now() - T_START > BUDGET_MS) {
        stats.errorKinds['time budget exceeded'] = 1
        throw new Error('time budget exceeded')
      }
      if (stats.calls % 25 === 0) {
        const range = r.method === 'eth_getLogs' ? ` range ${BigInt(r.params[0].fromBlock)}-${BigInt(r.params[0].toBlock)}` : ''
        console.log(`[progress ${Math.round((Date.now() - T_START) / 1000)}s] ${stats.name} calls=${stats.calls} errors=${stats.errors} 429=${stats.rateLimited}${range} last=${stats.lastError}`)
      }
      let res: Response | undefined
      for (let attempt = 0; ; attempt++) {
        const wait = last + PACE_MS - Date.now()
        if (wait > 0) await sleep(wait)
        last = Date.now()
        stats.calls++
        res = await fetch(url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method: r.method, params: r.params }),
          redirect: 'error',
          signal: AbortSignal.timeout(60_000),
        }).catch(() => undefined)
        if (res?.status !== 429 || attempt >= 7) break
        stats.rateLimited++
        const retryAfter = Number(res.headers.get('retry-after'))
        await sleep(Number.isFinite(retryAfter) && retryAfter > 0 ? Math.min(retryAfter, 60) * 1000 : Math.min(1000 * 2 ** attempt, 30_000))
      }
      const body = res ? await res.json().catch(() => undefined) as Record<string, unknown> | undefined : undefined
      if (!res || !res.ok || !body || body.error || !('result' in body)) {
        stats.errors++
        const err = body?.error as { code?: unknown; message?: unknown } | undefined
        // Node-provided error text only (never the URL), shortened.
        const kind = `${r.method}: ${res ? 'HTTP ' + res.status : 'network'}${err ? ' / ' + String(err.code) + ' ' + String(err.message).slice(0, 140) : ''}`
          .replace(/https?:\/\/\S+/g, '[url]')
        stats.lastError = kind
        stats.errorKinds[kind] = (stats.errorKinds[kind] ?? 0) + 1
        throw new Error('rpc error') // never include the URL
      }
      return body.result
    },
  }
}

const summary: string[] = []
const out = (line: string) => {
  summary.push(line)
  console.log(line)
}
function flush() {
  if (process.env.GITHUB_STEP_SUMMARY) appendFileSync(process.env.GITHUB_STEP_SUMMARY, summary.join('\n') + '\n')
}

/** Comparable, order-stable form of a history's events. */
const fingerprint = (h: LendingEventHistory) =>
  h.events
    .map(e => JSON.stringify(e, (_k, v) => (typeof v === 'bigint' ? v.toString() : v)))
    .sort()

suite('mainnet smoke: Aave V3 Ethereum Core', () => {
  test('independent endpoints agree; liquidation detected; creation proven post-Merge', async () => {
    const endpoints = URLS.map((url, i) => {
      const stats: Stats = { name: 'endpoint-' + (i + 1), calls: 0, errors: 0, rateLimited: 0, ms: 0, ok: false, note: '', lastError: '', errorKinds: {} }
      return { stats, client: httpClient(url, stats) }
    })

    // 1. Discover two public test subjects from RECENT logs (small window) on the first endpoint that answers.
    // Prefer ordinary wallets: an address seen once in the window is unlikely
    // to be a bot with thousands of events (each needs a block-time lookup).
    let liquidated: { user: Address; tx: Hex } | undefined
    let repayer: Address | undefined
    for (const ep of endpoints) {
      try {
        const head = await ep.client.request({ method: 'eth_getBlockByNumber', params: ['finalized', false] }) as { number: Hex }
        const to = BigInt(head.number)
        const seen = new Map<string, number>()
        const liqs: { user: Address; tx: Hex }[] = []
        const reps: Address[] = []
        for (let back = 0n; back < 50_000n; back += 10_000n) {
          const range = { fromBlock: `0x${(to - back - 9_999n).toString(16)}` as Hex, toBlock: `0x${(to - back).toString(16)}` as Hex }
          const logs = await ep.client.request({
            method: 'eth_getLogs',
            params: [{ address: AAVE_V3_ETHEREUM_CORE.pool, ...range, topics: [[AAVE_V3_EVENT_TOPICS.LiquidationCall, AAVE_V3_EVENT_TOPICS.Repay, AAVE_V3_EVENT_TOPICS.Borrow]] }],
          }) as Array<{ topics: Hex[]; data: Hex; transactionHash: Hex }>
          for (const log of logs) {
            const d = decodeEventLog({ abi: AAVE_V3_POOL_EVENTS_ABI, topics: log.topics as [Hex, ...Hex[]], data: log.data })
            const who = d.eventName === 'Borrow' ? d.args.onBehalfOf : d.args.user
            seen.set(who.toLowerCase(), (seen.get(who.toLowerCase()) ?? 0) + 1)
            if (d.eventName === 'LiquidationCall') liqs.push({ user: d.args.user, tx: log.transactionHash })
            if (d.eventName === 'Repay' && d.args.user === d.args.repayer) reps.push(d.args.user)
          }
        }
        const quiet = (a: Address) => (seen.get(a.toLowerCase()) ?? 0) <= 2
        liquidated = liqs.find(l => quiet(l.user)) ?? liqs[0]
        repayer = reps.find(r => quiet(r) && r !== liquidated?.user) ?? reps[0]
        out(`Discovery: ${liqs.length} liquidations, ${reps.length} self-repays in the last 50,000 blocks; chose low-activity subjects.`)
        if (liquidated && repayer) break
      } catch { /* try the next endpoint for discovery */ }
    }
    if (!liquidated || !repayer) {
      out('## Discovery failed')
      for (const ep of endpoints) {
        out(`- ${ep.stats.name}: ${ep.stats.calls} calls, ${ep.stats.errors} errors`)
        for (const [kind, count] of Object.entries(ep.stats.errorKinds)) out(`  - ${count} x ${kind.replace(/\|/g, '/')}`)
      }
      flush()
    }
    expect(liquidated, 'no recent LiquidationCall found to use as a test subject').toBeDefined()
    expect(repayer, 'no recent self-Repay found to use as a test subject').toBeDefined()
    const subjects = [liquidated!.user, repayer!]

    // 2. Full adapter run per endpoint and subject.
    const results = new Map<string, Map<Address, LendingEventHistory>>()
    for (const ep of endpoints) {
      const started = Date.now()
      const provider = new AaveV3EthereumCoreRpcProvider({ client: ep.client, chunkSize: CHUNK, minChunkSize: 1_000n, providerId: ep.stats.name })
      try {
        const per = new Map<Address, LendingEventHistory>()
        for (const holder of subjects) per.set(holder, await provider.getHolderEvents({ holder }))
        results.set(ep.stats.name, per)
        ep.stats.ok = true
      } catch (e) {
        ep.stats.note = (e as Error).message
      }
      ep.stats.ms = Date.now() - started
    }

    out('## Aave V3 Ethereum Core: mainnet smoke test')
    out('')
    out('| Endpoint | Result | RPC calls | RPC errors (incl. range splits) | 429 retries | Seconds | Note |')
    out('|---|---|---|---|---|---|---|')
    for (const ep of endpoints) {
      out(`| ${ep.stats.name} | ${ep.stats.ok ? 'ok' : 'FAILED'} | ${ep.stats.calls} | ${ep.stats.errors} | ${ep.stats.rateLimited} | ${Math.round(ep.stats.ms / 1000)} | ${ep.stats.note} |`)
    }
    out('')
    out('Node error messages (by kind):')
    for (const ep of endpoints) {
      for (const [kind, count] of Object.entries(ep.stats.errorKinds)) out(`- ${ep.stats.name}: ${count} x ${kind.replace(/\|/g, '/')}`)
    }

    const ok = [...results.entries()]
    try {
      expect(ok.length, 'no endpoint completed').toBeGreaterThanOrEqual(1)
      // ADR 0002: two independent sources before production-like guarantees.
      if (ok.length < 2) {
        out('')
        out('> **SINGLE SOURCE:** only one endpoint completed. Results are checked for internal consistency and against the discovered liquidation, but NOT cross-verified by an independent second source.')
      }
      const [refName, ref] = ok[0]!
      for (const [name, per] of ok.slice(1)) {
        for (const holder of subjects) {
          expect(fingerprint(per.get(holder)!), `${name} disagrees with ${refName} for ${holder}`)
            .toEqual(fingerprint(ref.get(holder)!))
          expect(per.get(holder)!.coverage.poolCreation).toEqual(ref.get(holder)!.coverage.poolCreation)
        }
      }

      const creation = ref.get(subjects[0]!)!.coverage.poolCreation
      out('')
      out(`Pool proxy creation (ProxyCreated): block ${creation?.blockNumber ?? 'NOT FOUND'}, tx ${creation?.transactionHash ?? '-'}`)
      expect(creation, 'pool creation not proven').toBeDefined()
      expect(creation!.blockNumber).toBeGreaterThanOrEqual(AAVE_V3_ETHEREUM_CORE.historySearchFromBlock)

      out('')
      out('| Subject | Events | LendingHistory (threshold = coverage end) | NoKnownLiquidation |')
      out('|---|---|---|---|')
      for (const holder of subjects) {
        const h = ref.get(holder)!
        expect(h.coverage.complete).toBe(true)
        const lh = evaluateLendingHistory({ holderAddress: holder, thresholdDate: h.coverage.throughTimestamp, history: h })
        const nkl = evaluateNoKnownLiquidation({ holderAddress: holder, history: h })
        const kinds = h.events.reduce<Record<string, number>>((m, e) => ({ ...m, [e.kind]: (m[e.kind] ?? 0) + 1 }), {})
        out(`| ${holder} | ${JSON.stringify(kinds)} | ${lh.status}${'reason' in lh ? ' (' + lh.reason + ')' : ''} | ${nkl.status} |`)
        expect(lh.status, 'LendingHistory must be decidable on complete real data').not.toBe('unverifiable')
        expect(nkl.status).not.toBe('unverifiable')
        if (holder === liquidated!.user) {
          // The liquidation used for discovery must be found by the full scan.
          expect(nkl.status).toBe('not_satisfied')
          expect(h.events.some(e => e.kind === 'liquidation' && e.transactionHash === liquidated!.tx)).toBe(true)
        }
      }
    } finally {
      flush()
    }
  }, BUDGET_MS + 10 * 60_000)
})
