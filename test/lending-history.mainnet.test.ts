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
const CHUNK = BigInt(process.env.MAINNET_LOG_CHUNK ?? '50000')
const suite = URLS.length ? describe : describe.skip

type Stats = { name: string; calls: number; errors: number; ms: number; ok: boolean; note: string; lastError: string; errorKinds: Record<string, number> }

function httpClient(url: string, stats: Stats): LendingJsonRpcClient {
  let id = 0
  return {
    async request(r: LendingJsonRpcRequest): Promise<unknown> {
      stats.calls++
      const res = await fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method: r.method, params: r.params }),
        redirect: 'error',
        signal: AbortSignal.timeout(60_000),
      }).catch(() => undefined)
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
      const stats: Stats = { name: 'endpoint-' + (i + 1), calls: 0, errors: 0, ms: 0, ok: false, note: '', lastError: '', errorKinds: {} }
      return { stats, client: httpClient(url, stats) }
    })

    // 1. Discover two public test subjects from RECENT logs (small window) on the first endpoint that answers.
    let liquidated: { user: Address; tx: Hex } | undefined
    let repayer: Address | undefined
    for (const ep of endpoints) {
      try {
        const head = await ep.client.request({ method: 'eth_getBlockByNumber', params: ['finalized', false] }) as { number: Hex }
        const to = BigInt(head.number)
        for (let back = 0n; back < 50_000n && (!liquidated || !repayer); back += 2_000n) {
          const from = to - back - 1_999n
          const range = { fromBlock: `0x${from.toString(16)}` as Hex, toBlock: `0x${(to - back).toString(16)}` as Hex }
          const logs = await ep.client.request({
            method: 'eth_getLogs',
            params: [{ address: AAVE_V3_ETHEREUM_CORE.pool, ...range, topics: [[AAVE_V3_EVENT_TOPICS.LiquidationCall, AAVE_V3_EVENT_TOPICS.Repay]] }],
          }) as Array<{ topics: Hex[]; data: Hex; transactionHash: Hex }>
          for (const log of logs) {
            const d = decodeEventLog({ abi: AAVE_V3_POOL_EVENTS_ABI, topics: log.topics as [Hex, ...Hex[]], data: log.data })
            if (d.eventName === 'LiquidationCall' && !liquidated) liquidated = { user: d.args.user, tx: log.transactionHash }
            if (d.eventName === 'Repay' && !repayer && d.args.user === d.args.repayer) repayer = d.args.user
          }
        }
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
    out('| Endpoint | Result | RPC calls | RPC errors (incl. range splits) | Seconds | Note |')
    out('|---|---|---|---|---|---|')
    for (const ep of endpoints) {
      out(`| ${ep.stats.name} | ${ep.stats.ok ? 'ok' : 'FAILED'} | ${ep.stats.calls} | ${ep.stats.errors} | ${Math.round(ep.stats.ms / 1000)} | ${ep.stats.note} |`)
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
  }, 60 * 60_000)
})
