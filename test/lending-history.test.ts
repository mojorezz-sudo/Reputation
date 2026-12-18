import { getAddress, keccak256, toBytes, type Address } from 'viem'
import { describe, expect, test } from 'vitest'

import {
  AAVE_V3_ETHEREUM_CORE,
  AAVE_V3_ETHEREUM_CORE_KNOWN_RESERVES,
  AAVE_V3_EVENT_TOPICS,
  LENDING_HISTORY_METHODOLOGY_VERSION,
  evaluateLendingHistory,
  evaluateNoKnownLiquidation,
  type LendingEventHistory,
  type NormalizedLendingEvent,
} from '../src/lending-history/index.js'

const HOLDER = getAddress('0x00000000000000000000000000000000000000a1')
const OTHER = getAddress('0x00000000000000000000000000000000000000b2')
const USDC = getAddress('0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48')
const WETH = getAddress('0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2')
const UNKNOWN_RESERVE = getAddress('0x00000000000000000000000000000000000000c3')
const POOL = AAVE_V3_ETHEREUM_CORE.pool
const DAY = 86_400_000
const T0 = Date.parse('2024-01-01T00:00:00.000Z')
const THROUGH = 21_000_000n
const USDC_1000 = 1_000_000_000n
const CREATED = 16_300_000n

let seq = 0
function at(day: number, block?: bigint) {
  seq++
  return {
    chainId: 1, pool: POOL, finalized: true,
    blockNumber: block ?? 18_000_000n + BigInt(Math.round(day * 7200)),
    logIndex: seq,
    transactionHash: keccak256(toBytes('tx' + seq)),
    timestamp: new Date(T0 + day * DAY),
  }
}
const borrow = (day: number, amount: bigint, reserve: Address = USDC, initiator: Address = HOLDER): NormalizedLendingEvent =>
  ({ ...at(day), kind: 'borrow', reserve, initiator, onBehalfOf: HOLDER, amount })
const repay = (day: number, amount: bigint, reserve: Address = USDC, repayer: Address = HOLDER): NormalizedLendingEvent =>
  ({ ...at(day), kind: 'repay', reserve, user: HOLDER, repayer, amount, useATokens: false })
const liquidation = (day: number, debtAsset: Address = USDC, debtToCover = 10n): NormalizedLendingEvent =>
  ({ ...at(day), kind: 'liquidation', collateralAsset: WETH, debtAsset, user: HOLDER, debtToCover, liquidator: OTHER })

function history(events: NormalizedLendingEvent[], over: Partial<LendingEventHistory['coverage']> = {}): LendingEventHistory {
  return {
    holder: HOLDER,
    events,
    coverage: {
      providerId: 'fixture', marketId: AAVE_V3_ETHEREUM_CORE.marketId, chainId: 1, pool: POOL,
      fromBlock: CREATED, throughBlock: THROUGH,
      poolCreation: { blockNumber: CREATED, transactionHash: keccak256(toBytes('created')), logIndex: 3 },
      throughTimestamp: new Date(T0 + 400 * DAY), fetchedAt: new Date(T0 + 401 * DAY),
      complete: true, ...over,
    },
  }
}
const evaluate = (events: NormalizedLendingEvent[], thresholdDay = 365, over = {}) =>
  evaluateLendingHistory({ holderAddress: HOLDER, thresholdDate: new Date(T0 + thresholdDay * DAY), history: history(events, over) })

describe('registry facts', () => {
  test('event topics are the keccak of the canonical IPool signatures', () => {
    expect(AAVE_V3_EVENT_TOPICS.Borrow).toBe(keccak256(toBytes('Borrow(address,address,address,uint256,uint8,uint256,uint16)')))
    expect(AAVE_V3_EVENT_TOPICS.Repay).toBe(keccak256(toBytes('Repay(address,address,address,uint256,bool)')))
    expect(AAVE_V3_EVENT_TOPICS.LiquidationCall).toBe(keccak256(toBytes('LiquidationCall(address,address,address,uint256,uint256,address,bool)')))
    expect(AAVE_V3_EVENT_TOPICS.ProxyCreated).toBe(keccak256(toBytes('ProxyCreated(bytes32,address,address)')))
    expect(AAVE_V3_ETHEREUM_CORE.historySearchFromBlock).toBe(15_537_394n) // first post-Merge block
  })

  test('pool and reserve addresses are checksummed; minimums are in token units', () => {
    expect(POOL).toBe('0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2')
    const by = Object.fromEntries(AAVE_V3_ETHEREUM_CORE_KNOWN_RESERVES.map(r => [r.symbol, r]))
    expect(by.USDC!.minPrincipal).toBe(100_000_000n)
    expect(by.WETH!.minPrincipal).toBe(50_000_000_000_000_000n)
    expect(by.WBTC!.minPrincipal).toBe(200_000n)
  })
})

describe('LendingHistory v0.1: qualifying repaid cycles', () => {
  test('a 30-day self-borrowed, self-repaid USDC cycle before the threshold is satisfied', () => {
    const r = evaluate([borrow(10, USDC_1000), repay(25, 400_000_000n), repay(40, 610_000_000n)])
    expect(r).toMatchObject({ methodologyVersion: LENDING_HISTORY_METHODOLOGY_VERSION, status: 'satisfied' })
    if (r.status !== 'satisfied') throw new Error()
    expect(r.evidence).toMatchObject({ reserveSymbol: 'USDC', principal: USDC_1000, durationSeconds: 30 * 86_400 })
  })

  test('the earliest qualifying cycle is the evidence; repaying with aTokens counts as own repayment', () => {
    const late = borrow(100, USDC_1000), lateRepay = repay(120, USDC_1000)
    const first = borrow(10, 1n * 10n ** 18n, WETH)
    const firstRepay: NormalizedLendingEvent = { ...repay(20, 10n ** 18n, WETH), useATokens: true } as NormalizedLendingEvent
    const r = evaluate([late, lateRepay, first, firstRepay])
    expect(r.status === 'satisfied' && r.evidence.reserveSymbol).toBe('WETH')
  })

  test('abuse cases never qualify (and with complete coverage are not_satisfied)', () => {
    const cases: Array<[string, NormalizedLendingEvent[]]> = [
      ['same-day flash-style loop', [borrow(10, USDC_1000), repay(10, USDC_1000)]],
      ['6.9 days', [borrow(10, USDC_1000), repay(16.9, USDC_1000)]],
      ['dust principal', [borrow(10, 99_999_999n), repay(40, 99_999_999n)]],
      ['unknown reserve', [borrow(10, 10n ** 24n, UNKNOWN_RESERVE), repay(40, 10n ** 24n, UNKNOWN_RESERVE)]],
      ['third party repaid part', [borrow(10, USDC_1000), repay(20, 500_000_000n), repay(40, 500_000_000n, USDC, OTHER)]],
      ['credit-delegated borrow', [borrow(10, USDC_1000, USDC, OTHER), repay(40, USDC_1000)]],
      ['liquidated while open (other asset)', [borrow(10, USDC_1000), liquidation(20, WETH), repay(40, USDC_1000)]],
      ['closed by liquidation', [borrow(10, USDC_1000), repay(20, 500_000_000n), liquidation(30, USDC, 600_000_000n)]],
      ['never repaid', [borrow(10, USDC_1000), repay(40, 999_999_999n)]],
      ['repaid only after the threshold', [borrow(300, USDC_1000), repay(380, USDC_1000)]],
      ['repay without a borrow', [repay(40, USDC_1000)]],
    ]
    for (const [name, events] of cases) {
      expect({ name, status: evaluate(events).status }).toEqual({ name, status: 'not_satisfied' })
    }
  })

  test('a clean later cycle still qualifies after a tainted one', () => {
    const r = evaluate([
      borrow(10, USDC_1000), repay(12, USDC_1000),             // too short
      borrow(20, USDC_1000), repay(60, USDC_1000),             // qualifies
    ])
    expect(r.status === 'satisfied' && r.evidence.openedAt.timestamp.getTime()).toBe(T0 + 20 * DAY)
  })

  test('interleaved reserves are tracked independently; extra repay of interest is ignored', () => {
    const r = evaluate([
      borrow(10, USDC_1000), borrow(11, 10n ** 17n, WETH),
      repay(30, 10n ** 17n, WETH),                              // WETH closes, 19 days
      repay(31, 2n, WETH),                                     // leftover interest, no open cycle
      repay(50, 1_100_000_000n),                               // USDC with interest
    ])
    expect(r.status === 'satisfied' && r.evidence.reserveSymbol).toBe('WETH')
  })
})

describe('fails closed on incomplete or inconsistent data', () => {
  const good = [borrow(10, USDC_1000), repay(40, USDC_1000)]

  test('even a clean cycle is unverifiable without complete coverage from before deployment', () => {
    expect(evaluate(good, 365, { complete: false })).toMatchObject({ status: 'unverifiable', reason: 'incomplete_history' })
    expect(evaluate(good, 365, { fromBlock: CREATED + 1n })).toMatchObject({ status: 'unverifiable', reason: 'incomplete_history' })
    expect(evaluate(good, 365, { poolCreation: undefined })).toMatchObject({ status: 'unverifiable', reason: 'incomplete_history' })
    // A "creation" claimed before the Merge cannot have been checked on pruned nodes: refused.
    expect(evaluate(good, 365, { fromBlock: 15_000_000n, poolCreation: { blockNumber: 15_000_000n, transactionHash: keccak256(toBytes('c')), logIndex: 0 } }))
      .toMatchObject({ status: 'unverifiable', reason: 'incomplete_history' })
  })

  test('nothing found but coverage ends before the threshold -> unverifiable, not not_satisfied', () => {
    expect(evaluate([], 365, { throughTimestamp: new Date(T0 + 100 * DAY) }))
      .toMatchObject({ status: 'unverifiable', reason: 'coverage_before_threshold' })
  })

  test('foreign, unfinalized, duplicate or out-of-coverage events are rejected', () => {
    const b = borrow(10, USDC_1000)
    const cases: Array<[string, NormalizedLendingEvent[], object, string]> = [
      ['other pool', [{ ...b, pool: OTHER }], {}, 'event_market_mismatch'],
      ['other chain', [{ ...b, chainId: 8453 }], {}, 'event_market_mismatch'],
      ['not finalized', [{ ...b, finalized: false }], {}, 'event_not_finalized'],
      ['outside coverage', [{ ...b, blockNumber: THROUGH + 1n }], {}, 'event_outside_coverage'],
      ['duplicate', [b, b], {}, 'duplicate_event'],
      ['not holder', [{ ...b, onBehalfOf: OTHER } as NormalizedLendingEvent], {}, 'event_not_for_holder'],
      ['zero amount', [{ ...b, amount: 0n } as NormalizedLendingEvent], {}, 'invalid_event'],
      ['time runs backwards', [borrow(10, USDC_1000), { ...repay(5, USDC_1000), blockNumber: 18_999_999n }], {}, 'invalid_event'],
      ['wrong market coverage', good, { pool: OTHER }, 'coverage_market_mismatch'],
      ['inverted coverage', good, { fromBlock: THROUGH + 1n }, 'invalid_coverage'],
    ]
    for (const [name, events, over, reason] of cases) {
      expect({ name, r: evaluate(events, 365, over) }).toMatchObject({ name, r: { status: 'unverifiable', reason } })
    }
  })
})

describe('NoKnownLiquidation v0.1', () => {
  test('satisfied only with complete coverage; any liquidation is evidence against', () => {
    const clean = [borrow(10, USDC_1000), repay(40, USDC_1000)]
    expect(evaluateNoKnownLiquidation({ holderAddress: HOLDER, history: history(clean) }))
      .toMatchObject({ status: 'satisfied', throughBlock: THROUGH })
    expect(evaluateNoKnownLiquidation({ holderAddress: HOLDER, history: history(clean, { complete: false }) }))
      .toMatchObject({ status: 'unverifiable', reason: 'incomplete_history' })
    const liq = liquidation(30)
    expect(evaluateNoKnownLiquidation({ holderAddress: HOLDER, history: history([...clean, liq]) }))
      .toMatchObject({ status: 'not_satisfied', reason: 'liquidation_found', evidence: { transactionHash: liq.transactionHash } })
  })
})

