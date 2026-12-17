/**
 * LendingHistory and NoKnownLiquidation v0.1 for Aave V3 Ethereum Core (ADR 0015).
 *
 * Pure functions over a normalized, provider-independent event history.
 * Like OnchainAge, every result is three-valued and "not_satisfied" is only
 * returned when the coverage is complete enough to prove a negative.
 */
import { isAddress, isAddressEqual, type Address, type Hex } from 'viem'

import {
  AAVE_V3_ETHEREUM_CORE,
  AAVE_V3_ETHEREUM_CORE_KNOWN_RESERVES,
  type KnownReserve,
} from './aave-v3-ethereum-core.js'
import type {
  LendingEventHistory,
  LendingHistoryCoverage,
  NormalizedLendingEvent,
  NormalizedLiquidationEvent,
} from './types.js'

export const LENDING_HISTORY_METHODOLOGY_VERSION =
  'lending-history/aave-v3-ethereum-core/0.1.1' as const
export const NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION =
  'no-known-liquidation/aave-v3-ethereum-core/0.1.1' as const

/** A cycle shorter than this never qualifies (flash/same-block/wash loops). */
export const MIN_REPAID_CYCLE_SECONDS = 7 * 24 * 60 * 60

export type LendingHistoryUnverifiableReason =
  | 'incomplete_history'
  | 'coverage_market_mismatch'
  | 'invalid_coverage'
  | 'coverage_before_threshold'
  | 'event_market_mismatch'
  | 'event_not_for_holder'
  | 'event_outside_coverage'
  | 'event_not_finalized'
  | 'invalid_event'
  | 'duplicate_event'

export type RepaidCycleEvidence = Readonly<{
  reserve: Address
  reserveSymbol: string
  principal: bigint
  openedAt: Readonly<{ blockNumber: bigint; transactionHash: Hex; timestamp: Date }>
  closedAt: Readonly<{ blockNumber: bigint; transactionHash: Hex; timestamp: Date }>
  durationSeconds: number
}>

type Base<V> = Readonly<{
  methodologyVersion: V
  coverage: LendingHistoryCoverage
}>

export type LendingHistoryResult =
  | (Base<typeof LENDING_HISTORY_METHODOLOGY_VERSION> & Readonly<{
      status: 'satisfied'; thresholdDate: Date; evidence: RepaidCycleEvidence
    }>)
  | (Base<typeof LENDING_HISTORY_METHODOLOGY_VERSION> & Readonly<{
      status: 'not_satisfied'; thresholdDate: Date; reason: 'no_qualifying_repaid_cycle'
    }>)
  | (Base<typeof LENDING_HISTORY_METHODOLOGY_VERSION> & Readonly<{
      status: 'unverifiable'; thresholdDate: Date; reason: LendingHistoryUnverifiableReason
    }>)

export type NoKnownLiquidationResult =
  | (Base<typeof NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION> & Readonly<{
      status: 'satisfied'; throughBlock: bigint
    }>)
  | (Base<typeof NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION> & Readonly<{
      status: 'not_satisfied'; reason: 'liquidation_found'
      evidence: Readonly<{ blockNumber: bigint; transactionHash: Hex; timestamp: Date }>
    }>)
  | (Base<typeof NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION> & Readonly<{
      status: 'unverifiable'; reason: LendingHistoryUnverifiableReason
    }>)

export type EvaluateLendingHistoryInput = Readonly<{
  holderAddress: Address
  thresholdDate: Date
  history: LendingEventHistory
}>

/**
 * Satisfied iff, at or before `thresholdDate`, the holder CLOSED at least one
 * qualifying repaid borrow cycle on a known reserve:
 * - the cycle opens when the holder's principal in a reserve goes from 0 to >0
 *   and closes when the holder's own repayments reach the cycle's principal;
 * - every borrow in it was initiated by the holder for itself (no delegation);
 * - every reduction came from the holder's own Repay (no third-party repay,
 *   no liquidation), and the holder was not liquidated while it was open;
 * - principal >= the reserve's minimum, and it lasted >= 7 days.
 */
export function evaluateLendingHistory(input: EvaluateLendingHistoryInput): LendingHistoryResult {
  assertRequest(input.holderAddress, input.thresholdDate)
  const thresholdDate = new Date(input.thresholdDate)
  const base = {
    methodologyVersion: LENDING_HISTORY_METHODOLOGY_VERSION,
    coverage: input.history.coverage,
    thresholdDate,
  } as const

  const problem = validateHistory(input.history, input.holderAddress)
  if (problem) return { ...base, status: 'unverifiable', reason: problem }

  const cycles = closedCycles(sortEvents(input.history.events), input.holderAddress)
  const qualifying = cycles
    .filter(c => c.qualifies && c.closedAt.timestamp.getTime() <= thresholdDate.getTime())
    .sort((a, b) => compareEvidence(a.closedAt, b.closedAt))
  const first = qualifying[0]
  if (first) return { ...base, status: 'satisfied', evidence: first.evidence }

  if (input.history.coverage.throughTimestamp.getTime() < thresholdDate.getTime()) {
    return { ...base, status: 'unverifiable', reason: 'coverage_before_threshold' }
  }
  return { ...base, status: 'not_satisfied', reason: 'no_qualifying_repaid_cycle' }
}

/**
 * Satisfied iff no LiquidationCall against the holder exists anywhere in the
 * complete coverage (from before the pool existed through `throughBlock`).
 * "Known": scoped to this market and this coverage; not a statement about
 * other protocols, chains or later blocks.
 */
export function evaluateNoKnownLiquidation(
  input: Readonly<{ holderAddress: Address; history: LendingEventHistory }>,
): NoKnownLiquidationResult {
  assertRequest(input.holderAddress, new Date(0))
  const base = {
    methodologyVersion: NO_KNOWN_LIQUIDATION_METHODOLOGY_VERSION,
    coverage: input.history.coverage,
  } as const
  const problem = validateHistory(input.history, input.holderAddress)
  if (problem) return { ...base, status: 'unverifiable', reason: problem }

  const liquidation = sortEvents(input.history.events)
    .find((e): e is NormalizedLiquidationEvent => e.kind === 'liquidation')
  if (liquidation) {
    return {
      ...base,
      status: 'not_satisfied',
      reason: 'liquidation_found',
      evidence: {
        blockNumber: liquidation.blockNumber,
        transactionHash: liquidation.transactionHash,
        timestamp: new Date(liquidation.timestamp),
      },
    }
  }
  return { ...base, status: 'satisfied', throughBlock: input.history.coverage.throughBlock }
}

// ------------------------------------------------------------ cycle engine

type Point = Readonly<{ blockNumber: bigint; logIndex: number; transactionHash: Hex; timestamp: Date }>
type ClosedCycle = Readonly<{ qualifies: boolean; closedAt: Point; evidence: RepaidCycleEvidence }>
type OpenCycle = {
  reserve: Address
  openedAt: Point
  principal: bigint
  holderRepaid: bigint
  otherReduced: bigint
  tainted: boolean
}

function closedCycles(events: readonly NormalizedLendingEvent[], holder: Address): ClosedCycle[] {
  const open = new Map<string, OpenCycle>()
  const closed: ClosedCycle[] = []
  const key = (a: Address) => a.toLowerCase()

  const close = (cycle: OpenCycle, at: Point) => {
    open.delete(key(cycle.reserve))
    const known = knownReserve(cycle.reserve)
    const durationSeconds = Math.floor((at.timestamp.getTime() - cycle.openedAt.timestamp.getTime()) / 1000)
    const qualifies = !cycle.tainted && cycle.otherReduced === 0n && !!known &&
      cycle.principal >= known.minPrincipal && durationSeconds >= MIN_REPAID_CYCLE_SECONDS
    closed.push({
      qualifies,
      closedAt: at,
      evidence: {
        reserve: cycle.reserve,
        reserveSymbol: known?.symbol ?? 'unknown',
        principal: cycle.principal,
        openedAt: pick(cycle.openedAt),
        closedAt: pick(at),
        durationSeconds,
      },
    })
  }

  for (const e of events) {
    if (e.kind === 'borrow') {
      let cycle = open.get(key(e.reserve))
      if (!cycle) {
        cycle = { reserve: e.reserve, openedAt: e, principal: 0n, holderRepaid: 0n, otherReduced: 0n, tainted: false }
        open.set(key(e.reserve), cycle)
      }
      cycle.principal += e.amount
      if (!isAddressEqual(e.initiator, holder)) cycle.tainted = true // credit delegation
    } else if (e.kind === 'repay') {
      const cycle = open.get(key(e.reserve))
      if (!cycle) continue // e.g. leftover interest after a principal-closed cycle
      if (isAddressEqual(e.repayer, holder)) cycle.holderRepaid += e.amount
      else { cycle.otherReduced += e.amount; cycle.tainted = true }
      if (cycle.holderRepaid + cycle.otherReduced >= cycle.principal) close(cycle, e)
    } else {
      // A liquidation is an account-level failure: it taints every open cycle.
      for (const cycle of open.values()) cycle.tainted = true
      const cycle = open.get(key(e.debtAsset))
      if (cycle) {
        cycle.otherReduced += e.debtToCover
        if (cycle.holderRepaid + cycle.otherReduced >= cycle.principal) close(cycle, e)
      }
    }
  }
  return closed // still-open cycles are not evidence
}

function knownReserve(address: Address): KnownReserve | undefined {
  return AAVE_V3_ETHEREUM_CORE_KNOWN_RESERVES.find(r => isAddressEqual(r.address, address))
}

const pick = (p: Point) => ({
  blockNumber: p.blockNumber, transactionHash: p.transactionHash, timestamp: new Date(p.timestamp),
})

// ------------------------------------------------------------ validation

function assertRequest(holder: Address, threshold: Date): void {
  if (!isAddress(holder)) throw new Error('holderAddress must be a valid EVM address')
  if (Number.isNaN(threshold.getTime())) throw new Error('thresholdDate must be a valid Date')
}

function validateHistory(history: LendingEventHistory, holder: Address): LendingHistoryUnverifiableReason | undefined {
  const c = history.coverage
  if (c.marketId !== AAVE_V3_ETHEREUM_CORE.marketId || c.chainId !== AAVE_V3_ETHEREUM_CORE.chainId ||
      !isAddress(c.pool) || !isAddressEqual(c.pool, AAVE_V3_ETHEREUM_CORE.pool)) {
    return 'coverage_market_mismatch'
  }
  if (!c.providerId.trim() || c.fromBlock < 0n || c.fromBlock > c.throughBlock ||
      Number.isNaN(c.fetchedAt.getTime()) || Number.isNaN(c.throughTimestamp.getTime())) {
    return 'invalid_coverage'
  }
  if (!isAddress(history.holder) || !isAddressEqual(history.holder, holder)) return 'event_not_for_holder'
  // Cycle state depends on everything before it: both positive AND negative
  // results require complete coverage from the pool's proven creation block.
  const created = c.poolCreation
  if (!c.complete || !created || created.blockNumber < AAVE_V3_ETHEREUM_CORE.historySearchFromBlock ||
      c.fromBlock > created.blockNumber || !/^0x[0-9a-fA-F]{64}$/.test(created.transactionHash)) {
    return 'incomplete_history'
  }

  const seen = new Set<string>()
  for (const e of history.events) {
    if (e.chainId !== c.chainId || !isAddress(e.pool) || !isAddressEqual(e.pool, c.pool)) return 'event_market_mismatch'
    if (e.blockNumber < c.fromBlock || e.blockNumber > c.throughBlock) return 'event_outside_coverage'
    if (!e.finalized) return 'event_not_finalized'
    if (!Number.isSafeInteger(e.logIndex) || e.logIndex < 0 || Number.isNaN(e.timestamp.getTime()) ||
        !/^0x[0-9a-fA-F]{64}$/.test(e.transactionHash)) return 'invalid_event'
    const id = e.transactionHash.toLowerCase() + ':' + e.logIndex
    if (seen.has(id)) return 'duplicate_event'
    seen.add(id)
    if (e.kind === 'borrow') {
      if (!isAddressEqual(e.onBehalfOf, holder)) return 'event_not_for_holder'
      if (e.amount <= 0n || !isAddress(e.reserve) || !isAddress(e.initiator)) return 'invalid_event'
    } else if (e.kind === 'repay') {
      if (!isAddressEqual(e.user, holder)) return 'event_not_for_holder'
      if (e.amount <= 0n || !isAddress(e.reserve) || !isAddress(e.repayer)) return 'invalid_event'
    } else if (e.kind === 'liquidation') {
      if (!isAddressEqual(e.user, holder)) return 'event_not_for_holder'
      if (e.debtToCover < 0n || !isAddress(e.debtAsset)) return 'invalid_event'
    } else {
      return 'invalid_event'
    }
  }
  // Block order must agree with time order.
  const sorted = sortEvents(history.events)
  for (let i = 1; i < sorted.length; i++) {
    if (sorted[i]!.timestamp.getTime() < sorted[i - 1]!.timestamp.getTime()) return 'invalid_event'
  }
  return undefined
}

function sortEvents(events: readonly NormalizedLendingEvent[]): NormalizedLendingEvent[] {
  return events.toSorted((a, b) =>
    a.blockNumber < b.blockNumber ? -1 : a.blockNumber > b.blockNumber ? 1 : a.logIndex - b.logIndex)
}

function compareEvidence(a: Point, b: Point): number {
  return a.blockNumber < b.blockNumber ? -1 : a.blockNumber > b.blockNumber ? 1 : a.logIndex - b.logIndex
}

