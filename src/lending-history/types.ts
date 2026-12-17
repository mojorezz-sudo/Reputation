import type { Address, Hex } from 'viem'

type EventBase = Readonly<{
  chainId: number
  pool: Address
  blockNumber: bigint
  logIndex: number
  transactionHash: Hex
  timestamp: Date
  finalized: boolean
}>

/** Pool `Borrow`: debt is minted to `onBehalfOf`; `initiator` is the caller (`user` in the ABI). */
export type NormalizedBorrowEvent = EventBase & Readonly<{
  kind: 'borrow'
  reserve: Address
  initiator: Address
  onBehalfOf: Address
  amount: bigint
}>

/** Pool `Repay`: debt of `user` reduced by `amount`, paid by `repayer`. */
export type NormalizedRepayEvent = EventBase & Readonly<{
  kind: 'repay'
  reserve: Address
  user: Address
  repayer: Address
  amount: bigint
  useATokens: boolean
}>

/** Pool `LiquidationCall` against `user`. */
export type NormalizedLiquidationEvent = EventBase & Readonly<{
  kind: 'liquidation'
  collateralAsset: Address
  debtAsset: Address
  user: Address
  debtToCover: bigint
  liquidator: Address
}>

export type NormalizedLendingEvent =
  | NormalizedBorrowEvent
  | NormalizedRepayEvent
  | NormalizedLiquidationEvent

export type LendingHistoryCoverage = Readonly<{
  providerId: string
  marketId: string
  chainId: number
  pool: Address
  fromBlock: bigint
  throughBlock: bigint
  /** Timestamp of `throughBlock`, needed to decide "nothing before the threshold". */
  throughTimestamp: Date
  fetchedAt: Date
  /**
   * The adapter asserts it returned EVERY holder-relevant Borrow, Repay and
   * LiquidationCall log of the pool in [fromBlock, throughBlock], and that the
   * pool had no code at fromBlock (so nothing happened before coverage).
   */
  complete: boolean
}>

export type LendingEventHistory = Readonly<{
  holder: Address
  coverage: LendingHistoryCoverage
  events: readonly NormalizedLendingEvent[]
}>
