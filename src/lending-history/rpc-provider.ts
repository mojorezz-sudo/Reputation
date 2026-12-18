/**
 * Aave V3 Ethereum Core holder-event adapter over plain Ethereum JSON-RPC
 * (`eth_getLogs`, `eth_getBlockByNumber`). Vendor-neutral: any node that
 * serves post-Merge receipts works; archive state is not required. Proves its own coverage claim:
 *  - the scan starts at the pool's PROVEN creation block: the
 *    PoolAddressesProvider's ProxyCreated log for this pool (a log query, so
 *    no archive state is needed and no pre-Merge history is touched);
 *  - every block from the scan start through the finalized head is queried,
 *    in contiguous chunks, with the holder in the correct indexed topic;
 *  - every returned log is from the pool, inside its chunk, not removed, and
 *    decodes strictly against the canonical ABI.
 * Any failure throws; the caller maps that to 'unverifiable'.
 */
import {
  decodeEventLog,
  getAddress,
  isAddress,
  isAddressEqual,
  pad,
  type Address,
  type Hex,
} from 'viem'

import {
  AAVE_V3_ETHEREUM_CORE,
  AAVE_V3_EVENT_TOPICS,
  AAVE_V3_POOL_EVENTS_ABI,
} from './aave-v3-ethereum-core.js'
import type { LendingEventHistory, NormalizedLendingEvent } from './types.js'

export type LendingJsonRpcRequest =
  | Readonly<{ method: 'eth_getLogs'; params: readonly [Readonly<{
      address: Address; fromBlock: Hex; toBlock: Hex; topics: readonly (Hex | readonly Hex[] | null)[]
    }>] }>
  | Readonly<{ method: 'eth_getBlockByNumber'; params: readonly [Hex | 'finalized', false] }>

export interface LendingJsonRpcClient {
  request(input: LendingJsonRpcRequest): Promise<unknown>
}

export type AaveV3RpcProviderOptions = Readonly<{
  client: LendingJsonRpcClient
  providerId?: string
  /** Initial block span per eth_getLogs call. Default 50,000. */
  chunkSize?: bigint
  /** On an RPC error, a range is halved down to this span before giving up. */
  minChunkSize?: bigint
  clock?: () => number
}>

export class LendingHistoryProviderError extends Error {}

const hex = (n: bigint): Hex => `0x${n.toString(16)}`

export class AaveV3EthereumCoreRpcProvider {
  readonly id: string
  readonly #client: LendingJsonRpcClient
  readonly #chunk: bigint
  readonly #minChunk: bigint
  readonly #clock: () => number
  /** The pool's creation is immutable: once proven, reuse it for every holder. */
  #creation: { blockNumber: bigint; transactionHash: Hex; logIndex: number } | undefined

  constructor(options: AaveV3RpcProviderOptions) {
    const chunk = options.chunkSize ?? 50_000n
    const minChunk = options.minChunkSize ?? 500n
    if (chunk < 1n || minChunk < 1n || minChunk > chunk) throw new Error('Invalid chunk sizes')
    this.id = options.providerId ?? 'ethereum-json-rpc'
    this.#client = options.client
    this.#chunk = chunk
    this.#minChunk = minChunk
    this.#clock = options.clock ?? (() => Date.now())
  }

  async getHolderEvents(input: Readonly<{ holder: Address }>): Promise<LendingEventHistory> {
    if (!isAddress(input.holder)) throw new Error('holder must be a valid EVM address')
    const holder = getAddress(input.holder)
    const fetchedAt = new Date(this.#clock())
    const pool = AAVE_V3_ETHEREUM_CORE.pool
    const head = await this.#block('finalized')
    const creation = this.#creation ?? await this.findPoolCreation(head.number)
    if (creation) this.#creation = creation
    if (!creation) {
      // Without a proven start, no result can be trusted: report incomplete, scan nothing.
      return {
        holder,
        coverage: {
          providerId: this.id, marketId: AAVE_V3_ETHEREUM_CORE.marketId, chainId: AAVE_V3_ETHEREUM_CORE.chainId,
          pool, fromBlock: AAVE_V3_ETHEREUM_CORE.historySearchFromBlock, throughBlock: head.number,
          throughTimestamp: head.timestamp, fetchedAt, complete: false,
        },
        events: [],
      }
    }
    const fromBlock = creation.blockNumber

    const holderTopic = pad(holder, { size: 32 }).toLowerCase() as Hex
    const raw: RawLog[] = []
    for (let start = fromBlock; start <= head.number; start += this.#chunk) {
      const end = min(start + this.#chunk - 1n, head.number)
      // Borrow.onBehalfOf and Repay.user are both topic[2]; LiquidationCall.user is topic[3].
      raw.push(...await this.#logs(pool, start, end, [[AAVE_V3_EVENT_TOPICS.Borrow, AAVE_V3_EVENT_TOPICS.Repay], null, holderTopic]))
      raw.push(...await this.#logs(pool, start, end, [AAVE_V3_EVENT_TOPICS.LiquidationCall, null, null, holderTopic]))
    }

    const timestamps = new Map<bigint, Date>([[head.number, head.timestamp]])
    const events: NormalizedLendingEvent[] = []
    for (const log of raw) {
      let ts = timestamps.get(log.blockNumber)
      if (!ts) {
        const b = await this.#block(hex(log.blockNumber))
        if (b.number !== log.blockNumber) throw new LendingHistoryProviderError('Block number mismatch')
        ts = b.timestamp
        timestamps.set(log.blockNumber, ts)
      }
      events.push(normalize(log, ts, holder))
    }

    return {
      holder,
      coverage: {
        providerId: this.id,
        marketId: AAVE_V3_ETHEREUM_CORE.marketId,
        chainId: AAVE_V3_ETHEREUM_CORE.chainId,
        pool,
        fromBlock,
        throughBlock: head.number,
        throughTimestamp: head.timestamp,
        fetchedAt,
        poolCreation: creation,
        complete: true,
      },
      events,
    }
  }

  /**
   * Locate the PoolAddressesProvider's ProxyCreated log whose proxyAddress is
   * the pool. Exactly one is expected; none => undefined; several => error.
   */
  async findPoolCreation(headNumber: bigint): Promise<{ blockNumber: bigint; transactionHash: Hex; logIndex: number } | undefined> {
    const provider = AAVE_V3_ETHEREUM_CORE.poolAddressesProvider
    const poolTopic = pad(AAVE_V3_ETHEREUM_CORE.pool, { size: 32 }).toLowerCase() as Hex
    const found: RawLog[] = []
    for (let start = AAVE_V3_ETHEREUM_CORE.historySearchFromBlock; start <= headNumber; start += this.#chunk) {
      const end = min(start + this.#chunk - 1n, headNumber)
      found.push(...await this.#logs(provider, start, end, [AAVE_V3_EVENT_TOPICS.ProxyCreated, null, poolTopic]))
    }
    if (found.length > 1) throw new LendingHistoryProviderError('Pool proxy created more than once')
    const log = found[0]
    if (!log) return undefined
    if (log.topics[0]?.toLowerCase() !== AAVE_V3_EVENT_TOPICS.ProxyCreated || log.topics[2]?.toLowerCase() !== poolTopic) {
      throw new LendingHistoryProviderError('Malformed ProxyCreated log')
    }
    return { blockNumber: log.blockNumber, transactionHash: log.transactionHash, logIndex: log.logIndex }
  }

  async #logs(address: Address, from: bigint, to: bigint, topics: readonly (Hex | readonly Hex[] | null)[], depth = 0): Promise<RawLog[]> {
    let result: unknown
    try {
      result = await this.#client.request({
        method: 'eth_getLogs',
        params: [{ address, fromBlock: hex(from), toBlock: hex(to), topics }],
      })
    } catch {
      // Providers cap result sizes/spans: split the range, never skip it.
      const span = to - from + 1n
      if (span <= this.#minChunk || depth >= 16) {
        throw new LendingHistoryProviderError('eth_getLogs failed') // no URL/key in the message
      }
      const mid = from + span / 2n - 1n
      return [...await this.#logs(address, from, mid, topics, depth + 1), ...await this.#logs(address, mid + 1n, to, topics, depth + 1)]
    }
    if (!Array.isArray(result)) throw new LendingHistoryProviderError('Invalid eth_getLogs response')
    return result.map(item => parseLog(item, address, from, to))
  }

  async #block(tag: Hex | 'finalized'): Promise<{ number: bigint; timestamp: Date }> {
    const b = await this.#client.request({ method: 'eth_getBlockByNumber', params: [tag, false] })
    if (!record(b) || typeof b.number !== 'string' || typeof b.timestamp !== 'string' ||
        !quantity(b.number) || !quantity(b.timestamp)) {
      throw new LendingHistoryProviderError('Invalid block response')
    }
    const seconds = BigInt(b.timestamp)
    if (seconds > BigInt(Math.floor(Number.MAX_SAFE_INTEGER / 1000))) throw new LendingHistoryProviderError('Invalid block time')
    return { number: BigInt(b.number), timestamp: new Date(Number(seconds) * 1000) }
  }
}

type RawLog = Readonly<{
  address: Address; topics: readonly Hex[]; data: Hex
  blockNumber: bigint; logIndex: number; transactionHash: Hex
}>

function parseLog(item: unknown, expected: Address, from: bigint, to: bigint): RawLog {
  if (!record(item)) throw new LendingHistoryProviderError('Invalid log')
  const { address, topics, data, blockNumber, logIndex, transactionHash, removed } = item
  if (removed === true) throw new LendingHistoryProviderError('Removed (reorged) log in finalized range')
  if (typeof address !== 'string' || !isAddress(address) || !isAddressEqual(address, expected) ||
      !Array.isArray(topics) || !topics.every(t => typeof t === 'string' && /^0x[0-9a-fA-F]{64}$/.test(t)) ||
      typeof data !== 'string' || !/^0x([0-9a-fA-F]{2})*$/.test(data) ||
      typeof blockNumber !== 'string' || !quantity(blockNumber) ||
      typeof logIndex !== 'string' || !quantity(logIndex) ||
      typeof transactionHash !== 'string' || !/^0x[0-9a-fA-F]{64}$/.test(transactionHash)) {
    throw new LendingHistoryProviderError('Malformed log')
  }
  const block = BigInt(blockNumber)
  if (block < from || block > to) throw new LendingHistoryProviderError('Log outside requested range')
  return {
    address: getAddress(address), topics: topics as Hex[], data: data as Hex,
    blockNumber: block, logIndex: Number(BigInt(logIndex)), transactionHash: transactionHash as Hex,
  }
}

function normalize(log: RawLog, timestamp: Date, holder: Address): NormalizedLendingEvent {
  let decoded
  try {
    decoded = decodeEventLog({
      abi: AAVE_V3_POOL_EVENTS_ABI,
      topics: log.topics as [Hex, ...Hex[]],
      data: log.data,
      strict: true,
    })
  } catch {
    throw new LendingHistoryProviderError('Log does not decode as an Aave V3 Pool event')
  }
  const base = {
    chainId: AAVE_V3_ETHEREUM_CORE.chainId, pool: log.address, blockNumber: log.blockNumber,
    logIndex: log.logIndex, transactionHash: log.transactionHash, timestamp, finalized: true,
  }
  // The node filtered by topic; check it anyway rather than trusting it.
  if (decoded.eventName === 'Borrow') {
    const a = decoded.args
    if (!isAddressEqual(a.onBehalfOf, holder)) throw new LendingHistoryProviderError('Log not for holder')
    return { ...base, kind: 'borrow', reserve: a.reserve, initiator: a.user, onBehalfOf: a.onBehalfOf, amount: a.amount }
  }
  if (decoded.eventName === 'Repay') {
    const a = decoded.args
    if (!isAddressEqual(a.user, holder)) throw new LendingHistoryProviderError('Log not for holder')
    return { ...base, kind: 'repay', reserve: a.reserve, user: a.user, repayer: a.repayer, amount: a.amount, useATokens: a.useATokens }
  }
  const a = decoded.args
  if (!isAddressEqual(a.user, holder)) throw new LendingHistoryProviderError('Log not for holder')
  return {
    ...base, kind: 'liquidation', collateralAsset: a.collateralAsset, debtAsset: a.debtAsset,
    user: a.user, debtToCover: a.debtToCover, liquidator: a.liquidator,
  }
}

const min = (a: bigint, b: bigint) => (a < b ? a : b)
const quantity = (v: string) => /^0x[0-9a-fA-F]+$/.test(v)
function record(v: unknown): v is Record<string, unknown> {
  return typeof v === 'object' && v !== null && !Array.isArray(v)
}
