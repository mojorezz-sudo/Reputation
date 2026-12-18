import {
  encodeAbiParameters,
  encodeEventTopics,
  getAddress,
  keccak256,
  toBytes,
  type Address,
  type Hex,
} from 'viem'
import { describe, expect, test } from 'vitest'

import {
  AAVE_V3_ETHEREUM_CORE,
  AAVE_V3_EVENT_TOPICS,
  AAVE_V3_POOL_EVENTS_ABI,
  AaveV3EthereumCoreRpcProvider,
  evaluateLendingHistory,
  evaluateNoKnownLiquidation,
  type LendingJsonRpcRequest,
} from '../src/lending-history/index.js'

const HOLDER = getAddress('0x00000000000000000000000000000000000000a1')
const OTHER = getAddress('0x00000000000000000000000000000000000000b2')
const USDC = getAddress('0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48')
const WETH = getAddress('0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2')
const POOL = AAVE_V3_ETHEREUM_CORE.pool
const SEARCH_FROM = AAVE_V3_ETHEREUM_CORE.historySearchFromBlock
const START = 16_300_000n // pool proxy creation block in this fixture
const HEAD = START + 1_000_000n
const GENESIS_TS = 1_600_000_000
const ts = (block: bigint) => GENESIS_TS + Number(block - SEARCH_FROM) * 12
const hex = (n: bigint | number) => `0x${n.toString(16)}` as Hex

type Log = { block: bigint; logIndex: number; topics: Hex[]; data: Hex; address?: Address; removed?: boolean }
let n = 0
const PROVIDER = AAVE_V3_ETHEREUM_CORE.poolAddressesProvider
const padTopic = (a: Address) => ('0x' + '0'.repeat(24) + a.slice(2).toLowerCase()) as Hex
function proxyCreatedLog(block = START, proxy: Address = POOL): Log {
  return {
    block, logIndex: n++, address: PROVIDER, data: '0x',
    topics: [AAVE_V3_EVENT_TOPICS.ProxyCreated, ('0x504f4f4c' + '0'.repeat(56)) as Hex, padTopic(proxy), padTopic(OTHER)],
  }
}
function borrowLog(block: bigint, amount: bigint, onBehalfOf = HOLDER, initiator = HOLDER): Log {
  return {
    block, logIndex: n++,
    topics: encodeEventTopics({ abi: AAVE_V3_POOL_EVENTS_ABI, eventName: 'Borrow', args: { reserve: USDC, onBehalfOf, referralCode: 0 } }) as Hex[],
    data: encodeAbiParameters([{ type: 'address' }, { type: 'uint256' }, { type: 'uint8' }, { type: 'uint256' }], [initiator, amount, 2, 10n ** 25n]),
  }
}
function repayLog(block: bigint, amount: bigint, repayer = HOLDER): Log {
  return {
    block, logIndex: n++,
    topics: encodeEventTopics({ abi: AAVE_V3_POOL_EVENTS_ABI, eventName: 'Repay', args: { reserve: USDC, user: HOLDER, repayer } }) as Hex[],
    data: encodeAbiParameters([{ type: 'uint256' }, { type: 'bool' }], [amount, false]),
  }
}
function liquidationLog(block: bigint): Log {
  return {
    block, logIndex: n++,
    topics: encodeEventTopics({ abi: AAVE_V3_POOL_EVENTS_ABI, eventName: 'LiquidationCall', args: { collateralAsset: WETH, debtAsset: USDC, user: HOLDER } }) as Hex[],
    data: encodeAbiParameters([{ type: 'uint256' }, { type: 'uint256' }, { type: 'address' }, { type: 'bool' }], [5n, 7n, OTHER, false]),
  }
}

/** Minimal JSON-RPC node that applies real eth_getLogs topic-filter semantics. */
function fakeNode(chainLogs: Log[], opts: { creation?: Log[]; maxSpan?: bigint; fail?: (r: LendingJsonRpcRequest) => boolean } = {}) {
  const logs = [...(opts.creation ?? [proxyCreatedLog()]), ...chainLogs]
  const calls: LendingJsonRpcRequest[] = []
  const matches = (filter: readonly (Hex | readonly Hex[] | null)[], topics: Hex[]) =>
    filter.every((f, i) => f === null || (Array.isArray(f) ? f.map(x => x.toLowerCase()) : [String(f).toLowerCase()]).includes(topics[i]?.toLowerCase() ?? ''))
  return {
    calls,
    client: {
      async request(r: LendingJsonRpcRequest): Promise<unknown> {
        calls.push(r)
        if (opts.fail?.(r)) throw new Error('rpc https://secret.example/key=abc failed')
        if (r.method === 'eth_getBlockByNumber') {
          const number = r.params[0] === 'finalized' ? HEAD : BigInt(r.params[0])
          return { number: hex(number), timestamp: hex(ts(number)) }
        }
        const f = r.params[0]
        const from = BigInt(f.fromBlock), to = BigInt(f.toBlock)
        if (opts.maxSpan && to - from + 1n > opts.maxSpan) throw new Error('query returned more than 10000 results')
        return logs
          .filter(l => (l.address ?? POOL) === f.address && l.block >= from && l.block <= to && matches(f.topics, l.topics))
          .map(l => ({
            address: (l.address ?? POOL).toLowerCase(), topics: l.topics, data: l.data,
            blockNumber: hex(l.block), logIndex: hex(l.logIndex),
            transactionHash: keccak256(toBytes('tx' + l.logIndex)), removed: l.removed ?? false,
          }))
      },
    },
  }
}

const provider = (node: ReturnType<typeof fakeNode>, chunkSize = 100_000n) =>
  new AaveV3EthereumCoreRpcProvider({ client: node.client, chunkSize, minChunkSize: 1_000n, clock: () => 0 })

describe('Aave V3 Ethereum Core RPC adapter', () => {
  test('end to end: holder logs decoded, others filtered, coverage proven, evaluators agree', async () => {
    const opened = START + 10_000n
    const node = fakeNode([
      borrowLog(opened, 1_000_000_000n),
      repayLog(opened + 7_200n * 30n, 1_000_000_000n),           // ~30 days later
      borrowLog(opened + 5n, 5_000_000_000n, OTHER, OTHER),      // other account: never returned
    ])
    const h = await provider(node).getHolderEvents({ holder: HOLDER })
    expect(h.events.map(e => e.kind)).toEqual(['borrow', 'repay'])
    expect(h.coverage).toMatchObject({ complete: true, fromBlock: START, throughBlock: HEAD, pool: POOL, poolCreation: { blockNumber: START } })
    expect(h.coverage.throughTimestamp.getTime()).toBe(ts(HEAD) * 1000)

    const lh = evaluateLendingHistory({ holderAddress: HOLDER, thresholdDate: new Date(ts(HEAD) * 1000), history: h })
    expect(lh.status).toBe('satisfied')
    expect(evaluateNoKnownLiquidation({ holderAddress: HOLDER, history: h }).status).toBe('satisfied')
  })

  test('queries every block exactly once, contiguous, with the holder in the right topic slot', async () => {
    const node = fakeNode([])
    await provider(node, 300_001n).getHolderEvents({ holder: HOLDER })
    const logCalls = node.calls.filter(c => c.method === 'eth_getLogs' && c.params[0].address === POOL) as Extract<LendingJsonRpcRequest, { method: 'eth_getLogs' }>[]
    const holderTopic = ('0x' + '0'.repeat(24) + HOLDER.slice(2)).toLowerCase()
    const borrowRepay = logCalls.filter(c => c.params[0].topics.length === 3)
    const liq = logCalls.filter(c => c.params[0].topics.length === 4)
    for (const set of [borrowRepay, liq]) {
      let next = START
      for (const c of set) {
        expect(BigInt(c.params[0].fromBlock)).toBe(next)
        next = BigInt(c.params[0].toBlock) + 1n
      }
      expect(next).toBe(HEAD + 1n)
    }
    expect(borrowRepay[0]!.params[0].topics[2]).toBe(holderTopic)
    expect(liq[0]!.params[0].topics[3]).toBe(holderTopic)
    expect(logCalls.every(c => c.params[0].address === POOL)).toBe(true)
  })

  test('a node that caps result spans is handled by splitting, never by skipping', async () => {
    const node = fakeNode([liquidationLog(START + 777_777n)], { maxSpan: 40_000n })
    const h = await provider(node, 250_000n).getHolderEvents({ holder: HOLDER })
    expect(h.events).toHaveLength(1)
    expect(evaluateNoKnownLiquidation({ holderAddress: HOLDER, history: h }).status).toBe('not_satisfied')
  })

  test('no ProxyCreated log for the pool -> nothing scanned, incomplete; a log for another proxy is ignored', async () => {
    const node = fakeNode([liquidationLog(START + 10n)], { creation: [proxyCreatedLog(START, OTHER)] })
    const h = await provider(node).getHolderEvents({ holder: HOLDER })
    expect(h.coverage).toMatchObject({ complete: false })
    expect(h.events).toEqual([])
    expect(evaluateNoKnownLiquidation({ holderAddress: HOLDER, history: h }))
      .toMatchObject({ status: 'unverifiable', reason: 'incomplete_history' })
    const poolCalls = node.calls.filter(c => c.method === 'eth_getLogs' && c.params[0].address === POOL)
    expect(poolCalls).toHaveLength(0)
  })

  test('the creation proof is searched once per provider and reused for later holders', async () => {
    const node = fakeNode([])
    const p = provider(node)
    await p.getHolderEvents({ holder: HOLDER })
    await p.getHolderEvents({ holder: OTHER })
    const searches = node.calls.filter(c => c.method === 'eth_getLogs' && c.params[0].address === AAVE_V3_ETHEREUM_CORE.poolAddressesProvider)
    expect(new Set(searches.map(c => (c as Extract<LendingJsonRpcRequest, { method: 'eth_getLogs' }>).params[0].fromBlock)).size).toBe(searches.length)
  })

  test('the pool proxy created twice is refused; the search never touches pre-Merge blocks', async () => {
    const twice = fakeNode([], { creation: [proxyCreatedLog(START), proxyCreatedLog(START + 9n)] })
    await expect(provider(twice).getHolderEvents({ holder: HOLDER })).rejects.toThrow('more than once')
    const node = fakeNode([])
    await provider(node).getHolderEvents({ holder: HOLDER })
    const lowest = node.calls.filter(c => c.method === 'eth_getLogs')
      .map(c => BigInt((c as Extract<LendingJsonRpcRequest, { method: 'eth_getLogs' }>).params[0].fromBlock))
      .reduce((a, b) => (a < b ? a : b))
    expect(lowest).toBe(15_537_394n)
  })

  test('persistent RPC failure throws without leaking the endpoint', async () => {
    const node = fakeNode([], { fail: r => r.method === 'eth_getLogs' })
    const err = await provider(node).getHolderEvents({ holder: HOLDER }).then(() => new Error('no error'), (e: unknown) => e as Error)
    expect(err).toBeInstanceOf(Error)
    expect(err.message).toBe('eth_getLogs failed')
    expect(err.message).not.toContain('secret')
  })

  test('hostile node responses are rejected', async () => {
    const base = borrowLog(START + 5n, 1n)
    const cases: Array<[string, Log]> = [
      ['log from another contract', { ...base, address: OTHER }],
      ['removed log', { ...base, removed: true }],
      ['undecodable data', { ...base, data: '0x01' }],
    ]
    for (const [name, log] of cases) {
      // The fake filter matches on address, so serve the foreign log regardless of filter.
      const node = fakeNode([])
      const inner = node.client.request
      node.client.request = async (r: LendingJsonRpcRequest) => {
        if (r.method === 'eth_getLogs' && r.params[0].address === POOL && BigInt(r.params[0].fromBlock) === START && r.params[0].topics.length === 3) {
          return [{
            address: (log.address ?? POOL), topics: log.topics, data: log.data, blockNumber: hex(log.block),
            logIndex: '0x0', transactionHash: keccak256(toBytes(name)), removed: log.removed ?? false,
          }]
        }
        return inner(r)
      }
      await expect(provider(node).getHolderEvents({ holder: HOLDER }), name).rejects.toThrow({ "log from another contract": "Malformed log", "removed log": "Removed", "undecodable data": "does not decode" }[name]!)
    }
    // A log outside the requested block range is refused too.
    const node = fakeNode([])
    const inner = node.client.request
    node.client.request = async (r: LendingJsonRpcRequest) => r.method === 'eth_getLogs' && r.params[0].address === POOL && BigInt(r.params[0].fromBlock) === START
      ? [{ address: POOL, topics: base.topics, data: base.data, blockNumber: hex(HEAD + 10n), logIndex: '0x0', transactionHash: keccak256(toBytes('x')) }]
      : inner(r)
    await expect(provider(node).getHolderEvents({ holder: HOLDER })).rejects.toThrow('outside')
  })
})
