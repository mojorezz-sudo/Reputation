/**
 * Known-contract registry for the Aave V3 Ethereum Core market (ADR 0015).
 * Every value here is part of the methodology version: changing one is a
 * methodology change and must bump the version string.
 */
import { getAddress, type Address, type Hex } from 'viem'

export const AAVE_V3_ETHEREUM_CORE = Object.freeze({
  marketId: 'aave-v3-ethereum-core',
  chainId: 1,
  /** Pool proxy (Aave address book; Aave DAO SEAL Safe Harbor listing). */
  pool: getAddress('0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2'),
  /** Creates the Pool proxy and emits ProxyCreated(id, proxyAddress, impl). */
  poolAddressesProvider: getAddress('0x2f39d218133AFaB8F2B819B1066c7E434Ad94E9e'),
  /**
   * Lower bound for locating the pool's ProxyCreated log: the first post-Merge
   * block. Since partial history expiry (EIP-4444, July 2025) many nodes no
   * longer serve pre-Merge receipts, so nothing may depend on them. The DAO
   * chose a fresh V3 Ethereum deployment in October 2022, after the Merge.
   * The scan then starts at the PROVEN creation block, not at a guess.
   */
  historySearchFromBlock: 15_537_394n,
})

/** keccak256 of the canonical event signatures from aave-v3-origin IPool.sol. */
export const AAVE_V3_EVENT_TOPICS = Object.freeze({
  Borrow: '0xb3d084820fb1a9decffb176436bd02558d15fac9b0ddfed8c465bc7359d7dce0' as Hex,
  Repay: '0xa534c8dbe71f871f9f3530e97a74601fea17b426cae02e1c5aee42c96c784051' as Hex,
  LiquidationCall: '0xe413a321e8681d831f4dbccbca790d2952b56f977908e45be37335533e005286' as Hex,
  /** PoolAddressesProvider: ProxyCreated(bytes32 indexed id, address indexed proxyAddress, address indexed implementationAddress) */
  ProxyCreated: '0x4a465a9bd819d9662563c1e11ae958f8109e437e7f4bf1c6ef0b9a7b3f35d478' as Hex,
})

export const AAVE_V3_POOL_EVENTS_ABI = [
  {
    type: 'event', name: 'Borrow', anonymous: false,
    inputs: [
      { name: 'reserve', type: 'address', indexed: true },
      { name: 'user', type: 'address', indexed: false },
      { name: 'onBehalfOf', type: 'address', indexed: true },
      { name: 'amount', type: 'uint256', indexed: false },
      { name: 'interestRateMode', type: 'uint8', indexed: false },
      { name: 'borrowRate', type: 'uint256', indexed: false },
      { name: 'referralCode', type: 'uint16', indexed: true },
    ],
  },
  {
    type: 'event', name: 'Repay', anonymous: false,
    inputs: [
      { name: 'reserve', type: 'address', indexed: true },
      { name: 'user', type: 'address', indexed: true },
      { name: 'repayer', type: 'address', indexed: true },
      { name: 'amount', type: 'uint256', indexed: false },
      { name: 'useATokens', type: 'bool', indexed: false },
    ],
  },
  {
    type: 'event', name: 'LiquidationCall', anonymous: false,
    inputs: [
      { name: 'collateralAsset', type: 'address', indexed: true },
      { name: 'debtAsset', type: 'address', indexed: true },
      { name: 'user', type: 'address', indexed: true },
      { name: 'debtToCover', type: 'uint256', indexed: false },
      { name: 'liquidatedCollateralAmount', type: 'uint256', indexed: false },
      { name: 'liquidator', type: 'address', indexed: false },
      { name: 'receiveAToken', type: 'bool', indexed: false },
    ],
  },
] as const

export type KnownReserve = Readonly<{
  symbol: string
  address: Address
  decimals: number
  /** Minimum principal borrowed in one cycle, in the token's smallest unit. */
  minPrincipal: bigint
}>

const reserve = (symbol: string, address: string, decimals: number, whole: string): KnownReserve => {
  const [i, f = ''] = whole.split('.')
  const units = BigInt(i! + f.padEnd(decimals, '0').slice(0, decimals))
  return Object.freeze({ symbol, address: getAddress(address), decimals, minPrincipal: units })
}

/**
 * Debt reserves that can produce a qualifying cycle in v0.1, with token-unit
 * minimums (no price oracle in v0.1: values are deliberately round and
 * documented as approximate). Borrows of any other reserve never qualify.
 */
export const AAVE_V3_ETHEREUM_CORE_KNOWN_RESERVES: readonly KnownReserve[] = Object.freeze([
  reserve('USDC', '0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48', 6, '100'),
  reserve('USDT', '0xdAC17F958D2ee523a2206206994597C13D831ec7', 6, '100'),
  reserve('DAI', '0x6B175474E89094C44Da98b954EedeAC495271d0F', 18, '100'),
  reserve('GHO', '0x40D16FC0246aD3160Ccc09B8D0D3A2cD28aE6C2f', 18, '100'),
  reserve('WETH', '0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2', 18, '0.05'),
  reserve('WBTC', '0x2260FAC5E5542a773Aa44fBCfeDf7C193bc2C599', 8, '0.002'),
])
