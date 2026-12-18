# ADR 0015 — LendingHistory and NoKnownLiquidation v0.1 on Aave V3 Ethereum Core

- Date: 2026-12-15
- Status: **Proposed — methodology + evaluator + RPC adapter on a draft branch, pending owner review.** Not wired into credential issuance yet. Not deployed.
- Builds on: ADR 0001 (primitives, not a score), ADR 0002 (Aave V3 Ethereum Core as the first lending adapter)
- Code: `src/lending-history/` (`aave-v3-ethereum-core.ts`, `evaluate.ts`, `rpc-provider.ts`, `types.ts`)
- Tests: `test/lending-history.test.ts`, `test/lending-history-rpc-provider.test.ts`

## A. Claims

**`lending-history/aave-v3-ethereum-core/0.1.0`** — *satisfied* means:

> On Aave V3 Ethereum Core, at or before the threshold date, the holder wallet closed at least one **qualifying repaid borrow cycle**.

A cycle is per debt reserve. It opens when the holder's principal goes from 0 to above 0, and closes when the holder's own repayments reach the cycle's principal. A cycle **qualifies** only if all of the following hold:

1. Every `Borrow` in it has `onBehalfOf = holder` **and** was initiated by the holder (`user = holder`). Credit-delegated borrows taint the cycle.
2. Every reduction came from a `Repay` with `user = holder` and `repayer = holder`. Repaying with aTokens counts as the holder's own funds. Any third-party repayment or liquidation taints the cycle.
3. The holder was **not liquidated** while the cycle was open, on any asset; a liquidation taints every open cycle.
4. The reserve is in the versioned known-reserve registry, and the principal is at least its minimum: 100 USDC/USDT/DAI/GHO, 0.05 WETH, 0.002 WBTC, in token units.
5. Duration from the opening `Borrow` to the closing `Repay` is **at least 7 days**.

Leftover interest repaid after closure is ignored. Still-open cycles are not evidence.

**`no-known-liquidation/aave-v3-ethereum-core/0.1.0`** — *satisfied* means:

> No `LiquidationCall` with `user = holder` exists in the complete covered range of Aave V3 Ethereum Core, from before the pool existed through the stated finalized block.

"Known" scopes the claim to this market and coverage. It says nothing about other protocols, chains, Aave V2/V4 or later blocks.

Neither claim is a credit score or a creditworthiness judgment. They are facts about one market. Protocols make their own decisions (ADR 0001, and the legal note in the handoff).

## B. Evidence and three-valued results

As with OnchainAge, results are `satisfied`, `not_satisfied` or `unverifiable`:

- **Both positive and negative results require complete coverage from before the pool existed.** A cycle's state depends on everything before it. An unseen earlier borrow, or an unseen liquidation, could change a "satisfied" into a false positive.
- `not_satisfied` additionally requires the coverage to reach the threshold date; otherwise the result is `unverifiable: coverage_before_threshold`.
- Events are rejected (`unverifiable`) if they are from another pool or chain, not finalized, outside coverage, duplicated, not about the holder, zero-amount, or out of time order.

## C. Known-contract registry (part of the methodology version)

- Pool proxy `0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2`. Source: Aave address book, also listed in the Aave DAO SEAL Safe Harbor ARFC.
- Event topics are the keccak of the IPool signatures from `aave-v3-origin`. A test recomputes them.
- **Scan start `15,500,000` (about 2022-09-09) is a conservative lower bound, not the deployment block.** The exact pool creation block was not verified from a primary source. The adapter therefore **proves** the bound at runtime: `eth_getCode(pool, 15,500,000)` must be empty, otherwise coverage is marked incomplete. Context: the DAO voted in October 2022 for a fresh V3 Ethereum deployment, and the activation proposal was created at block 16,461,807 and executed on 2023-01-27.
- Reserve minimums are round token amounts. v0.1 has no price oracle, so their USD value moves with prices. This is deliberate and documented.

## D. RPC adapter

`AaveV3EthereumCoreRpcProvider` uses plain JSON-RPC (`eth_getLogs`, `eth_getBlockByNumber`, `eth_getCode`). Any archive-capable Ethereum node works; there is no vendor lock-in.

- **Finality:** it scans only through the `finalized` head.
- **Queries:** two `eth_getLogs` filters per contiguous chunk, with the holder in the correct indexed slot: `Borrow.onBehalfOf` / `Repay.user` in topic 2, `LiquidationCall.user` in topic 3.
- **Range limits:** if a node rejects a range, the adapter splits it in half, down to a minimum span. It never skips a range.
- **Log validation:** every log must come from the pool address, lie inside the requested range, not be `removed`, decode strictly against the canonical ABI, and match the holder after decoding, without trusting the node's filter.
- **Errors:** persistent failure throws `eth_getLogs failed`, without the endpoint URL or key.

**Privacy note:** querying a third-party RPC for a holder address tells that RPC operator which address the issuer is evaluating. This is the same exposure as the Etherscan adapter, and it happens at issuance, not at verification. Production should use a self-hosted or contractually bound node.

## E. Evidence (tests)

- Evaluator, 11 tests:
  - satisfied, including the earliest-evidence rule and aTokens repayment;
  - 11 abuse cases that never qualify: same-day loop, 6.9 days, dust, unknown reserve, partial third-party repay, credit delegation, liquidation on another asset while open, closure by liquidation, never fully repaid, repaid after the threshold, repay without a borrow;
  - a clean cycle after a tainted one;
  - interleaved reserves and leftover interest;
  - incomplete coverage, late coverage start and coverage ending before the threshold;
  - 10 malformed-input cases;
  - NoKnownLiquidation.
- RPC adapter, 6 tests against a fake node with real ABI-encoded logs and real topic-filter semantics:
  - end to end into both evaluators;
  - every block queried exactly once, contiguously, with correct topic slots;
  - range splitting under a span cap;
  - pool code at the scan start leads to incomplete coverage;
  - errors are redacted;
  - a foreign-contract log, a removed log, an undecodable log and an out-of-range log are each refused, with the reason pinned.
- **Mutation check:** removing the minimum duration, the minimum principal, third-party taint, liquidation taint, the delegation check, the completeness requirement, the pre-deployment code check, or the removed-log check each makes at least one test fail.
- The tests also found and fixed a real adapter bug: a non-integer `BigInt` in the block-time bound made every call throw.
- Full suite: 231 tests in 21 files, typecheck clean.

## E2. Amendment 2026-12-17 (v0.1.1): start proof via logs; first mainnet runs

**Start proof changed.** The original `eth_getCode` proof needed archive state, and its scan start (15,500,000) lies before the Merge. Since partial history expiry (EIP-4444, July 2025), execution clients may drop pre-Merge bodies and receipts. Many nodes therefore cannot serve that range; Nethermind, for example, answers such `eth_getLogs` with an error. Now:

- The adapter locates the PoolAddressesProvider (`0x2f39…4E9e`) `ProxyCreated(bytes32 indexed id, address indexed proxyAddress, address indexed impl)` log whose `proxyAddress` is the pool. It searches only from the first post-Merge block, 15,537,394.
- The scan then starts at that **proven creation block**.
- No creation log → coverage incomplete and nothing scanned. More than one → error.
- The evaluator requires `coverage.poolCreation`, `fromBlock ≤ creation block`, and a creation block that is not before the Merge.
- Both methodology versions are bumped to 0.1.1. The claim definitions are unchanged.

**First mainnet runs (GitHub Actions, workflow `mainnet-smoke.yml`, 2026-12-17).**

- Discovery worked: real recent `LiquidationCall` and self-`Repay` subjects were found and decoded.
- Every keyless public endpoint refused the historical scan. The adapter failed closed, with redacted errors:

| Endpoint | Node's answer |
|---|---|
| PublicNode | HTTP 403: historical (archive) requests require a personal token |
| 1RPC | `eth_getLogs is limited to 0 - 50 blocks range` |
| dRPC (keyless free) | `ranges over 100 blocks are not supported on free plan` |

At 50–100 blocks per call, a scan of about 8M blocks would need hundreds of thousands of calls. **A keyed provider is required.** Per a December 2026 comparison of free plans, Infura's free plan has no `eth_getLogs` block cap (at most 10,000 results, 10 s query time) and archive data. Alchemy's free plan is limited to 10 blocks per query and is unsuitable. The workflow now reads `ETH_MAINNET_RPC_URL` (required) and `ETH_MAINNET_RPC_URL_2` (optional second, independent provider) from repository secrets. A single-source run is clearly labelled as not cross-verified.

**First successful mainnet run (2026-12-18, Infura free plan, single source, GitHub Actions run 50207645643).**

- **Pool creation proven from logs:** `ProxyCreated` for the pool at **block 16,291,127**, tx `0xf2089a3c2a24f512214691c5a51dd57d1a5545758486360f3a1e24547723525d`. This is after the Merge, as the design assumed. The evaluator accepted it as the start of complete coverage.
- **Subjects** were chosen from recent public logs: in the last 50,000 blocks there were 109 liquidations and 3,957 self-repays. Low-activity addresses were preferred.

| Subject | Events found in full history | LendingHistory (threshold = coverage end) | NoKnownLiquidation |
|---|---|---|---|
| `0x30A4…1416` (recently liquidated) | 2 borrow, 1 repay, 2 liquidation | not_satisfied (no qualifying repaid cycle) | not_satisfied; includes the liquidation used for discovery |
| `0x838A…FFC8` (recent self-repay) | 3 borrow, 1 repay | not_satisfied (no qualifying repaid cycle) | satisfied |

- Both results were decidable: coverage was complete and nothing came back `unverifiable`.
- No endpoint URL or key appears in the log.

**Operational findings from the runs:**

- **Infura's free plan rejects `eth_getLogs` ranges above 10,000 blocks** (`-32602 range … exceeds limit of 10000`), contrary to a third-party comparison. It also rate-limits heavily: 1,034 HTTP 429 retries in 6,324 calls.
- One run used a high-activity subject (likely a bot). It needed thousands of block-time lookups and exhausted a 2-hour budget.
- A full run for two quiet subjects took about **100 minutes**. That is acceptable for a test, but **not for issuance latency**. Production needs a paid node or our own indexer of the pool's events, with a second source.
- Rate limiting belongs in the transport (back-off on 429). If surfaced to the adapter, it is treated as a range error and split, which amplifies load.

**What this run does NOT show:**

- **Single source:** no independent cross-check yet. ADR 0002 requires two sources before production-like guarantees.
- **No `satisfied` LendingHistory observed on real data yet.** The positive path is covered by fixture tests only. Next: run for a known wallet with a clean ≥ 7-day self-repaid cycle.

## F. Not done

1. **Second independent source** (another keyed provider via `ETH_MAINNET_RPC_URL_2`, or an Aave subgraph or indexer comparison), and a real **positive** LendingHistory case.
2. **Not wired into credentials.** Credential types, SD-JWT VC disclosures and the issuance service for these claims are a follow-up.
3. **Smart accounts and positions managed via contracts** (DeFi Saver, Instadapp, Safe modules) are under-counted when the repayer or initiator differs. This is a conservative false negative.
4. **Aave V3.2+ changes:** stable rate is gone, Umbrella and deficit handling are new. Any new Pool event that changes debt without `Repay` or `LiquidationCall` must be reviewed. v0.1 treats only the three events above as debt changes for the holder's cycles.
5. **USD-denominated minimums** need a price source with its own coverage and manipulation analysis.
6. **Sybil limits:** a well-funded actor can still create qualifying cycles across many wallets. The 7-day and minimum-principal rules raise the cost but do not prevent it. Combine with other signals.
