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

## F. Not done

1. **No run against real mainnet data yet.** The workspace cannot reach an Ethereum node. Next step: run the adapter against an archive node for a few known wallets and compare with Etherscan or an Aave subgraph as a second source (ADR 0002 requires two sources before production-like guarantees).
2. **Not wired into credentials.** Credential types, SD-JWT VC disclosures and the issuance service for these claims are a follow-up.
3. **Smart accounts and positions managed via contracts** (DeFi Saver, Instadapp, Safe modules) are under-counted when the repayer or initiator differs. This is a conservative false negative.
4. **Aave V3.2+ changes:** stable rate is gone, Umbrella and deficit handling are new. Any new Pool event that changes debt without `Repay` or `LiquidationCall` must be reviewed. v0.1 treats only the three events above as debt changes for the holder's cycles.
5. **USD-denominated minimums** need a price source with its own coverage and manipulation analysis.
6. **Sybil limits:** a well-funded actor can still create qualifying cycles across many wallets. The 7-day and minimum-principal rules raise the cost but do not prevent it. Combine with other signals.
