# ADR 0016 — LendingRecord SD-JWT VC

- Date: 2026-12-18
- Status: **Proposed — implemented on a draft branch, pending owner review.** Not deployed.
- Builds on: ADR 0015 (LendingHistory / NoKnownLiquidation v0.1.1), ADR 0011 (SD-JWT VC), ADR 0014 (Token Status List)
- Code: `src/credentials/lending-record-sd-jwt.ts`
- Tests: `test/lending-record-sd-jwt.test.ts`

## A. Decision

A new holder-bound SD-JWT VC, **LendingRecord** (`vct https://reputation.example/vct/lending-record-v0.1`), carries the ADR 0015 facts. Each fact is separately disclosable:

| Disclosure name | Value | Meaning |
|---|---|---|
| `repaidBorrow` | `{ before, methodologyVersion }` | LendingHistory was satisfied at `before` |
| `noKnownLiquidation` | `{ through, methodologyVersion }` | NoKnownLiquidation was satisfied through the coverage end `through` |

1. **Issued directly**, not derived from a VC 2.0 credential. `LendingRecordCredentialIssuer.issue()`:
   - accepts only a server-side successful wallet-ownership verification that is at most 10 minutes old (as for OnchainAge) and made on chain 1;
   - normalizes the holder's public P-256 key and refuses any private key material;
   - runs the evaluators itself. Callers cannot supply results.
2. **Only `satisfied` facts are included.** `not_satisfied` and `unverifiable` facts are left out. If none is satisfied, nothing is issued. A data-source failure propagates as an error and is never turned into a negative fact.
3. **Nothing about the wallet is signed.** The token holds no address, transaction hashes, amounts, reserves or event counts. Evidence is returned to the issuer operator only.
4. **Decoy digests:** `_sd` is always padded to 4 digests and sorted. A verifier cannot tell which facts, or how many, the credential holds without disclosures.
5. Visible claims are only `vct`, `market` (`aave-v3-ethereum-core`), `chainId` (1), `cnf`, `status`, `iss`, `iat` and `exp`. Validity is at most 24 h.
6. **Revocation** uses a Token Status List entry (ADR 0014), allocated before signing.
7. **Presentation:** the holder picks the disclosures; a KB-JWT binds the presentation to the verifier's `nonce`, `aud` and `sd_hash`, valid for at most 120 s.
8. **Verification policy** (`verifyLendingRecord`):
   - required facts must be disclosed;
   - `repaidBorrow.before ≤ require.repaidBorrowBefore`;
   - `noKnownLiquidation.through ≥ require.noKnownLiquidationThrough` (a freshness floor);
   - methodology versions must equal the accepted ones;
   - the status must be `valid`.
   
   The function is stateless and does not consume the nonce. Callers must use an atomic transaction store, as the OpenID4VP processor does.

## B. Evidence

- 10 tests:
  - end-to-end issue → present → verify for the DAO policy "repaid before X and no liquidation through Y";
  - minimal disclosure (one fact without the other);
  - only satisfied facts issued; nothing issued for liquidated or incomplete histories;
  - `_sd` length fixed and sorted;
  - no address, reserve, `jti`, private ID or transaction hash in the signed token;
  - stale ownership, wrong chain, future threshold and private-key JWK refused before the data source is queried;
  - outage propagates;
  - too-late threshold, stale coverage and other methodology → `not_satisfied`;
  - wrong audience or nonce, a holder-forged earlier date (uncommitted), a duplicate disclosure, a foreign signature or an expired credential → `unverifiable`;
  - revocation via the status list.
- **Mutation check:** accepting uncommitted disclosures, skipping the nonce check, issuing unsatisfied facts, accepting stale ownership, ignoring coverage freshness, ignoring revocation, or removing decoys each makes at least one test fail.
- Full suite: 243 tests plus 1 skipped (the manual mainnet test). Typecheck clean.

## C. Not done

- **Not yet wired into the OpenID4VP interop flow** (`format.ts` only accepts the OnchainAge VCT). The DAO pilot can call `verifyLendingRecord` behind its own atomic nonce store, or the interop format can be extended next.
- **Issuance latency:** evaluation needs a full history scan, about 100 minutes on Infura's free plan (ADR 0015 E2). A pilot should pre-compute, or use a paid node or our own indexer.
- **Single-source data** until a second provider is configured (ADR 0002).
- **No unlinkability:** the issuer JWT, holder key and status entry are stable per credential. Keep credentials short-lived and consider batch issuance.
- **Legal:** these are facts about one market, not a credit assessment. The issuer must keep that boundary (handoff, legal note).
