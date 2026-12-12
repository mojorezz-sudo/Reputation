# Project On-chain Reputation — full handoff / restart guide

**Last checked:** 2026-12-12  
**Repository:** https://github.com/mojorezz-sudo/Reputation  
**Default branch:** \`main\`  
**Status:** research/prototype. No production deployment, external-wallet certification or independent security audit.  
**Purpose of this file:** allow a new ChatGPT conversation or developer to resume the project without relying on chat history.

> Source of truth for code is GitHub. This guide maps the implementation and records the decisions and unresolved risks. Never infer that a code path is production-safe merely because its tests pass.

---

## 0. Start here — current exact GitHub state

| Item | State | Link |
|---|---|---|
| Repository | Public, default branch \`main\` | [Reputation](https://github.com/mojorezz-sudo/Reputation) |
| PR #20 — OpenID4VP signed request / encrypted response | OPEN, DRAFT, base \`main\` | [PR #20](https://github.com/mojorezz-sudo/Reputation/pull/20) |
| PR #21 — Redis atomic stores / SD-JWT VC | OPEN, DRAFT, base \`sprint-2/openid4vp-attested-direct-post\` (stacked on PR #20) | [PR #21](https://github.com/mojorezz-sudo/Reputation/pull/21) |
| PR #20 branch | \`sprint-2/openid4vp-attested-direct-post\` | [Branch](https://github.com/mojorezz-sudo/Reputation/tree/sprint-2/openid4vp-attested-direct-post) |
| PR #20 head | \`1e2ee8c22e88cdc00dfcf5f1838890d422cdb122\` | |
| PR #21 branch | \`sprint-2/sd-jwt-vc-and-atomic-stores\` | [Branch](https://github.com/mojorezz-sudo/Reputation/tree/sprint-2/sd-jwt-vc-and-atomic-stores) |
| Last code-bearing/tested head before handoff documentation was added | \`57684b0b94f958438821f519ab96b5dcc0c8b4d7\` | |
| Current PR #21 branch head | Check the live PR; subsequent commits only add/update this handoff document. | |
| Latest CI run seen in GitHub | SUCCESS, 176 tests / 17 files, TypeScript typecheck passed; run is from 2026-11-06, not a new run on 2026-12-12 | [Actions run #42291212414](https://github.com/mojorezz-sudo/Reputation/actions/runs/42291212414) |

**Important dependency:** review/merge PR #20 before considering PR #21 for merge. PR #21 is based on PR #20's branch, not directly on \`main\`. Do not merge either PR or mark either ready without reviewing the blockers in ADR 0010/0011 and issues #13/#14/#16/#18/#19. Re-run all CI on the latest head before further decisions.

### Merged predecessors

- [PR #15](https://github.com/mojorezz-sudo/Reputation/pull/15) — merged 2026-11-04; holder-bound, single-use verifier proof baseline.
- [PR #17](https://github.com/mojorezz-sudo/Reputation/pull/17) — merged 2026-11-04; issuance proof-of-possession, revocable IDs and OpenID4VP/privacy roadmap.

### Sprint 1 issues

- [#1 Wallet ownership challenge and replay protections](https://github.com/mojorezz-sudo/Reputation/issues/1) — CLOSED.
- [#2 OnchainAge v0.1](https://github.com/mojorezz-sudo/Reputation/issues/2) — CLOSED.
- [#3 Credential issuance and verifier proof flow](https://github.com/mojorezz-sudo/Reputation/issues/3) — OPEN; functionality exists in parts, acceptance checklist still needs review/closure.
- [#4 First chain, data source and lending protocol](https://github.com/mojorezz-sudo/Reputation/issues/4) — CLOSED.

---

## 1. Product definition and non-negotiable principles

**Working name:** Project On-chain Reputation / Reputation.  
**Product promise:** **“Prove what matters. Reveal nothing else.”**

The product is privacy-preserving, portable Web3 reputation credentials for DeFi. A holder can prove a narrow, versioned fact about on-chain activity to a verifier without automatically disclosing a wallet address, full transaction history or linked-wallet graph.

The architecture has three roles:
- **Issuer:** validates wallet ownership/history and issues a signed credential.
- **Holder:** controls the credential and chooses what to present.
- **Verifier:** asks for a narrow claim and validates the issuer, holder proof, policy, freshness, nonce, audience and status.

### Product rules

- Build small, explainable, versioned primitives — **never one universal reputation score** in the MVP.
- No credit score, lending underwriting, investment decision, token/coin, custody or private-key collection.
- Never ask for wallet seed phrases or private keys.
- Do not publish a multi-wallet graph by default.
- Do not put unnecessary user data on-chain.
- No machine-learning reputation score before deterministic, auditable methodology.
- A valid signature does not make an underlying claim semantically correct or complete.
- Explicitly state chain, source coverage, methodology version and uncertainty.
- Positive existence evidence may prove a claim with partial coverage; absence of evidence requires complete coverage or the result is \`unverifiable\`.
- Never claim continuous human identity/control from wallet age.
- Selective disclosure is not automatically zero knowledge or unlinkability.

### Primitive roadmap

1. **OnchainAge** — first MVP primitive.
2. **LendingHistory** — next candidate, first protocol research adapter Aave V3 Ethereum Core.
3. DeFiExperience.
4. NoKnownLiquidation.
5. AssetThreshold.

Do not turn this into a single global score or a lending decision engine.

---

## 2. Accepted technical decisions

### Chain and data

- First chain: **Ethereum mainnet, chainId 1**.
- First history provider: **Etherscan API V2**, behind a project-owned provider interface.
- Independent finality: Ethereum JSON-RPC \`finalized\` block tag, injected client/provider. Do not bind the domain model to one RPC vendor.
- First lending-history research target: **Aave V3 Ethereum Core**. This is a selected next adapter, not a completed LendingHistory implementation.
- Node.js >=24.5, TypeScript, Vitest, viem, jose. Exact pinned dependencies are in \`package.json\` and \`package-lock.json\`.

### Wallet ownership

Use **EIP-4361 Sign-In with Ethereum (SIWE)** with challenge binding to:
- address
- chain ID
- domain / audience
- URI
- fresh nonce
- issued-at time
- short expiry
- clear human-readable statement that the signature proves *current control only*.

Use viem for EVM/SIWE primitives, but enforce server-side stored challenge checks and exact-message matching in project code. EOA signature verification does not automatically support smart accounts. ERC-1271 must be added with trusted chain RPC; ERC-6492/counterfactual wallet support must either be implemented and tested or explicitly rejected.

### OnchainAge v0.1

Methodology version: \`onchain-age/0.1.0\`.

Claim meaning:

> At evaluation time, a currently controlled wallet has at least one qualifying, finalized, successful outbound transaction on the declared chain at or before a requested UTC threshold date, according to the declared methodology and source coverage.

Qualifying event:
- transaction is on the requested chain;
- \`from\` equals the currently controlled wallet;
- successful execution;
- finalized under the adapter's policy;
- timestamp <= explicit UTC threshold;
- zero-value contract call may qualify;
- inbound transfers and failed transactions do not qualify.

Three-valued result:
- \`satisfied\`: qualifying evidence exists. Partial coverage is enough for this positive existence claim.
- \`not_satisfied\`: no qualifying evidence AND the provider establishes complete coverage from genesis through the finalized block.
- \`unverifiable\`: data is incomplete or integrity/finality checks fail.

Never use \`eth_getTransactionCount\` as a historical timestamp. In ADR 0005, the EOA nonce/account transaction count is used only as an independent completeness cross-check at the exact same captured finalized block — not as evidence of age. That completeness invariant does not prove completeness for contract/smart accounts.

### Credential baseline and the two cryptographic boundaries

The modern semantic model is W3C Verifiable Credentials Data Model 2.0. Credential encoding is separate from reputation methodology.

There are two different proofs and they must never be conflated:

1. **Issuance proof:** holder proves possession of the new credential key using a short-lived issuer/issuance nonce (\`c_nonce\`) tied to the authenticated wallet session. It prevents holder-key substitution at issuance.
2. **Presentation proof:** holder proves possession of the credential key using a new verifier-generated nonce and the verifier audience/client identity. It prevents replay and wrong-verifier presentation.

An issuance nonce is not a presentation nonce. A wallet-ownership signature is not proof of possession of an unrelated credential key.

### Client identifier and redirect URI boundary

For the OpenID4VP pilot, the client identifier uses the **\`verifier_attestation:\`** prefix and a trusted verifier attestation that binds the verifier's signing public key. **Do not use \`redirect_uri:\` as a shortcut for the client identifier** in this signed-request profile.

The redirect/response URI is a separately authenticated and allowlisted endpoint. It is not interchangeable with the client identifier. Do not accept client-supplied response URIs or trust spoofable proxy headers.

Audience semantics are transport-specific:
- \`direct_post.jwt\`: presentation audience is the full verifier client ID.
- Browser Digital Credentials API (DC API): origin-bound semantics differ; where applicable audience is \`origin:<trusted browser origin>\`, not the direct_post client ID.

Never reuse direct_post audience rules for DC API.

---

## 3. Main branch — implemented baseline

Browse all files: [main source tree](https://github.com/mojorezz-sudo/Reputation/tree/main/src), [main tests](https://github.com/mojorezz-sudo/Reputation/tree/main/test).

### Main source modules

**Chain history / finality**
- \`src/chain-history/types.ts\`
- \`src/chain-history/index.ts\`
- \`src/chain-history/providers/index.ts\`
- \`src/chain-history/providers/etherscan-v2.ts\`
- \`src/chain-history/finality/index.ts\`
- \`src/chain-history/finality/ethereum-rpc.ts\`

**Wallet ownership / SIWE**
- \`src/wallet-ownership/types.ts\`
- \`src/wallet-ownership/index.ts\`
- \`src/wallet-ownership/challenge.ts\`
- \`src/wallet-ownership/store.ts\`
- \`src/wallet-ownership/verify.ts\`

**Reputation engine**
- \`src/reputation/index.ts\`
- \`src/reputation/onchain-age.ts\`
- \`src/reputation/onchain-age-service.ts\`

**Credentials / issuance**
- \`src/credentials/index.ts\`
- \`src/credentials/types.ts\`
- \`src/credentials/vc-jwt.ts\`
- \`src/credentials/onchain-age-issuer.ts\`
- \`src/issuance/index.ts\`
- \`src/issuance/secure-session.ts\`

**Verifier / privacy**
- \`src/verifier/index.ts\`
- \`src/verifier/types.ts\`
- \`src/verifier/challenge.ts\`
- \`src/verifier/presentation.ts\`
- \`src/verifier/verify.ts\`
- \`src/privacy/index.ts\`
- \`src/privacy/correlation-audit.ts\`
- \`src/openid4vp/index.ts\`
- \`src/openid4vp/audience.ts\`

### Main tests

- \`test/ethereum-rpc-account-transaction-count-provider.test.ts\`
- \`test/ethereum-rpc-finalized-block-provider.test.ts\`
- \`test/etherscan-v2-history-provider.test.ts\`
- \`test/etherscan-v2-secret-redaction.test.ts\`
- \`test/issuance-key-possession.test.ts\`
- \`test/onchain-age-credential-issuance.test.ts\`
- \`test/onchain-age-service.integration.test.ts\`
- \`test/onchain-age.test.ts\`
- \`test/openid4vp-audience.test.ts\`
- \`test/privacy-correlation.test.ts\`
- \`test/verifier-presentation.test.ts\`
- \`test/wallet-ownership.test.ts\`

### Package and local commands

Current \`package.json\`:
- Node engine: \`>=24.5\`
- \`npm test\` → \`vitest run\`
- \`npm run test:watch\` → \`vitest\`
- \`npm run typecheck\` → \`tsc --noEmit\`
- dependencies: \`jose 6.2.14\`, \`viem 2.57.14\`
- devDependencies: \`typescript 7.0.2\`, \`vitest 5.0.5\`

From repository root, after installing the pinned Node/npm dependencies:
\`\`\`bash
npm ci
npm run typecheck
npm test
\`\`\`

---

## 4. PR #20 — Sprint 2A: OpenID4VP signed request and encrypted response

**Branch:** \`sprint-2/openid4vp-attested-direct-post\`  
**Head:** \`1e2ee8c22e88cdc00dfcf5f1838890d422cdb122\`  
**PR:** https://github.com/mojorezz-sudo/Reputation/pull/20  
**Base:** \`main\`  
**Status:** OPEN / DRAFT; not merged or deployed.

### Changed files

- \`docs/adr/0010-openid4vp-signed-request-encrypted-response-pilot.md\`
- \`src/openid4vp/index.ts\`
- \`src/openid4vp/interop/format.ts\`
- \`src/openid4vp/interop/http.ts\`
- \`src/openid4vp/interop/index.ts\`
- \`src/openid4vp/interop/query.ts\`
- \`src/openid4vp/interop/request.ts\`
- \`src/openid4vp/interop/response.ts\`
- \`src/openid4vp/interop/types.ts\`
- \`test/openid4vp-http.test.ts\`
- \`test/openid4vp-interop-pilot.test.ts\`

### Implemented protocol-shaped pilot

- Verifier identity via trusted \`verifier_attestation:\` client identifier and attestation JWT; attestation binds the verifier signing key.
- Signed Authorization Request Object: \`typ=oauth-authz-req+jwt\`, ES256, static wallet audience \`https://self-issued.me/v2\`, nonce, state, response URI, DCQL query and client metadata.
- Request URI generation and HTTP handlers are implemented, but no public HTTPS deployment exists.
- Initial credential profile in this PR: \`jwt_vc_json\` bridge. It is not the same as the project's primary W3C VC 2.0 \`application/vc+jwt\` format; the implementation does not merely relabel the old token.
- Encrypted \`direct_post.jwt\` response: JWE using \`ECDH-ES\` + \`A128GCM\`.
- Verifier checks signed request, attestation, encryption, state, issuer/holder signatures, nonce, full audience, credential policy and status.
- Response does not immediately log the browser in. It becomes pending and requires a one-time response code to be confirmed from the original authenticated browser session.

### ADR

[ADR 0010 — OpenID4VP signed request and encrypted direct_post.jwt pilot](https://github.com/mojorezz-sudo/Reputation/blob/sprint-2/openid4vp-attested-direct-post/docs/adr/0010-openid4vp-signed-request-encrypted-response-pilot.md)

### Not yet achieved

- No third-party wallet interoperability has passed.
- No OpenID Foundation conformance suite has passed.
- No production HTTPS endpoint, reverse-proxy/session/CSRF/rate-limit deployment.
- No general-purpose arbitrary DCQL or multi-credential support.
- No external attestor or production verifier key lifecycle.
- This is a local protocol pilot, not certification.

---

## 5. PR #21 — Sprint 2B: SD-JWT VC and atomic Redis storage

**Branch:** \`sprint-2/sd-jwt-vc-and-atomic-stores\`  
**Head:** \`57684b0b94f958438821f519ab96b5dcc0c8b4d7\`  
**PR:** https://github.com/mojorezz-sudo/Reputation/pull/21  
**Base:** \`sprint-2/openid4vp-attested-direct-post\` (stacked on PR #20)  
**Status:** OPEN / DRAFT; not merged or deployed.

### Changed files

- \`docs/adr/0011-sd-jwt-vc-and-atomic-replay-storage.md\`
- \`src/credentials/derived-status.ts\`
- \`src/credentials/sd-jwt-vc.ts\`
- \`src/openid4vp/interop/index.ts\`
- \`src/openid4vp/interop/query.ts\`
- \`src/openid4vp/interop/request.ts\`
- \`src/openid4vp/interop/response.ts\`
- \`src/openid4vp/interop/types.ts\`
- \`src/storage/index.ts\`
- \`src/storage/redis-atomic.ts\`
- \`test/openid4vp-sd-jwt-integration.test.ts\`
- \`test/redis-atomic.test.ts\`
- \`test/sd-jwt-vc.test.ts\`

### SD-JWT VC profile

- RFC 9901 is the selective-disclosure / Key Binding JWT mechanism baseline.
- The implementation is pinned to IETF \`draft-ietf-oauth-sd-jwt-vc-25\` dated 2026-11-05. **That was an Internet-Draft, not a finalized RFC. Recheck the latest draft/standard before continuing or interoperating.**
- The issuer verifies the original VC JWT signature, issuer, key, schema, expiry and source status; it then issues a distinct signed SD-JWT VC. It does not rename the source VC JWT.
- Uses \`typ=dc+sd-jwt\`, media type \`application/dc+sd-jwt\`, a \`vct\` identifier, \`_sd_alg=sha-256\`, random salted disclosure digests and holder \`cnf\` public key.
- \`thresholdDate\` and \`providerId\` are selectively disclosed. Default presentation exposes thresholdDate but not providerId.
- The holder signs a Key Binding JWT (\`typ=kb+jwt\`) that binds the exact selected SD-JWT/disclosure serialization via \`sd_hash\`, plus the nonce, audience and time.
- The OpenID4VP request advertises \`dc+sd-jwt\` with an exact DCQL query and requires cryptographic holder binding. The selected format is saved with the transaction; response format cannot downgrade or switch to legacy JWT VC after the fact.
- The prototype \`vct\` URL is a placeholder. It must be controlled by the issuer and publish an actual type definition before interoperability.

### Privacy caveat — critical

**SD-JWT selective disclosure is not zero knowledge and is not unlinkability.**
- Reusing the same issuer-signed SD-JWT lets colluding verifiers compare token bytes.
- Reusing the same holder public key can correlate credentials/presentations.
- Exact disclosed threshold dates and metadata patterns may also correlate.
- Hidden disclosure digests may themselves be stable within the reused credential.
- No ZK or anonymous-credential claim is made.

### Redis atomic storage and encryption

- Redis >=6.2 command features are used: \`SET\` + \`PX\` + \`NX\`, \`GETDEL\`, and a Lua \`EVAL\` compare-and-delete for session-bound confirmation.
- Redis key names contain SHA-256 digests of bearer tokens, not raw nonce/state/response code.
- Redis values are encrypted using AES-256-GCM, fresh 96-bit IV, and key-bound authenticated additional data.
- Separate HMAC-SHA256 session-binding tags are compared atomically; session IDs are not stored in plaintext Redis envelopes.
- Encryption and HMAC CryptoKeys must be non-extractable and satisfy exact algorithm/length requirements. No plaintext fallback.
- Issuer public keys are resolved from a server-controlled allowlist/resolver; untrusted Redis records do not get to inject issuer trust roots.
- Credential format is persisted explicitly; unknown/missing format fails closed.
- Redis unavailability does not silently fall back to process-local state.

### Critical storage caveat

Tests use a deterministic fake Redis command model. **No real Redis instance, multiple Node processes, Redis replica/failover, AOF durability, TLS, ACL, load test or KMS rotation has been verified.** Atomic \`GETDEL\`/Lua on a primary does not alone prove that a consumed state cannot reappear after asynchronous replica promotion. A failover can potentially resurrect an accepted nonce unless the chosen durability/consistency strategy prevents it. Treat this as a launch blocker.

### Derived revocation caveat

The linked status registry in \`src/credentials/derived-status.ts\` is development-only. It retains source JWTs in memory and checks both child and parent status, so source revocation invalidates already-issued derivatives in tests. It is **not** an appropriate production status architecture because parent lookup can enable issuer tracking and in-memory state is not durable. Evaluate signed, independently cacheable W3C Bitstring Status List v1.0 with privacy-preserving source/derived invalidation, cache freshness and key rotation.

### ADR

[ADR 0011 — SD-JWT VC, atomic replay storage and derived revocation](https://github.com/mojorezz-sudo/Reputation/blob/sprint-2/sd-jwt-vc-and-atomic-stores/docs/adr/0011-sd-jwt-vc-and-atomic-replay-storage.md)

---

## 6. CI / test evidence — interpret carefully

The latest visible GitHub Actions run at the time of this handoff is:
- Run ID: \`42291212414\`
- Commit: \`57684b0b94f958438821f519ab96b5dcc0c8b4d7\`
- Handoff documentation was added in subsequent docs-only commits. No newer CI run was triggered/visible for those docs-only heads; the 176-test result applies to the last code-bearing commit above, not the current branch SHA. Check the live PR head before any code changes.
- Result: success
- Reported: 176 tests across 17 test files; TypeScript typecheck passed.
- Link: https://github.com/mojorezz-sudo/Reputation/actions/runs/42291212414

Additional new test suites include:
- \`test/sd-jwt-vc.test.ts\`: issuer signature, holder proof, disclosures, wrong key/audience/nonce, policy mismatch, source and derived revocation, status failure and correlation tests.
- \`test/openid4vp-sd-jwt-integration.test.ts\`: signed request -> wallet proof -> encrypted response -> verifier -> session confirmation, replay, format mismatch, revocation and wrong-session tests.
- \`test/redis-atomic.test.ts\`: Redis command-model concurrency, TTL, replay, wrong session, tampered ciphertext, weak key rejection, storage outage and no-plaintext checks.

**The 176-test result is a historical CI result on the exact commit above, not proof that the current default branch or an untested later commit is green.** Always rerun CI after rebasing/updating.

### Newly observed CI regression on the current handoff branch (2026-12-11)

- Current branch head at the time checked: `447ea755d3f919aa4be93911fecb816747539e86` (documentation-only commits after the last code-bearing/tested head).
- Latest run: [Actions run #48900810549](https://github.com/mojorezz-sudo/Reputation/actions/runs/48900810549) — FAILED, 175 passed / 1 failed across 17 files.
- Failure: `test/onchain-age-credential-issuance.test.ts`, test “issues a direct VC 2.0 vc+jwt without exposing the source wallet or evidence transaction”.
- Root cause: test fixture `NOW = 2026-11-01T17:00:00Z` issues a credential valid until `2026-11-08T17:00:00Z`; the test then calls `jwtVerify(..., { issuer: ISSUER })` without `currentDate: NOW`. On 2026-12-11 the test correctly sees the fixture JWT as expired.
- Suggested deterministic test-only correction: pass `currentDate: NOW` to that `jwtVerify` call (or use a time-relative fixture and fixed verifier clock). **Do not weaken the production expiry check or remove `exp` validation.**
- This is a stale-time test fixture exposed by the passage of time, not evidence that an expired credential should be accepted. Fix and rerun CI before any merge/readiness decision.

---

## 7. Open security/privacy/production blockers

These issues were open at the 2026-12-12 check:

- [#13 Production gate: SIWE origin policy, contract-wallet verification and atomic nonce storage](https://github.com/mojorezz-sudo/Reputation/issues/13)
  - server-configured trusted origin/chain; no spoofable proxy/client values
  - trusted server time
  - authenticated holder session, fixation/CSRF controls
  - persistent atomic challenge storage across servers
  - rate limits
  - ERC-1271 smart-account validation; decide/test ERC-6492
  - adversarial origin, URI, chain, expiry, concurrency and RPC-failure tests
  - Redis failover/durability issue added in PR #21 discussion

- [#14 Privacy gate: prevent cross-verifier correlation](https://github.com/mojorezz-sudo/Reputation/issues/14)
  - define colluding verifier and issuer/verifier adversaries
  - compare VC JWT, SD-JWT, batch credentials, BBS/anonymous credentials and ZK threshold predicates
  - pairwise holder keys/pseudonyms; issuer tracking; status leakage
  - do not claim unlinkability without measured tests

- [#16 Issuance security: holder PoP and revocable credential identity](https://github.com/mojorezz-sudo/Reputation/issues/16)
  - authenticated single-use ownership session/capability
  - fresh holder private-key proof bound to issuance transaction
  - key rotation/recovery/transfer semantics
  - issuer-managed revocation and key rotation
  - stolen key, cross-session and replay adversarial tests

- [#18 OpenID4VP 1.0 wallet interoperability](https://github.com/mojorezz-sudo/Reputation/issues/18)
  - at least two independently maintained real wallets
  - conformance suite
  - trusted verifier identity and response URI
  - exact DCQL/format/nonce/audience/replay semantics
  - response URI substitution, stolen response code, session fixation and logging/privacy tests

- [#19 SD-JWT/batch/ZK/status-list privacy prototype](https://github.com/mojorezz-sudo/Reputation/issues/19)
  - run correlation tests
  - compare batch fresh-key credentials and anonymous/ZK proof options
  - W3C Bitstring Status List v1.0 with independent caching
  - measure revocation freshness, privacy leakage, wallet interoperability, latency and proof size

Other relevant:
- [#3 Credential issuance and verifier proof flow](https://github.com/mojorezz-sudo/Reputation/issues/3) remains open.
- [SECURITY.md](https://github.com/mojorezz-sudo/Reputation/blob/main/SECURITY.md) records hard constraints and threat categories.

### Production gates before any public pilot

1. Real Redis deployment tests with multiple processes, concurrency, network partitions, replica failover, crash immediately after consumption, durability/AOF/WAIT/WAITAOF policy, no-eviction, TLS, ACL, monitoring and idempotent downstream effects.
2. KMS/HSM-backed non-extractable key provisioning, rotation and recovery; verify active records remain readable only during intended lifetime.
3. Authenticated browser/session architecture, CSRF, session fixation, rate limiting, reverse-proxy origin policy and strict HTTPS.
4. ERC-1271 for supported smart accounts; clearly reject unsupported wallet classes.
5. Signed, privacy-preserving, independently cacheable revocation/status list; no per-holder online callback that exposes verifier activity.
6. Two external wallet implementations and official OpenID Foundation conformance testing.
7. Published issuer-controlled \`vct\` metadata and production attestation/key lifecycle.
8. Independent security and privacy review; threat model and data-retention/privacy-impact review.
9. Revisit SD-JWT VC draft version and normative changes before any public interop claim.

---

## 8. Google Drive / design workspace

The project uses Google Drive for product, architecture and threat-model documents; GitHub for code, tests, issues and technical ADRs.

- Project folder: [Project On-chain Reputation](https://drive.google.com/drive/folders/1Jk42SgYhQfHdqbwAsUss_dTaS91eaNth)
- [Product Charter](https://docs.google.com/document/d/1hTfeD-p8SyI9AThaDcWF3KASeKaTCkQyQq3rzQaaQmw)
- [Threat Model & Abuse](https://docs.google.com/document/d/13X5ygR5ajN1INjnXXxjtNhhoDpHKv5iEYbif3NIDiQE)
- [Credential Spec](https://docs.google.com/document/d/1cDlQeXmrgcD8cNmV10-YoUEV3YJcV_blDGXKN0Jz4ZA)
- [Technical Architecture](https://docs.google.com/document/d/1_-rF8vJHiSLjbFkDNPoW__lLLv-ZQzYIbIzff-9OENw)
- Decisions/Roadmap folder: https://drive.google.com/drive/folders/1PzgSnOTa0tDRsuVrVro3mEoNZv8D5DYX

Figma is connected, but no Figma design is a source-of-truth dependency for the current cryptographic work. Before any Figma tool call, read the installed \`figma-use\` skill; for a new file also read \`figma-create-new-file\`.

---

## 9. Next work — recommended order

Do not start by adding another credential primitive. Close the trust and production boundaries first.

### Step 1 — establish the actual baseline again
- Fetch PR #20/#21 and current branch heads.
- Check whether either PR changed/merged since this handoff.
- Re-run \`npm ci\`, \`npm run typecheck\`, \`npm test\` and GitHub Actions on the latest head.
- Review PR #20 diff and ADR 0010 first; then PR #21 and ADR 0011.
- Revalidate current OpenID4VP and SD-JWT VC standards/draft version.

### Step 2 — Redis reality testing
- Bring up real Redis >=6.2 (prefer currently supported stable Redis) in CI/test environment.
- Run two independent Node processes against the same Redis.
- Inject failover immediately after successful \`GETDEL\`/Lua consume; prove consumed state cannot resurrect.
- Test AOF/durability, WAIT/WAITAOF or alternative durable store; document actual guarantees.
- Add TLS, ACL, no-eviction, timeout-ambiguous-outcome, clock drift and KMS key-rotation tests.
- If strong replay durability cannot be guaranteed with Redis replication, use a transactional durable database for the security-critical one-time state.

### Step 3 — production privacy revocation
- Replace development-only parent-JWT map with signed, cacheable status lists.
- Prototype W3C Bitstring Status List v1.0; include child/parent invalidation without a verifier-specific issuer callback.
- Test status freshness, list signature/key rotation, cache staleness and metadata leakage.

### Step 4 — wallet interoperability and unlinkability
- Use at least two independently implemented wallets.
- Run official OpenID conformance tests.
- Compare repeated credential, pairwise holder keys, batch credentials and a mature anonymous/ZK credential option.
- Do not claim unlinkability until colluding-verifier tests pass under a documented threat model.

### Step 5 — then add LendingHistory
- Aave V3 Ethereum Core first, behind its own versioned provider/adapter.
- Do not mix LendingHistory semantics into OnchainAge.
- Design abuse controls for wash activity, circular flows, flash loans, short-lived capital, protocol upgrades and incomplete event indexing.

---

## 10. Rules for the next assistant / developer

1. Treat GitHub as the canonical source of code and this handoff as the context map.
2. Do not assume chat history or memory is available.
3. First check the live PRs, branch heads and Actions; this handoff's CI result is from 2026-11-06.
4. Do not merge, close, deploy or mark PRs ready without explicit authorization and completed gates.
5. Never claim real Redis, external-wallet interoperability, OpenID certification, audited security, zero knowledge or unlinkability unless those exact tests/reviews have actually happened.
6. Keep the two proof layers separate: issuance PoP nonce vs verifier presentation nonce.
7. Keep verifier client ID, response/redirect URI and transport-specific audience semantics separate. Never substitute \`redirect_uri:\` for the attested client identifier.
8. Fail closed on unknown status, provider error, incomplete coverage, unsupported wallet, wrong chain, wrong nonce, wrong audience, expired request or ambiguous format.
9. Never put secrets, private keys, API keys, raw user identifiers or production credentials in GitHub, chat logs or public issues.
10. Make changes on feature branches; test; document consequential decisions in ADRs; submit draft PRs. Never rewrite a file without fetching its latest SHA first.
11. Be honest about tests: fake Redis command model is not real Redis; a local wallet fixture is not an independent wallet.
12. Finish substantive project updates with 1–2 concrete next actions.

---

## 11. Copy/paste prompt to resume in a new conversation

Paste this into a new ChatGPT conversation:

> We are continuing Project On-chain Reputation. Read the full handoff at https://github.com/mojorezz-sudo/Reputation/blob/sprint-2/sd-jwt-vc-and-atomic-stores/docs/handoffs/2026-12-12-project-restart-guide.md and inspect the live repository/PRs before changing anything.
>
> Repository: https://github.com/mojorezz-sudo/Reputation. PR #20 is the OpenID4VP signed-request/encrypted direct_post.jwt pilot (draft, base main). PR #21 is SD-JWT VC + encrypted Redis atomic replay storage (draft, stacked on PR #20). The last code-bearing commit 57684b0b94f958438821f519ab96b5dcc0c8b4d7 passed 176 tests / 17 files and typecheck on 2026-11-06; subsequent commits only update this handoff document. Check the live branch head and rerun CI before any code change.
>
> Be a rigorous security/privacy engineering partner. Do actual work, verify every write/test, don't invent progress. Keep issuance PoP and presentation nonce/audience as separate layers. Keep verifier client_id, redirect/response URI and transport audience separate; never use redirect_uri as the attested client identifier. Do not merge or deploy without explicit approval. Prioritize real Redis failover/durability tests, KMS key lifecycle, privacy-preserving status lists, and two independent OpenID4VP wallet/conformance tests before claiming production readiness. SD-JWT selective disclosure is not ZK or unlinkability. Do not add LendingHistory until these boundaries are addressed.
>
> Start by checking live PR #20/#21, branch heads, issues #13/#14/#16/#18/#19 and current GitHub Actions; then propose and execute the safest next small step. Keep all code changes on feature branches and document important decisions in ADRs.

---

**End of handoff.**
