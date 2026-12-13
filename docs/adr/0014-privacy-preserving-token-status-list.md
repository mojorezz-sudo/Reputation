# ADR 0014 — Privacy-preserving revocation with Token Status List

- Date: 2026-12-13
- Status: **Proposed — implemented on a draft branch, pending owner review.** Not deployed.
- Replaces: the development-only `InMemoryDerivedCredentialStatusRegistry` (`src/credentials/derived-status.ts`, removed)
- Builds on: ADR 0009 (privacy roadmap), ADR 0011 (SD-JWT VC; correlation caveats)
- Code: `src/status/token-status-list.ts`, `src/credentials/sd-jwt-vc.ts`, `src/privacy/correlation-audit.ts`
- Tests: `test/token-status-list.test.ts`; updated `test/sd-jwt-vc.test.ts`, `test/openid4vp-sd-jwt-integration.test.ts`

## A. Problem

Before this ADR, SD-JWT VC status was answered by an in-process registry. It kept every source JWT in RAM and answered per-credential questions. In any real deployment that becomes a per-credential status call: the issuer would learn **which credential is presented, when, and (by network origin) to which verifier**. That contradicts "prove what matters, reveal nothing else". Revoking a source credential also depended on a verifier-side parent lookup.

## B. Decision

1. **Format: IETF Token Status List** (`draft-ietf-oauth-status-list-21`; IESG-approved, in the RFC Editor queue, not yet an RFC). It is the status mechanism SD-JWT VC references. W3C Bitstring Status List v1.0 (a W3C Recommendation) follows the same design for VC Data Model credentials. It is the planned follow-up for the native VC 2.0 `vc+jwt` credential, which still uses the sandbox registry (section E).
2. **Credential side:** each SD-JWT VC carries `status.status_list = { idx, uri }`, allocated **before** signing.
3. **Status List Token:** a JWT with `typ: statuslist+jwt`, ES256, a pinned `kid`, `iss`, `sub = uri`, `iat`, `exp`, `ttl`, and `status_list = { bits: 1, lst }`. Here `lst` is the ZLIB-DEFLATE-compressed bit array, base64url-encoded, with LSB-first packing as in the draft. One bit per credential: `0` = VALID, `1` = INVALID.
4. **Herd privacy:**
   - Minimum list size 131,072 entries (2^17, the W3C BSL minimum).
   - Indices are drawn uniformly at random (rejection sampling, `crypto.getRandomValues`) and are **never reused**.
   - Allocation stops at 50 % capacity, so a list is always a crowd and allocation stays fast. After that a new list must be provisioned.
   - One shared `uri` per list; never a per-credential URL.
5. **Lineage without verifier callbacks:** allocation records `parentCredentialId` (the source VC 2.0 `id`). `revoke(id)` flips the bit of that credential and, transitively, of every credential derived from it. Verifiers only ever read the published list.
6. **Verifier (`TokenStatusListChecker`): fail closed on everything.** It returns `unknown` (→ `credential_status_unknown`) unless all of the following hold:
   - The credential issuer is the configured trusted issuer.
   - The `uri` is a clean https URL under a configured prefix (no query, fragment or userinfo). A foreign URI is never fetched, which blocks SSRF and tracking URLs.
   - The token is signed by a pinned status-list key (by `kid`; it may differ from the credential key), with `typ statuslist+jwt` and ES256.
   - `iss` and `sub` match, `iat`, `exp` and `ttl` are present, `iat` is not in the future, and `exp − iat ≤ 24 h` (configurable), so an old pre-revocation snapshot cannot be replayed for long.
   - `bits ∈ {1,2,4,8}`. The list inflates within an 8 MB output cap (no decompression bombs) and respects the size floor.
   - `idx` is in range.
   - The value is `0` (VALID). `1` → `revoked`; SUSPENDED and application-specific values → `unknown`.
7. **Caching and freshness:**
   - A list is cached per `uri` until `min(ttl, maxCacheSeconds = 3600)` or `exp`.
   - Concurrent checks share one in-flight fetch.
   - **No stale-if-error:** an outage after expiry yields `unknown`.
   - **Anti-rollback:** a snapshot older than one already seen (`iat`) is refused.
   - `prefetch(uri)` lets operators refresh on a schedule, so fetch timing is decoupled from presentations.
8. **Fetch contract:** the caller supplies `fetchToken(uri)`. It must be a plain GET without cookies, credentials, Referer or per-presentation identifiers, and must not follow cross-host redirects. The library performs no network I/O itself.

**Bounded staleness is a deliberate trade-off:** a revocation becomes visible to a verifier after at most `min(ttl, 3600 s)`, plus the issuer's publication delay. Tests assert both halves: still valid inside the TTL, revoked after it.

## C. Evidence

- Encoding matches the draft's 1-bit and 2-bit examples. A signed token is cross-checked with Node's independent `zlib.inflateSync`.
- Herd privacy: 200 allocations share one URI and give unique, non-sequential indices. Collision retry, the duplicate-ID refusal and the capacity stop at 65,536 are tested. Lists under the floor are refused.
- Lineage: source → child → grandchild cascade; siblings under another source stay valid.
- Verifier: one fetch for 9 concurrent checks of 3 credentials; revocation is visible after the TTL; prefetch removes the presentation-time request; outage → `unknown`; rollback → `unknown`.
- 15 hostile-token cases each yield `unknown`, against a valid control signed the same way: wrong key, unknown kid, wrong typ, foreign `sub`, foreign `iss`, expired, no `exp`, lifetime over 24 h, future `iat`, no `ttl`, `bits = 3`, list below the floor, non-zlib data, a 16 MB decompression bomb, and a non-JWT.
- Credential-side cases also fail closed: missing claim, out-of-range or string `idx`, foreign or query-carrying URI, bare prefix, foreign issuer. Foreign URIs are never fetched.
- **Mutation check:** removing the rollback check, adding a stale-if-error fallback, removing the lifetime cap, or removing the size floor each makes at least one test fail.
- SD-JWT VC and OpenID4VP integration tests now revoke through the status list, including source → derived cascade.
- `auditJwtPresentationCorrelation` gains `sameStatusListEntry`.
- Full suite: 214 tests in 19 files, typecheck clean.

## D. Privacy: what this does and does not achieve

- **Achieved:** the status provider learns only that *someone* fetched a list shared by up to 65,536 credentials. Fetches carry no credential, holder or verifier identifier, and with prefetching they need not coincide with a presentation.
- **Not achieved — correlation:** `(uri, idx)` is a stable value inside the signed credential, so colluding verifiers can link presentations of the *same* credential. That adds no new linkability beyond the repeated issuer JWT signature and holder key (ADR 0011), but it is a reason not to make unlinkability claims. Mitigations are short credential lifetimes (SD-JWT VC is ≤ 24 h today), batch issuance of single-use credentials, or a ZK status proof in future. The audit flags it.
- **Not achieved — relying-party profiling:** a verifier that stores `(uri, idx)` can re-check a credential's status later without the holder present. Short lifetimes bound this.
- **Outsider observability:** a public list reveals roughly how many credentials are revoked in that list. Random indices hide which ones and when they were issued; the issuance count stays hidden by the 50 % cap and unused slots.

## E. Not done / production gates

1. **Durable, atomic store.** `InMemoryStatusListIssuer` is single-process. Two processes would allocate the same index, and a restart forgets revocations. Production needs a durable store with atomic allocation (for example Redis `SETBIT` on an allocation bitmap, which returns the old bit, under ADR 0013's durability guard, or a transactional database) behind the same `StatusListIssuer` interface.
2. **Publication pipeline:** sign on a schedule, serve from a Status Provider/CDN, set HTTP cache headers consistent with `ttl`, and monitor publication lag. Rotate the status-list key independently of the credential key.
3. **Several lists and decoys:** provision a new list at capacity; optionally add decoy revoked bits so the revocation count leaks less.
4. **VC 2.0 `vc+jwt` source credential:** add a W3C Bitstring Status List entry (`credentialStatus` of type `BitstringStatusListEntry`) and retire the sandbox registry.
5. **Interop:** test against an independent Token Status List implementation and wallet or verifier, once the RFC is published. Re-check field names against the final RFC text.
