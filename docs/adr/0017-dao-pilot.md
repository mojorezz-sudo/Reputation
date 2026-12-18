# ADR 0017 — Local DAO pilot: prove lending history, enter a DAO

- Date: 2026-12-18
- Status: **Proposed — runnable locally on a draft branch, pending owner review.** Not deployed; not for production.
- Builds on: ADR 0007 (SIWE), ADR 0014 (status list), ADR 0015 (LendingHistory), ADR 0016 (LendingRecord)
- Code: `src/pilot/dao-pilot.ts`, `examples/dao-pilot/` (server, page, script, styles), `src/lending-history/fetch-transport.ts`
- Tests: `test/dao-pilot.test.ts` (13); manual real-browser run documented below

## A. What the pilot shows

A wallet owner proves a narrow fact to a DAO **without revealing the wallet**:

1. **Ownership (issuer):** the page asks for a SIWE challenge bound to a server-side session (HttpOnly, SameSite=Strict cookie). The wallet signs with `personal_sign`, and the server verifies with `verifyOwnershipProof`. The challenge is single-use and cannot be redeemed from another session.
2. **Credential (issuer):**
   - The browser generates a **non-extractable P-256 holder key** in WebCrypto and signs an OID4VCI-shaped key proof against a session-bound, single-use issuance nonce.
   - The server verifies it with the shared `verifyIssuanceKeyProof`. This was extracted from the OnchainAge coordinator so both flows use the same rules.
   - The server then issues a **LendingRecord** (ADR 0016) for the verified address.
   - The private credential ID and the operator evidence never leave the server.
3. **Gate (DAO):** the DAO issues a one-time challenge (`nonce`, audience `<origin>/dao`, 5 min) with its rule: *repaid a qualifying Aave loan before a date, and no liquidation known through the last 7 days*. The holder presents SD-JWT+KB. The DAO consumes the nonce **before** verifying and checks the presentation with `verifyLendingRecord`, using only the issuer's **public** key and **public** status list.

The DAO learns only that the rule is met. It does not learn the address, transactions, amounts or the issuance evidence.

## B. Data modes

- **DEMO DATA** (default; no key needed): a synthetic history for the verified address, scenario chosen in the UI (`clean`, `liquidated`, `never_repaid`). The page and API label it prominently. Demo scenarios are refused in mainnet mode.
- **Ethereum mainnet:** set `ETH_MAINNET_RPC_URL`. This uses the ADR 0015 adapter through a fetch transport with pacing and 429 back-off; the URL never appears in errors. Each holder's history is cached for 1 h. The first check can take a long time on free plans (ADR 0015 E2).

**Run:** `npm run pilot`, then open `http://localhost:8787` in a browser with a wallet extension. The server binds to 127.0.0.1 only.

## C. Hardening in the pilot

- **CSRF:** JSON bodies only; a foreign `Origin` is refused; SameSite=Strict cookie.
- **CSP:** `default-src 'self'`, no inline script or style, `frame-ancestors 'none'`.
- **Other limits:** `no-store`, `nosniff`, `no-referrer`; request bodies capped at 64 KB.
- **Fail closed on data:** a data-source outage returns **503**, never a negative fact. Stale ownership (> 10 min) blocks issuance.
- **Revocation:** operator-only `revokeCredentialsOf(address)`, not exposed over HTTP, flips the status-list bits. The gate denies once its 60 s status cache expires.

## D. Evidence

- `test/dao-pilot.test.ts`, 13 tests through the real handler, with real secp256k1 SIWE signatures (viem) and real P-256 holder keys:
  - three scenarios: granted, or denied with `missing_required_disclosure`;
  - replay at the gate refused;
  - revocation enforced after the cache window;
  - SIWE challenge stolen by another session refused, and not burned for the legitimate session;
  - a signature from another wallet refused;
  - issuance nonce single-use and session-bound;
  - stale ownership refused;
  - a presentation signed by a thief's key denied;
  - an expired DAO challenge refused;
  - CSRF, content type, size, cookie flags and headers;
  - mainnet mode: no demo scenarios, and an outage returns 503.
- **Real browser run** (headless Google Chrome via playwright-core, outside the repo; a fake EIP-1193 provider signing with a real viem key):
  - `clean` → granted; `liquidated` and `never_repaid` → denied (missing fact);
  - styles applied under the strict CSP;
  - no console errors.
- Full suite: 256 tests plus 1 skipped. Typecheck clean (now including `examples/`).

## E. Not production / not done

- In-memory, single-process state; plain http on localhost; issuer and DAO in one process. A real deployment separates them and uses ADR 0013 / 0014 stores.
- No standard wallet credential storage: the credential lives in tab memory. **OpenID4VP interop for LendingRecord** is the path to real wallets.
- Mainnet issuance latency needs pre-computation or a faster data path.
- `tsx` (exact pin) was added as a devDependency to run the TypeScript server.
- The browser test is not in CI. It needs a Chrome binary and `playwright-core`, which are not project dependencies.
