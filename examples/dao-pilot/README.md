# DAO pilot (local)

Prove "repaid an Aave loan and never liquidated" to a DAO without revealing the wallet. Design: `docs/adr/0017-dao-pilot.md`.

```sh
npm ci
npm run pilot          # DEMO DATA, no key needed
# or, real Ethereum mainnet data (slow on free plans):
ETH_MAINNET_RPC_URL=https://mainnet.infura.io/v3/<key> npm run pilot
```

Open http://localhost:8787 in a browser with a wallet extension (e.g. MetaMask), then follow steps 1–3 on the page. Signing costs nothing and moves no funds.

Development only: in-memory state, plain http, binds to 127.0.0.1.
