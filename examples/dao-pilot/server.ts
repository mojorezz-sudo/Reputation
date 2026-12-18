/// <reference types="node" />
/**
 * Local DAO pilot server (ADR 0017). Run:  npm run pilot
 * Then open http://localhost:8787 in a browser that has a wallet (e.g. MetaMask).
 *
 * Without ETH_MAINNET_RPC_URL it runs on clearly labelled DEMO DATA.
 * With it, issuance scans real Aave V3 history (slow on free plans; cached 1 h).
 * Binds to 127.0.0.1 only. Development use only: in-memory state, plain http.
 */
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

import { AaveV3EthereumCoreRpcProvider, createFetchJsonRpcClient } from '../../src/lending-history/index.js'
import { cachedSource, createDaoPilot } from '../../src/pilot/index.js'

const PORT = Number(process.env.PORT ?? '8787')
const ORIGIN = `http://localhost:${PORT}`
const DAY = 86_400_000
const here = dirname(fileURLToPath(import.meta.url))

const rpcUrl = process.env.ETH_MAINNET_RPC_URL
const source = rpcUrl
  ? cachedSource(new AaveV3EthereumCoreRpcProvider({ client: createFetchJsonRpcClient({ url: rpcUrl }), chunkSize: 10_000n }))
  : undefined

const pilot = await createDaoPilot({
  origin: ORIGIN,
  ...(source ? { source } : {}),
  policy: {
    // DAO rule: repaid a qualifying Aave loan at least 90 days ago, and no
    // liquidation known through the last 7 days.
    repaidBorrowBefore: new Date(Date.now() - Number(process.env.PILOT_REPAID_DAYS_AGO ?? '90') * DAY).toISOString(),
    maxLiquidationCoverageAgeMs: 7 * DAY,
  },
  pages: {
    html: readFileSync(join(here, 'index.html'), 'utf8'),
    js: readFileSync(join(here, 'app.js'), 'utf8'),
    css: readFileSync(join(here, 'app.css'), 'utf8'),
  },
})

createServer(async (req, res) => {
  try {
    const chunks: Buffer[] = []
    let size = 0
    for await (const chunk of req) {
      size += (chunk as Buffer).length
      if (size > 128 * 1024) { res.writeHead(413).end(); return }
      chunks.push(chunk as Buffer)
    }
    const headers = new Headers()
    for (const [k, v] of Object.entries(req.headers)) if (typeof v === 'string') headers.set(k, v)
    const method = req.method ?? 'GET'
    const request = new Request(ORIGIN + (req.url ?? '/'), {
      method, headers, ...(method === 'GET' || method === 'HEAD' ? {} : { body: Buffer.concat(chunks) }),
    })
    const response = await pilot.handle(request)
    res.writeHead(response.status, Object.fromEntries(response.headers))
    res.end(Buffer.from(await response.arrayBuffer()))
  } catch {
    res.writeHead(500).end()
  }
}).listen(PORT, '127.0.0.1', () => {
  console.log(`DAO pilot running at ${ORIGIN}  (data: ${pilot.dataMode === 'demo' ? 'DEMO DATA' : 'Ethereum mainnet'})`)
})
