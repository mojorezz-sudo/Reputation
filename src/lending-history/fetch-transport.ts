/**
 * Minimal JSON-RPC over HTTPS transport for the lending adapter, with request
 * pacing and HTTP 429 back-off. Rate limiting is handled HERE: surfacing it to
 * the adapter would be read as "range too large" and split, amplifying load
 * (ADR 0015 E2). Errors never contain the endpoint URL (it may hold an API key).
 */
import type { LendingJsonRpcClient, LendingJsonRpcRequest } from './rpc-provider.js'

export type FetchJsonRpcOptions = Readonly<{
  url: string
  /** Minimum milliseconds between requests. Default 550 (Infura free plan). */
  paceMs?: number
  maxRetries?: number
  timeoutMs?: number
  fetchImpl?: typeof fetch
}>

export function createFetchJsonRpcClient(options: FetchJsonRpcOptions): LendingJsonRpcClient {
  let parsed: URL
  try { parsed = new URL(options.url) } catch { throw new Error('Invalid RPC URL') }
  if (parsed.protocol !== 'https:') throw new Error('RPC URL must use https')
  const pace = options.paceMs ?? 550
  const retries = options.maxRetries ?? 7
  const timeout = options.timeoutMs ?? 60_000
  const doFetch = options.fetchImpl ?? fetch
  let id = 0
  let last = 0
  const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))

  return {
    async request(r: LendingJsonRpcRequest): Promise<unknown> {
      for (let attempt = 0; ; attempt++) {
        const wait = last + pace - Date.now()
        if (wait > 0) await sleep(wait)
        last = Date.now()
        const res = await doFetch(options.url, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ jsonrpc: '2.0', id: ++id, method: r.method, params: r.params }),
          redirect: 'error',
          signal: AbortSignal.timeout(timeout),
        }).catch(() => undefined)
        if (res?.status === 429 && attempt < retries) {
          const after = Number(res.headers.get('retry-after'))
          await sleep(Number.isFinite(after) && after > 0 ? Math.min(after, 60) * 1000 : Math.min(1000 * 2 ** attempt, 30_000))
          continue
        }
        const body = res?.ok ? await res.json().catch(() => undefined) as Record<string, unknown> | undefined : undefined
        if (!body || body.error !== undefined || !('result' in body)) throw new Error('JSON-RPC request failed')
        return body.result
      }
    },
  }
}
