/// <reference types="node" />
/**
 * Test-only harness for REAL redis-server processes (not a command model).
 *
 * - RespClient: minimal RESP2 client over node:net implementing RedisAtomicClient,
 *   so the production store code talks to a genuine Redis server.
 * - startRedis: spawns an isolated redis-server on a free port with its own dir.
 * - FreezableProxy: TCP proxy used to simulate a replication-link partition.
 *
 * No production dependency is added. Never use this client in production:
 * it has no TLS, AUTH, ACL, reconnect or pipelining support.
 */
import { spawn, spawnSync, type ChildProcess } from 'node:child_process'
import { mkdtempSync, rmSync } from 'node:fs'
import net from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { RedisAtomicClient } from '../../src/storage/redis-atomic.js'

export const REDIS_BIN = process.env.REDIS_SERVER_BIN ?? 'redis-server'

export function redisAvailable(): boolean {
  const probe = spawnSync(REDIS_BIN, ['--version'], { encoding: 'utf8' })
  return probe.status === 0
}

export function redisVersion(): string {
  const out = spawnSync(REDIS_BIN, ['--version'], { encoding: 'utf8' }).stdout
  return /v=([0-9.]+)/.exec(out)?.[1] ?? 'unknown'
}

type Reply = string | number | null | Reply[] | Error

class RespParser {
  #buf = Buffer.alloc(0)
  push(chunk: Buffer): void { this.#buf = Buffer.concat([this.#buf, chunk]) }

  /** Returns a parsed reply, or undefined when more bytes are needed. */
  next(): { value: Reply } | undefined {
    const r = this.#parse(0)
    if (!r) return undefined
    this.#buf = this.#buf.subarray(r.end)
    return { value: r.value }
  }

  #line(at: number): { text: string; end: number } | undefined {
    const i = this.#buf.indexOf('\r\n', at)
    if (i < 0) return undefined
    return { text: this.#buf.toString('utf8', at + 1, i), end: i + 2 }
  }

  #parse(at: number): { value: Reply; end: number } | undefined {
    if (at >= this.#buf.length) return undefined
    const type = String.fromCharCode(this.#buf[at]!)
    const line = this.#line(at)
    if (!line) return undefined
    switch (type) {
      case '+': return { value: line.text, end: line.end }
      case '-': return { value: new Error(line.text), end: line.end }
      case ':': return { value: Number(line.text), end: line.end }
      case '$': {
        const len = Number(line.text)
        if (len < 0) return { value: null, end: line.end }
        if (this.#buf.length < line.end + len + 2) return undefined
        return {
          value: this.#buf.toString('utf8', line.end, line.end + len),
          end: line.end + len + 2,
        }
      }
      case '*': {
        const n = Number(line.text)
        if (n < 0) return { value: null, end: line.end }
        const items: Reply[] = []
        let end = line.end
        for (let k = 0; k < n; k++) {
          const item = this.#parse(end)
          if (!item) return undefined
          items.push(item.value)
          end = item.end
        }
        return { value: items, end }
      }
      default:
        throw new Error('Unsupported RESP type ' + type)
    }
  }
}

export class RespClient implements RedisAtomicClient {
  readonly #socket: net.Socket
  readonly #parser = new RespParser()
  readonly #pending: Array<{ ok: (v: unknown) => void; fail: (e: Error) => void }> = []
  #closed: Error | undefined

  private constructor(socket: net.Socket) {
    this.#socket = socket
    socket.on('data', chunk => {
      this.#parser.push(chunk)
      for (let r = this.#parser.next(); r; r = this.#parser.next()) {
        const waiter = this.#pending.shift()
        if (!waiter) continue
        if (r.value instanceof Error) waiter.fail(r.value)
        else waiter.ok(r.value)
      }
    })
    const fail = (e: Error) => {
      this.#closed = e
      for (const w of this.#pending.splice(0)) w.fail(e)
    }
    socket.on('error', fail)
    socket.on('close', () => fail(new Error('Redis connection closed')))
  }

  static connect(port: number, host = '127.0.0.1'): Promise<RespClient> {
    return new Promise((resolve, reject) => {
      const s = net.createConnection({ port, host })
      s.setNoDelay(true)
      s.once('connect', () => resolve(new RespClient(s)))
      s.once('error', reject)
    })
  }

  sendCommand(command: readonly string[]): Promise<unknown> {
    if (this.#closed) return Promise.reject(this.#closed)
    let frame = '*' + command.length + '\r\n'
    for (const part of command) {
      frame += '$' + Buffer.byteLength(part) + '\r\n' + part + '\r\n'
    }
    return new Promise((ok, fail) => {
      this.#pending.push({ ok, fail })
      this.#socket.write(frame)
    })
  }

  close(): void { this.#socket.destroy() }
}

export async function freePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const srv = net.createServer()
    srv.once('error', reject)
    srv.listen(0, '127.0.0.1', () => {
      const port = (srv.address() as net.AddressInfo).port
      srv.close(() => resolve(port))
    })
  })
}

export type RedisProcess = {
  port: number
  dir: string
  proc: ChildProcess
  /** SIGKILL: simulates a crash with no graceful shutdown/persistence flush. */
  crash(): Promise<void>
  /** Remove the data directory. */
  cleanup(): void
}

async function waitForPing(port: number, timeoutMs = 10_000): Promise<void> {
  const deadline = Date.now() + timeoutMs
  for (;;) {
    try {
      const c = await RespClient.connect(port)
      try {
        // A restarted server may still be loading the AOF/RDB.
        if ((await c.sendCommand(['PING'])) === 'PONG') return
      } catch { /* LOADING */ } finally { c.close() }
    } catch { /* not listening yet */ }
    if (Date.now() > deadline) throw new Error('redis-server did not start on ' + port)
    await new Promise(r => setTimeout(r, 50))
  }
}

export async function startRedis(opts: {
  args?: string[]
  dir?: string
  port?: number
} = {}): Promise<RedisProcess> {
  const port = opts.port ?? await freePort()
  const dir = opts.dir ?? mkdtempSync(join(tmpdir(), 'reputation-redis-'))
  const proc = spawn(REDIS_BIN, [
    '--port', String(port),
    '--bind', '127.0.0.1',
    '--dir', dir,
    '--save', '',            // no automatic RDB snapshots unless a test asks
    '--appendonly', 'no',
    '--protected-mode', 'yes',
    '--maxmemory-policy', 'noeviction',
    ...(opts.args ?? []),
  ], { stdio: ['ignore', 'ignore', 'pipe'] })
  await waitForPing(port)
  return {
    port,
    dir,
    proc,
    crash: () => new Promise<void>(resolve => {
      if (proc.exitCode !== null || proc.signalCode !== null) return resolve()
      proc.once('exit', () => resolve())
      proc.kill('SIGKILL')
    }),
    cleanup: () => rmSync(dir, { recursive: true, force: true }),
  }
}

/**
 * Forwards a replica's replication connection to the primary. When frozen,
 * bytes in both directions are dropped (a partition), so writes accepted by
 * the primary never reach the replica.
 */
export class FreezableProxy {
  frozen = false
  readonly #server: net.Server
  readonly #sockets = new Set<net.Socket>()
  readonly port: number
  // No TS parameter properties: this file is also loaded via Node type stripping.
  private constructor(server: net.Server, port: number) {
    this.#server = server
    this.port = port
  }

  static async start(targetPort: number): Promise<FreezableProxy> {
    const port = await freePort()
    let proxy!: FreezableProxy
    const server = net.createServer(client => {
      const upstream = net.createConnection({ port: targetPort, host: '127.0.0.1' })
      for (const s of [client, upstream]) {
        proxy.#sockets.add(s)
        s.on('error', () => { client.destroy(); upstream.destroy() })
        s.on('close', () => { client.destroy(); upstream.destroy() })
      }
      client.on('data', d => { if (!proxy.frozen) upstream.write(d) })
      upstream.on('data', d => { if (!proxy.frozen) client.write(d) })
    })
    await new Promise<void>(r => server.listen(port, '127.0.0.1', () => r()))
    proxy = new FreezableProxy(server, port)
    return proxy
  }

  close(): void {
    for (const s of this.#sockets) s.destroy()
    this.#server.close()
  }
}

export async function waitFor(
  check: () => Promise<boolean>, timeoutMs = 10_000, what = 'condition',
): Promise<void> {
  const deadline = Date.now() + timeoutMs
  while (!(await check())) {
    if (Date.now() > deadline) throw new Error('Timed out waiting for ' + what)
    await new Promise(r => setTimeout(r, 50))
  }
}
