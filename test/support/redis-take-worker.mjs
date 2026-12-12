// Child process for the multi-process real-Redis race test.
// Runs the PRODUCTION store code in a separate Node process with its own
// Redis connection, waits for a 'go' signal, then attempts one consume.
import { RespClient } from './real-redis.ts'
import {
  RedisIssuanceSessionStore,
  RedisOpenId4VpTransactionStore,
} from '../../src/storage/redis-atomic.ts'

const hex = s => Uint8Array.from(Buffer.from(s, 'hex'))
const env = process.env
const encryptionKey = await crypto.subtle.importKey(
  'raw', hex(env.ENC_KEY_HEX), { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
)
const sessionBindingKey = await crypto.subtle.importKey(
  'raw', hex(env.MAC_KEY_HEX), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
)
const redis = await RespClient.connect(Number(env.REDIS_PORT))
const base = {
  redis, namespace: env.NAMESPACE, encryptionKey, sessionBindingKey,
  consumeAck: { minReplicas: 0, timeoutMs: 100 }, // single node in the race tests
}

process.send({ ready: true })
process.on('message', async msg => {
  if (msg?.go !== true) return
  let result
  try {
    if (env.KIND === 'issue') {
      const store = new RedisIssuanceSessionStore(base)
      const got = await store.take(env.TOKEN, env.SESSION)
      result = { took: got !== undefined }
    } else {
      const issuerKey = { type: 'public' } // resolver output only needs to be truthy here
      const store = new RedisOpenId4VpTransactionStore({ ...base, resolveIssuerKey: () => issuerKey })
      const got = await store.take(env.TOKEN)
      result = { took: got !== undefined }
    }
  } catch (e) {
    result = { error: String(e?.message ?? e) }
  }
  process.send(result, () => { redis.close(); process.exit(0) })
})
