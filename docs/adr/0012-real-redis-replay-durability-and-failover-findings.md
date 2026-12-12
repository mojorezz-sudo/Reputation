# ADR 0012 — Real Redis replay storage: multi-process, durability and failover findings

- Date: 2026-12-12
- Status: **Proposed.** Findings are measured; the mitigation choice in section D is NOT decided and NOT implemented.
- Builds on: ADR 0011 section B (atomic replay storage), issue #13 (production gate)
- Branch: `test/real-redis-multiprocess`, stacked on PR #21 (`sprint-2/sd-jwt-vc-and-atomic-stores`)
- Evidence: `test/redis-real.integration.test.ts`, `test/support/real-redis.ts`, `test/support/redis-take-worker.mjs`

## A. Context

ADR 0011 stated that the Redis stores had only been tested against a deterministic command model, and that a consumed one-time state might reappear after a failover. This ADR records what happens against **genuine `redis-server` processes** running the unchanged production store code (`src/storage/redis-atomic.ts`).

Environment measured locally: Redis 7.0.15 (Ubuntu 24.04 package), Node 22 with type stripping for the worker processes. CI runs the same tests on `ubuntu-latest` with Node 24 in a separate `real-redis` job, where `REQUIRE_REAL_REDIS=1` makes a missing `redis-server` a failure instead of a skip.

The harness adds no production dependency: a minimal test-only RESP2 client implements `RedisAtomicClient`. `@types/node` (exact pin) was added as a devDependency for the test harness only; `src/` still does not reference Node globals.

## B. Results

| # | Scenario (real redis-server) | Result |
|---|---|---|
| 1 | Single instance: save, wrong-session probe, consume, replay | Safe. Wrong session does not burn the nonce; second consume returns nothing. |
| 2 | Stored data at rest | Key is `namespace:kind:<sha256 hex>`; the value does not contain the nonce, wallet address, session ID or issuer URL in plaintext. PTTL matches the requested lifetime. |
| 3 | Real TTL expiry | Fails closed. |
| 4 | Redis process down | `save` and `take` throw; no local fallback. |
| 5 | 8 independent Node **processes**, each with its own connection, race to consume a session-bound nonce (Lua `EVAL`), 5 rounds | Exactly one winner every round. |
| 6 | 6 wrong-session processes race the legitimate holder | None consume; legitimate holder still succeeds afterwards. |
| 7 | 8 processes race on `GETDEL` (OpenID4VP state), 5 rounds | Exactly one winner every round. |
| 8 | AOF `appendfsync always`, SIGKILL right after consume, restart on same data dir | Safe. Consumed state stays consumed; an unconsumed control state survives, proving the data was reloaded. |
| 9 | **RDB-only** persistence: snapshot while unconsumed, consume, SIGKILL, restart | **UNSAFE — replay.** The snapshot resurrects the consumed state and it is accepted a second time. |
| 10 | **Async replication + failover**: replication link partitioned, consume on primary, primary dies, replica promoted | **UNSAFE — replay.** The promoted replica still holds the state and accepts it again. `WAIT 1` after the consume returned `0`, i.e. the risk was detectable at consume time. |
| 11 | Same as 10, but the consume is acknowledged by `WAIT 1` before the primary dies | Safe in this scenario. |

The suite passed 5/5 consecutive local runs with no leftover `redis-server` processes.

Tests 9 and 10 are named **"KNOWN UNSAFE"** and assert that the replay *succeeds today*. They are regression markers: when a mitigation lands they must be changed to assert rejection.

## C. Interpretation

- **Atomicity holds** on a single real primary across OS processes. The command-model assumptions from ADR 0011 were correct for this part.
- **Durability and failover do not hold by default.** A successful `GETDEL`/Lua delete on the primary is not a durable, replicated fact. Any configuration that can restart from an older snapshot, or promote a replica that missed the delete, can accept the same one-time state twice within its TTL (at most 10 minutes).
- `appendfsync always` protects against single-node crash resurrection but costs write latency and does not address replication.
- `WAIT` gives a useful signal but, per Redis documentation, does not make Redis strongly consistent: an automatic failover (Sentinel/Cluster) can in some orderings still promote a replica that lacks an acknowledged write. Test 11 shows only that a promoted replica which *did* receive the delete is safe.

## D. Options (decision pending owner)

1. **Redis with acknowledgement gate.** After every consume, require `WAIT <n> <timeout>` (and `WAITAOF` on Redis ≥ 7.2) to reach the configured count; if not reached, **reject the request** (the state is already gone on the primary, so this fails closed). Require AOF `always` and `noeviction`. Remaining risk: failover ordering corner cases; must be tested with the actual Sentinel/managed-Redis product.
2. **Transactional durable store for one-time security state** (e.g. PostgreSQL with synchronous replication, consume via a single `DELETE … RETURNING`). Stronger consistency semantics; higher latency and operational cost. Redis could remain for non-security caching.
3. **Defence in depth regardless of 1 or 2:** make the downstream effect idempotent by persisting the accepted presentation/issuance identifier (e.g. KB-JWT `jti`/nonce hash) in the durable store, so a resurrected state cannot create a second session or a second credential.

Recommendation for discussion: option 2 or option 1, **plus** option 3. This ADR does not change production code.

## E. Still NOT verified

- TLS, AUTH/ACL, least-privilege command set (`EVAL`, `GETDEL`, `SET`, `WAIT`).
- Automatic failover with Sentinel, Redis Cluster or a managed Redis service (here failover was triggered manually with `REPLICAOF NO ONE`).
- `appendfsync everysec` loss window (not deterministically testable here; assume up to ~1 s of consumes may be lost).
- Ambiguous outcomes: client timeout or disconnect after the server executed the consume (expected to fail closed, not yet tested).
- Load/latency, eviction pressure, clock drift, KMS-backed key provisioning and rotation.
- Redis ≥ 7.2 `WAITAOF`; the tested package is 7.0.15.
