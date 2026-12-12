# ADR 0013 — Mandatory consume-acknowledgement gate and Redis durability guard

- Date: 2026-12-12
- Status: **Proposed — implemented on a draft branch, pending owner review.** Not merged, not deployed.
- Builds on: ADR 0012 (measured replay via RDB restart and via replica failover), ADR 0011 section B, issue #13
- Branch: `security/redis-consume-ack-gate`, stacked on `test/real-redis-multiprocess` (PR #23)

## Decision

From ADR 0012 section D we implement **option 1 now**, because it closes both measured replay paths without new infrastructure. Options 2 (transactional store) and 3 (idempotent downstream record) remain open follow-ups.

1. **`consumeAck` is a required store option** `{ minReplicas, timeoutMs }`. There is no default. Bounds: `0 ≤ minReplicas ≤ 16`, `1 ≤ timeoutMs ≤ 5000`.
2. **After every successful consume** (`GETDEL` or the session-bound Lua delete) with `minReplicas > 0`, the store sends `WAIT minReplicas timeoutMs`. If fewer replicas acknowledge, or `WAIT` errors, **the request is rejected**. The state is already deleted on the primary, so a retry against the same primary cannot succeed. A replica that missed the delete may still hold the state, but it was never accepted, so at most one acceptance can follow.
3. No `WAIT` is sent when nothing was consumed (unknown state, expired state, wrong session).
4. **`assertRedisDurabilityConfig(client)`** is a startup guard that fails closed unless `appendonly=yes`, `appendfsync=always` and `maxmemory-policy=noeviction`. It also fails if `CONFIG GET` is unavailable (common on managed Redis). In that case the equivalent guarantees must be verified with the provider; the check must not be silently bypassed.
5. `minReplicas = 0` is permitted **only** for a single node that passes the durability guard. With replica-based failover it is a documented unsafe configuration (still covered by a test that shows the replay).

## Evidence (real redis-server 7.0.15)

- Partitioned replication: the consume on the primary is **rejected**; after the primary crashes and the replica is promoted, the resurrected state is accepted **exactly once** (3 concurrent attempts) once a replica acknowledges, and never again.
- Healthy replica: consume accepted, replay rejected.
- RDB-only server and AOF `everysec` server are refused by the durability guard; AOF `always` + `noeviction` is accepted, and consumed state survives SIGKILL + restart.
- Command-model unit tests: ack accepted, ack short or failed rejects without a later second acceptance, no `WAIT` without a consume, policy mandatory and bounded, guard rejects each weaker setting.
- Full suite 193/193 locally. Real-Redis file 15/15 consecutive runs after a test-only liveness fix (see below). No leftover processes.

**Flake found and fixed during this work:** right after a replica attaches, `WAIT 1 500` sometimes returned 0 because the replica had not started acknowledging. The gate then rejected, giving 0 acceptances. That is the safe direction, but the test expected exactly 1. The test now waits until the replica demonstrably acknowledges a probe write. No production change.

## Consequences

- **Availability cost:** while no replica acknowledges (during failover, a partition or a slow replica), every consume is rejected and the user must restart the flow. This is intentional fail-closed behaviour.
- **Latency:** each successful consume waits for at least one replica round-trip.
- **Breaking API change:** every construction of a Redis store must pass `consumeAck`.

## Not solved by this ADR

- `WAIT` does not make Redis strongly consistent. Automatic failover (Sentinel, Cluster, managed services) can in some orderings promote a replica that lacks an acknowledged write. That case is not tested here: failover was manual (`REPLICAOF NO ONE`).
- `WAITAOF` (Redis ≥ 7.2, local and replica fsync acknowledgement) is not used; the tested version is 7.0.15.
- Option 3 (durable record of accepted presentation/issuance identifiers for idempotent downstream effects) and option 2 (transactional store) remain open. Option 3 is the recommended next hardening step once a durable database is chosen.
- TLS, ACL, ambiguous client timeouts, load and KMS rotation are still unverified (see ADR 0012 section E).
