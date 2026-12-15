---
"hono-dpop": patch
---

No breaking changes. Close replay and crash gaps found in a post-release review:

- A proof was accepted during the last second of its `iatTolerance` window after its `jti` had already been forgotten, so it could be replayed (memory, Durable Objects) or wrongly refused (Redis). The `jti` is now kept through the end of that second.
- The `clock` option now reaches the replay cache: the time left is measured on `clock` and passed to the store as a wall-clock expiry. A skewed `clock` used to disable replay protection in `memoryNonceStore` and make `redisStore` refuse every proof.
- `memoryNonceStore` no longer evicts a live `jti` when it reaches `maxSize` (anyone with their own key could flood it and then replay a captured proof). A full store sweeps expired entries and otherwise refuses new proofs with a `jti_replay` 401.
- RSA `jwk.n` with leading zero octets is rejected (RFC 7518 §6.3.1.1). Padding let a 1024-bit key pass the 2048-bit minimum and made PS256/384/512 verification throw a 500.
