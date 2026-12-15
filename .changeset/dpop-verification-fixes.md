---
"hono-dpop": minor
---

No breaking changes. Fixes in proof verification and the Redis store:

- `redisStore` now works with ioredis and @upstash/redis as documented. ioredis is driven through `call("SET", key, "1", "EX", ttl, "NX")`, and the options object carries both `{ NX, EX }` (node-redis) and `{ nx, ex }` (@upstash/redis). Before, @upstash/redis ignored `NX` and accepted every replayed proof, and ioredis failed the `SET`. New exported types: `IORedisClientLike`, `UpstashRedisClientLike`, `RedisStoreClient`, `RedisStoreClientOptions`.
- `redisStore` no longer caps entries at 300 seconds by default; an entry lives until its proof can no longer be accepted. `ttl` is now an optional ceiling.
- The replay cache keeps a `jti` until at least `iat + iatTolerance`, even when `jtiTtl` is shorter, so a proof cannot be replayed while it is still acceptable.
- A proof whose `jwk` Web Crypto refuses to import (a point off the curve, a `jwk.alg` or `use` that disagrees) is now a 401 `invalid_dpop_proof` instead of a 500.
- A proof with a `crit` header is rejected (RFC 7515 §4.1.11).
- `DPoPProofError` has `getResponse()`, so `assertJktBinding` thrown in a route answers 401 with `WWW-Authenticate` through Hono's default error handler instead of 500.
- The built-in error body (used without hono-problem-details) now holds only `type`, `title`, `status`, `detail` and `code`, the same as with hono-problem-details. `wwwAuthError`, `wwwAuthExtras` and `additionalHeaders` were already sent as headers.
- The npm package no longer ships source maps, like hono.
- `hono-problem-details` is no longer an optional peer dependency and is never imported. Error responses are the same whether or not it is installed, as they already were after the body change above.
