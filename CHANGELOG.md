# hono-dpop

## 0.4.3

### Patch Changes

- [#110](https://github.com/paveg/hono-dpop/pull/110) [`1cba2bd`](https://github.com/paveg/hono-dpop/commit/1cba2bdd205ded9975719fdf5f4d667851a1ffe0) Thanks [@paveg](https://github.com/paveg)! - No breaking changes.
  
  - With `nonceProvider` set, a handler that returned a `fetch()` response or `Response.redirect()` got a 500, because the `DPoP-Nonce` header was written to immutable headers. The response now goes out with the header.
  - A full `memoryNonceStore` no longer walks every entry on each request: it waits until an entry can have expired.
  - Decoding the proof is faster, most of all for RSA keys.

## 0.4.2

### Patch Changes

- [`5d0c4d0`](https://github.com/paveg/hono-dpop/commit/5d0c4d0454f36045bcd3648811a078c2f77d935b) Thanks [@paveg](https://github.com/paveg)! - No breaking changes for valid settings. Security fix: a `NaN` setting turned replay protection off without an error.
  
  - `dpop()` throws a `TypeError` when `iatTolerance`, `jtiTtl`, `maxProofSize` or `maxAccessTokenSize` is not a non-negative number. With `iatTolerance: NaN` or `jtiTtl: NaN` (for example `Number()` of an unset environment variable), a captured proof could be used again.
  - The number options of the stores and of `memoryNonceProvider` (`maxSize`, `sweepInterval`, `rotateAfter`, `ttl`, `raceWindowMs`, `defaultTtl`) throw in the same way.
  - A `clock` that returns `NaN` gets every proof refused with a 401. It used to make every proof fresh.
  
  A numeric string such as `"60"` throws too: convert it with `Number()`. The types never allowed one, and in 0.4 it kept every `jti` almost forever, which filled the memory store and made Cloudflare KV fail. `Infinity` is still accepted.

## 0.4.1

### Patch Changes

- [#102](https://github.com/paveg/hono-dpop/pull/102) [`4425cd6`](https://github.com/paveg/hono-dpop/commit/4425cd6e0091cdfdcdcbd68eab65d32caa1e8749) Thanks [@paveg](https://github.com/paveg)! - Reject RSA proof keys whose public exponent `e` is longer than 4 bytes, and make `memoryNonceProvider` drop a nonce after two idle rotation periods instead of keeping it as the previous nonce.

## 0.4.0

### Minor Changes

- [#96](https://github.com/paveg/hono-dpop/pull/96) [`019507b`](https://github.com/paveg/hono-dpop/commit/019507bb870bf2451dbed017dca1bde9576273a0) Thanks [@paveg](https://github.com/paveg)! - No breaking changes. Fixes in proof verification and the Redis store:
  
  - `redisStore` now works with ioredis and @upstash/redis as documented. ioredis is driven through `call("SET", key, "1", "EX", ttl, "NX")`, and the options object carries both `{ NX, EX }` (node-redis) and `{ nx, ex }` (@upstash/redis). Before, @upstash/redis ignored `NX` and accepted every replayed proof, and ioredis failed the `SET`. New exported types: `IORedisClientLike`, `UpstashRedisClientLike`, `RedisStoreClient`, `RedisStoreClientOptions`.
  - `redisStore` no longer caps entries at 300 seconds by default; an entry lives until its proof can no longer be accepted. `ttl` is now an optional ceiling.
  - The replay cache keeps a `jti` until at least `iat + iatTolerance`, even when `jtiTtl` is shorter, so a proof cannot be replayed while it is still acceptable.
  - A proof whose `jwk` Web Crypto refuses to import (a point off the curve, a `jwk.alg` or `use` that disagrees) is now a 401 `invalid_dpop_proof` instead of a 500.
  - A proof with a `crit` header is rejected (RFC 7515 §4.1.11).
  - `DPoPProofError` has `getResponse()`, so `assertJktBinding` thrown in a route answers 401 with `WWW-Authenticate` through Hono's default error handler instead of 500.
  - The built-in error body (used without hono-problem-details) now holds only `type`, `title`, `status`, `detail` and `code`, the same as with hono-problem-details. `wwwAuthError`, `wwwAuthExtras` and `additionalHeaders` were already sent as headers.
  - The npm package no longer ships source maps, like hono.
  - `hono-problem-details` is no longer an optional peer dependency and is never imported. Error responses are the same whether or not it is installed, as they already were after the body change above.

### Patch Changes

- [#98](https://github.com/paveg/hono-dpop/pull/98) [`9e076b9`](https://github.com/paveg/hono-dpop/commit/9e076b9fa813a33ef3b41a78b728a9659072a385) Thanks [@paveg](https://github.com/paveg)! - No breaking changes. Close replay and crash gaps found in a post-release review:
  
  - A proof was accepted during the last second of its `iatTolerance` window after its `jti` had already been forgotten, so it could be replayed (memory, Durable Objects) or wrongly refused (Redis). The `jti` is now kept through the end of that second.
  - The `clock` option now reaches the replay cache: the time left is measured on `clock` and passed to the store as a wall-clock expiry. A skewed `clock` used to disable replay protection in `memoryNonceStore` and make `redisStore` refuse every proof.
  - `memoryNonceStore` no longer evicts a live `jti` when it reaches `maxSize` (anyone with their own key could flood it and then replay a captured proof). A full store sweeps expired entries and otherwise refuses new proofs with a `jti_replay` 401.
  - RSA `jwk.n` with leading zero octets is rejected (RFC 7518 §6.3.1.1). Padding let a 1024-bit key pass the 2048-bit minimum and made PS256/384/512 verification throw a 500.

## 0.3.0

### Minor Changes

- [#27](https://github.com/paveg/hono-dpop/pull/27) [`e8d79e6`](https://github.com/paveg/hono-dpop/commit/e8d79e6b6d9236f7c9b06aed0905c0a40b8891da) Thanks [@paveg](https://github.com/paveg)! - Drop Node.js 20 support; require Node.js 22 or newer.

  Node.js 20 reached end-of-life on 2026-04-30. The `engines.node` field has
  been bumped from `>=20` to `>=22`, and the CI matrix no longer tests against
  Node 20. Consumers still on Node 20 will see an `EBADENGINE` warning from
  npm/pnpm on install — upgrade to Node 22 LTS or Node 24.

  Also bumps `pnpm/action-setup` in CI workflows from v4 to v6.

## 0.2.1

### Patch Changes

- [#24](https://github.com/paveg/hono-dpop/pull/24) [`2df7423`](https://github.com/paveg/hono-dpop/commit/2df74232839c46257da5ab656d3f88cd2c5c000e) Thanks [@paveg](https://github.com/paveg)! - Internal release. No user-visible behavior change — published artifacts
  (`dist/`) are byte-equivalent for the public API surface.

  Aggregates dev-only work since `0.2.0`:

  - Migrate to Biome 2 (`@biomejs/biome` 1.9 → 2.4)
  - Refresh CI action versions: `actions/checkout` v6, `actions/setup-node` v6, `codecov/codecov-action` v6
  - Refresh dev dependencies (vitest, tsup, typescript transitive ranges)
  - Sync threat model with shipped features (size limits, nonce provider, jkt-binding helpers, clock injection)
  - Add ADRs 0005-0008 documenting post-launch design decisions
  - Add boundary test pinning `htm` case-sensitivity per RFC 9110 §9.1

## 0.2.0

### Minor Changes

- [#15](https://github.com/paveg/hono-dpop/pull/15) [`cfe8941`](https://github.com/paveg/hono-dpop/commit/cfe89415720c1cae6b49a9fa95437ce8b974325d) Thanks [@paveg](https://github.com/paveg)! - Tighten JWK validation and accept the RFC 9758 `Ed25519` JWS algorithm identifier:

  - Enforce RSA modulus length in 2048-4096 bit range. Defends against DoS amplification via giant moduli (16384-bit) causing slow signature verification, and against weak keys (1024-bit and below) being accepted.
  - Use own-property check for private-field detection (`Object.hasOwnProperty.call` rather than `in`) so a polluted `Object.prototype` cannot cause spurious rejection of valid public JWKs.
  - Accept `alg: "Ed25519"` (RFC 9758 fully-specified algorithm identifier) in addition to `alg: "EdDSA"` (RFC 8037). Both use the same Ed25519 crypto; verifiers should accept both for forward compatibility with newer DPoP clients. `assertAlgMatchesJwk` now requires `kty: "OKP"` AND `crv: "Ed25519"` for both alg names (was only checking `kty`).

- [#17](https://github.com/paveg/hono-dpop/pull/17) [`771a2a3`](https://github.com/paveg/hono-dpop/commit/771a2a37ad60fa07d240c344ecd7d81fa9d7f134) Thanks [@paveg](https://github.com/paveg)! - `memoryNonceStore()` now defaults `maxSize` to 100,000 entries (was previously unbounded). This prevents OOM under unique-jti flood without an explicit `maxSize` option.

  **Migration**: callers who relied on unbounded growth must now set `memoryNonceStore({ maxSize: <very large number> })` explicitly. Most callers will not need to change anything — the default is sized for typical workloads (peak ~333 jti/sec sustained for 5 minutes).

### Patch Changes

- [#16](https://github.com/paveg/hono-dpop/pull/16) [`ff38445`](https://github.com/paveg/hono-dpop/commit/ff38445df9f1bfaa8fff592ecf65afac2db98966) Thanks [@paveg](https://github.com/paveg)! - Middleware input-boundary hardening:

  - Always call `nonceProvider.isValid` even when the proof's `nonce` claim is missing, removing a small timing oracle that distinguished "missing nonce" from "invalid nonce".
  - Validate the `algorithms` option at factory time: passing an unsupported value (e.g. via a TypeScript escape hatch) now throws synchronously instead of silently being ignored at request time.

- [#14](https://github.com/paveg/hono-dpop/pull/14) [`e1a6fcc`](https://github.com/paveg/hono-dpop/commit/e1a6fcc9dc9e9add4fe867e4de2cb599c9558a7f) Thanks [@paveg](https://github.com/paveg)! - Add boundary tests asserting that `parseProof` tolerates extra JWS header fields (such as `kid`, `x5c`, `cty`) alongside the required `typ` / `alg` / `jwk`. No behavior change — these tests pin the existing tolerance as a contract so future tightening is a deliberate decision.

## 0.1.0

### Minor Changes

- [`2b694a4`](https://github.com/paveg/hono-dpop/commit/2b694a42caf844d80e94a443a9d1dc6730b3637f) Thanks [@paveg](https://github.com/paveg)! - Initial release.

  DPoP (RFC 9449) proof-of-possession middleware for Hono. Validates the
  DPoP proof JWT (signature, htm/htu/iat, jti replay), supports
  server-issued nonces (RFC 9449 §8), optional ath binding to bearer
  access tokens, and cnf.jkt thumbprint verification. Web Crypto only —
  no jose, no native deps. Runs on Node.js ≥20, Cloudflare Workers,
  Deno, Bun.

  Algorithms: ES256/384/512, RS256/384/512, PS256/384/512, EdDSA.
  `none` and HS\* rejected.

  Store backends: memory (in-process), Redis (BYO client), Cloudflare KV,
  Cloudflare D1, Durable Objects.

  RFC 9457 Problem Details errors with optional auto-detection of
  hono-problem-details. Pluggable: nonceStore, nonceProvider, algorithms,
  iatTolerance, jtiTtl, getRequestUrl, getAccessToken, requireAccessToken,
  maxProofSize, maxAccessTokenSize, clock, htuComparison, allowFutureIat,
  onError.
