<div align="center">

# hono-dpop

**DPoP ([RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) proof-of-possession middleware for [Hono](https://hono.dev).**<br>
A stolen access token is useless without the private key that signs each request.

[![npm](https://img.shields.io/npm/v/hono-dpop)](https://www.npmjs.com/package/hono-dpop)
[![npm downloads](https://img.shields.io/npm/dw/hono-dpop)](https://www.npmjs.com/package/hono-dpop)
[![CI](https://github.com/paveg/hono-dpop/actions/workflows/ci.yml/badge.svg)](https://github.com/paveg/hono-dpop/actions/workflows/ci.yml)
[![bundle size](https://img.shields.io/bundlephobia/minzip/hono-dpop)](https://bundlephobia.com/package/hono-dpop)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Install](#install) · [Quick start](#quick-start) · [Binding the token](#binding-the-access-token) ·
[Stores](#stores) · [Options](#options) · [Errors](#error-responses) · [Guide](docs/guide.md)

</div>

## Why hono-dpop

A bearer token works for whoever holds it. With DPoP, the client signs a short proof JWT for every
request with its own key, and the access token is bound to that key. This middleware is the
resource-server side: it checks the `DPoP` header and tells your handler which key signed it.

|  |  |
| --- | --- |
| 🔏 **Checks every proof** | Signature against the embedded JWK, `typ`, `alg`, `htm`, `htu` and `iat`, as RFC 9449 §4.3 lists them. |
| 🔁 **Stops replays** | Each `jti` is accepted once, in memory, Redis, Cloudflare KV, D1 or Durable Objects. |
| 🔗 **Binds the token** | Checks the proof's `ath` against `Authorization: DPoP <token>`, and gives you the key thumbprint to compare with `cnf.jkt`. |
| 🎟️ **Server nonces** | Optional `use_dpop_nonce` challenges (RFC 9449 §8) with rotation. |
| 🧾 **Standard errors** | RFC 9457 Problem Details bodies with the RFC 9449 `WWW-Authenticate: DPoP` header. |
| 🪶 **Runs anywhere** | Web Crypto only, no runtime dependencies. Cloudflare Workers, Deno, Bun and Node.js. |

## Install

```sh
npm install hono-dpop   # or: pnpm add / bun add / deno add npm:hono-dpop
```

| Requirement | Version |
| --- | --- |
| Hono | `>=4.13.7` (Hono 4 and Hono 5 are tested in CI) |
| Node.js | `>=22` (CI runs 22, 24 and 26) |
| TypeScript | 5.0 or later. The published types are checked against 5.0 through 7.0 in CI. |

## Quick start

```ts
import { Hono } from "hono";
import { type DPoPEnv, dpop } from "hono-dpop";
import { memoryNonceStore } from "hono-dpop/stores/memory";

const app = new Hono<DPoPEnv>();

app.use("/api/*", dpop({ nonceStore: memoryNonceStore(), requireAccessToken: true }));

app.get("/api/me", (c) => {
	const proof = c.get("dpop")!;
	// proof.jkt is the SHA-256 thumbprint of the key that signed this request.
	return c.json({ boundKey: proof.jkt });
});
```

```sh
# No proof
curl -i https://api.example.com/api/me
# 401  WWW-Authenticate: DPoP error="invalid_dpop_proof", algs="ES256 ..."

# The same proof twice
curl -i -H "DPoP: $PROOF" -H "Authorization: DPoP $TOKEN" https://api.example.com/api/me
# 200 {"boundKey":"0ZcOCORZNYy..."}
curl -i -H "DPoP: $PROOF" -H "Authorization: DPoP $TOKEN" https://api.example.com/api/me
# 401 {"code":"JTI_REPLAY",…}
```

Behind a reverse proxy, pass `getRequestUrl` so `htu` is compared with the URL the client used.

To see both sides, [examples/quickstart.ts](examples/quickstart.ts) signs proofs with Web Crypto,
answers a nonce challenge and gets a replay refused: `pnpm build && node examples/quickstart.ts`.

## Binding the access token

The middleware checks the proof, not the token. Verify the token with your own JWT or introspection
code, then compare its `cnf.jkt` claim with the proof's key. `assertJktBinding` throws a
`DPoPProofError`, which Hono answers with the same 401 the middleware sends:

```ts
import { assertJktBinding } from "hono-dpop";

app.get("/api/orders", async (c) => {
	// Your access-token verifier; it returns the token's claims, including cnf.jkt.
	const claims = await verifyMyAccessToken(c.req.header("Authorization"));
	assertJktBinding(claims, c.get("dpop")!.jkt);
	return c.json({ orders: [] });
});
```

`verifyJktBinding` is the same check returning a boolean.

## Stores

The `nonceStore` remembers each `jti` until its proof can no longer be accepted.

| Store | Import | Consistency | Best for |
| --- | --- | --- | --- |
| Memory | `hono-dpop/stores/memory` | per process | development, a single instance |
| Redis | `hono-dpop/stores/redis` | strong (`SET NX EX`) | several instances; ioredis, node-redis or @upstash/redis |
| Cloudflare D1 | `hono-dpop/stores/cloudflare-d1` | strong (`INSERT OR IGNORE`) | Workers, strict once-only |
| Durable Objects | `hono-dpop/stores/durable-objects` | strong (single writer) | Workers, per-tenant isolation |
| Cloudflare KV | `hono-dpop/stores/cloudflare-kv` | eventual | Workers that tolerate a rare replay |

The memory store holds at most `maxSize` jtis (default 100,000). When all of them are still live it
refuses new proofs rather than forget one, because a forgotten `jti` can be replayed. The trade-off:
anyone can mint valid proofs with their own key, so a flood can fill the store and get legitimate
requests refused until entries expire. Use it in development or on one instance, and use Redis, D1
or Durable Objects in production.

```ts
import Redis from "ioredis";
import { dpop } from "hono-dpop";
import { redisStore } from "hono-dpop/stores/redis";

app.use("/api/*", dpop({ nonceStore: redisStore({ client: new Redis(process.env.REDIS_URL!) }) }));
```

Each store's options, purging and writing your own store: [guide](docs/guide.md#stores).

## Options

| Option | Default | What it does |
| --- | --- | --- |
| `nonceStore` | required | Where seen `jti` values are kept |
| `requireAccessToken` | `false` | Reject requests without `Authorization: DPoP <token>` |
| `algorithms` | all supported | Allowed `alg` values: ES256/384/512, RS256/384/512, PS256/384/512, EdDSA, Ed25519 |
| `iatTolerance` | `60` | Seconds `iat` may differ from the server clock |
| `jtiTtl` | `300000` | Milliseconds a `jti` is kept after `iat` (never less than `iatTolerance`) |
| `getRequestUrl` | `c.req.url` | The URL `htu` must match (set it behind a proxy) |
| `getAccessToken` | `Authorization: DPoP` | Where the access token comes from |
| `nonceProvider` | none | Server nonces (RFC 9449 §8); `memoryNonceProvider()` or your own |
| `onError` | Problem Details | Build your own error response |
| `maxProofSize` / `maxAccessTokenSize` | `8192` / `4096` | Byte limits checked before any decoding |
| `htuComparison` | `"strict"` | `"trailing-slash-insensitive"` ignores a trailing `/` |
| `allowFutureIat` | `false` | Accept an `iat` ahead of the server clock |
| `clock` | `Date.now` | Milliseconds clock, for tests or clock-skew compensation |

A number option, here or on a store, that is `NaN`, negative or not a number throws when it is
created, so `Number()` of a missing environment variable fails at startup.

Every option with an example: [guide](docs/guide.md#options-in-detail).

## Error responses

Every failure is a 401 with an [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457)
`application/problem+json` body carrying a stable `code`, and a `WWW-Authenticate: DPoP` header
whose `algs` parameter lists the accepted algorithms:

| `code` | `error=` | When |
| --- | --- | --- |
| `INVALID_DPOP_PROOF` | `invalid_dpop_proof` | The proof is missing, malformed, too large, badly signed, or its claims do not match the request |
| `JTI_REPLAY` | `invalid_dpop_proof` | The proof was already used |
| `MISSING_ACCESS_TOKEN` | `invalid_token` | `requireAccessToken: true` and no `Authorization: DPoP` token |
| `ATH_MISMATCH` | `invalid_token` | The proof's `ath` is not the hash of the presented token |
| `USE_NONCE` | `use_dpop_nonce` | A `nonceProvider` is set and the proof has no current nonce; the response carries a fresh `DPoP-Nonce` |

To change one response and keep the rest, return `problemResponse(error)` as the fallback:

```ts
import { dpop, problemResponse } from "hono-dpop";
import { memoryNonceStore } from "hono-dpop/stores/memory";

dpop({
	nonceStore: memoryNonceStore(),
	onError: (error, c) =>
		error.code === "JTI_REPLAY" ? c.json({ retry: "sign a new proof" }, 401) : problemResponse(error),
});
```

## The Hono family

| Package | What it does |
| --- | --- |
| [hono-problem-details](https://github.com/paveg/hono-problem-details) | RFC 9457 error responses |
| [hono-idempotency](https://github.com/paveg/hono-idempotency) | Stripe-style `Idempotency-Key` handling |
| [hono-webhook-verify](https://github.com/paveg/hono-webhook-verify) | Webhook signature checks for Stripe, GitHub, Slack and more |
| [hono-cf-access](https://github.com/paveg/hono-cf-access) | Country and ASN blocking and maintenance mode on Cloudflare Workers |
| **hono-dpop** | DPoP proof-of-possession checks (this package) |

## Documentation

- [Guide](docs/guide.md): every store and option, nonces, reading the proof, what is left to you
- [Threat model](docs/security/threat-model.md): what the middleware defends against and what it does not
- [Quickstart program](examples/quickstart.ts): a server and a Web Crypto client in one file
- [Architecture decision records](docs/adr/README.md): no JOSE dependency, 401 for every failure, a fail-closed memory store, and more
- [llms.txt](llms.txt): a short reference for AI coding assistants
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)

## License

[MIT](LICENSE)
