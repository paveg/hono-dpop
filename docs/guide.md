# hono-dpop guide

The [README](../README.md) covers setup and the everyday API. This guide covers every store and
option in detail. Every TypeScript example here is type-checked in CI.

- [How a request is checked](#how-a-request-is-checked)
- [Stores](#stores)
  - [Memory](#memory) · [Redis](#redis) · [Cloudflare D1](#cloudflare-d1) ·
    [Durable Objects](#durable-objects) · [Cloudflare KV](#cloudflare-kv) ·
    [Writing your own store](#writing-your-own-store)
- [Server nonces](#server-nonces)
- [Options in detail](#options-in-detail)
- [Reading the verified proof](#reading-the-verified-proof)
- [Binding the access token](#binding-the-access-token)
- [What is left to you](#what-is-left-to-you)
- [Benchmarks](#benchmarks)

## How a request is checked

1. The `DPoP` header must be present, at most `maxProofSize` bytes, and sent once.
2. The access token (`Authorization: DPoP <token>`, or `getAccessToken`) must be at most
   `maxAccessTokenSize` bytes.
3. The proof is parsed: `typ` is `dpop+jwt`, `alg` is allowed and matches the JWK, the JWK is a
   public key, no `crit` header, and `jti`, `htm`, `htu`, `iat` are present.
4. `htm` must equal the request method, `htu` the request URL (query and fragment ignored), and
   `iat` must be within `iatTolerance` seconds of the server clock.
5. The signature is checked against the embedded JWK with Web Crypto.
6. With a `nonceProvider`, the proof's `nonce` must be current, or the response is a
   `use_dpop_nonce` challenge carrying a fresh `DPoP-Nonce`.
7. With an access token, the proof's `ath` must be the SHA-256 of that token.
8. The `jti` is recorded in the store; a `jti` already there is a replay.

Only then does your handler run, with the verified proof on `c.get("dpop")`. Every failure is a
401; the README lists the [codes](../README.md#error-responses).

The client side, signing a proof with Web Crypto and answering a nonce challenge, is in
[examples/quickstart.ts](../examples/quickstart.ts): a server and a client in one file that CI runs
after every build.

## Stores

A store keeps each `jti` until `max(iat + jtiTtl, iat + iatTolerance + 1s)`, the time after which
the proof would be refused anyway (freshness compares whole seconds). The time left is measured on
the `clock` option and handed to the store as a wall-clock (`Date.now()`) expiry, so a skewed
`clock` does not shorten or lengthen it.

### Memory

For development and single-instance servers. It sweeps expired entries at most every
`sweepInterval`. When it holds `maxSize` entries it sweeps at once, and if every entry is still
live it refuses new proofs (`jti_replay` 401) rather than forget one, which would allow a replay.
Keep `maxSize` above your peak requests per `jtiTtl`.

This fails closed on purpose: RFC 9449 §11.1 asks the server not to accept a `jti` twice, and
evicting a live one would let anyone with their own key flood `maxSize` proofs and then replay a
captured proof. The cost is availability: the same flood fills the store, and legitimate proofs get
a 401 until entries expire (at most `max(jtiTtl, iatTolerance + 1s)`). A process-local cache cannot
avoid both; in production, use Redis (with a `noeviction` policy), D1 or Durable Objects, which
are bounded by storage rather than an entry count, and rate-limit proof submissions upstream
([ADR-0009](adr/0009-memory-store-fails-closed.md)).

```ts
import { memoryNonceStore } from "hono-dpop/stores/memory";

const nonceStore = memoryNonceStore({
	maxSize: 100_000, // default
	sweepInterval: 60_000, // ms, default
});
```

### Redis

Pass an ioredis, node-redis or @upstash/redis client as is. The store sends one
`SET key 1 EX <ttl> NX`: through `call()` on ioredis, with `{ NX, EX }` on node-redis and
`{ nx, ex }` on @upstash/redis. Redis expires the entries, so `purge()` does nothing.

```ts
import Redis from "ioredis";
import { redisStore } from "hono-dpop/stores/redis";

const nonceStore = redisStore({
	client: new Redis(process.env.REDIS_URL!),
	keyPrefix: "dpop:jti:", // default
});
```

`ttl` (seconds) caps each entry's lifetime. A cap below `iatTolerance` lets a proof be replayed once
its entry is gone, so leave it unset unless you need it.

### Cloudflare D1

`INSERT OR IGNORE` on a `jti` primary key: strongly consistent, created on first use. Expired rows
stay until you call `purge()`, for example from a cron trigger.

```ts
import { d1Store } from "hono-dpop/stores/cloudflare-d1";

// inside a Workers fetch handler with a D1 binding `DB`
const nonceStore = d1Store({ database: env.DB, tableName: "dpop_jti" });
// in scheduled(): await nonceStore.purge();
```

### Durable Objects

A Durable Object runs one request at a time, so read-then-write is atomic. Entries expire lazily on
read; `purge()` deletes the expired ones under `keyPrefix`.

```ts
import { durableObjectStore } from "hono-dpop/stores/durable-objects";

// inside a Durable Object class, where `this.ctx.storage` is the Object's storage
const nonceStore = durableObjectStore({ storage: ctx.storage });
```

### Cloudflare KV

KV is eventually consistent across locations, so two requests to different locations can both see a
`jti` as new. Use it only where a rare replay is acceptable. `raceWindowMs` waits and reads the key
back to catch some races.

```ts
import { kvStore } from "hono-dpop/stores/cloudflare-kv";

// inside a Workers fetch handler with a KV binding `NONCE_KV`
const nonceStore = kvStore({ namespace: env.NONCE_KV, raceWindowMs: 50 });
```

### Writing your own store

`check` must be atomic: of two concurrent calls with the same `jti`, exactly one gets `true`.

```ts
import type { DPoPNonceStore } from "hono-dpop";

const customStore: DPoPNonceStore = {
	// Return true if jti was not seen (and record it until expiresAt), false if it was.
	async check(jti, expiresAt) {
		return mySharedStore.insertIfAbsent(jti, expiresAt);
	},
	// Remove expired entries; return how many were removed.
	async purge() {
		return 0;
	},
};
```

## Server nonces

With a `nonceProvider`, a proof must carry a nonce the server issued (RFC 9449 §8). A proof without
one gets a 401 `use_dpop_nonce` with the nonce in `DPoP-Nonce`; successful responses carry the
current nonce too, so a client rarely sees the challenge twice.

```ts
import { dpop, memoryNonceProvider } from "hono-dpop";
import { memoryNonceStore } from "hono-dpop/stores/memory";

app.use(
	"/api/*",
	dpop({
		nonceStore: memoryNonceStore(),
		nonceProvider: memoryNonceProvider({
			rotateAfter: 5 * 60_000, // ms, default
			retainPrevious: true, // also accept the previous nonce, default
		}),
	}),
);
```

`memoryNonceProvider` is per process. With several instances, share the nonce:

```ts
import type { NonceProvider } from "hono-dpop";

const sharedProvider: NonceProvider = {
	// Return the current nonce (mint and share a new one when it is due).
	async issueNonce(c) {
		return mySharedStore.currentNonce();
	},
	// Return true for the current nonce and, during rotation, the previous one.
	async isValid(nonce, c) {
		return mySharedStore.isRecentNonce(nonce);
	},
};
```

## Options in detail

```ts
import { dpop, memoryNonceProvider } from "hono-dpop";
import { memoryNonceStore } from "hono-dpop/stores/memory";

dpop({
	// Required: where seen jti values are kept.
	nonceStore: memoryNonceStore(),

	// Allowed algorithms (default: all supported). Unsupported names throw at startup.
	algorithms: ["ES256", "ES384", "EdDSA"],

	// Seconds iat may differ from the server clock (default: 60). Like every number option,
	// it throws at startup when it is NaN, negative or not a number.
	iatTolerance: 60,

	// Milliseconds a jti is kept after iat (default: 5 minutes); never less than iatTolerance.
	jtiTtl: 5 * 60_000,

	// The URL htu must match. Default: c.req.url. Set it behind a proxy that rewrites
	// the host or scheme.
	getRequestUrl: (c) => `https://api.example.com${c.req.path}`,

	// Where the access token comes from. Default: `Authorization: DPoP <token>`.
	getAccessToken: (c) => c.req.header("X-Access-Token"),

	// Reject requests without an access token (default: false).
	requireAccessToken: true,

	// Build your own error response (default: RFC 9457 Problem Details).
	onError: (error, c) => c.json({ error: error.code }, 401),

	// Server nonces (RFC 9449 §8), see above.
	nonceProvider: memoryNonceProvider(),

	// Byte limits, checked before any decoding (defaults: 8192 and 4096).
	maxProofSize: 8192,
	maxAccessTokenSize: 4096,

	// Milliseconds clock (default: Date.now).
	clock: () => Date.now(),

	// "strict" (default) or "trailing-slash-insensitive" (https://x/a and https://x/a/ match).
	htuComparison: "strict",

	// Accept an iat ahead of the server clock (default: false).
	allowFutureIat: false,
});
```

## Reading the verified proof

Add `DPoPEnv` to your app's type and `c.get("dpop")` is typed:

```ts
import { Hono } from "hono";
import type { DPoPEnv } from "hono-dpop";

const app = new Hono<DPoPEnv>();

app.get("/api/me", (c) => {
	const proof = c.get("dpop");
	if (!proof) return c.text("no proof", 401);
	return c.json({
		jkt: proof.jkt, // SHA-256 JWK thumbprint (RFC 7638), base64url
		jti: proof.jti,
		htm: proof.htm,
		htu: proof.htu, // query and fragment removed
		iat: proof.iat,
		ath: proof.ath,
	});
});
```

## Binding the access token

`assertJktBinding` throws a `DPoPProofError`; Hono's default error handler answers it with the same
401 the middleware sends (`DPoPProofError.getResponse()`). `verifyJktBinding` returns a boolean:

```ts
import { verifyJktBinding } from "hono-dpop";

app.get("/api/orders", async (c) => {
	const claims = await verifyMyAccessToken(c.req.header("Authorization"));
	if (!verifyJktBinding(claims, c.get("dpop")!.jkt)) {
		return c.text("binding failed", 401);
	}
	return c.json({ orders: [] });
});
```

## What is left to you

- **Validating the access token.** The middleware checks the proof and `ath`, not the token's
  signature, expiry or audience. Verify the token yourself, then compare `cnf.jkt` as above.
- **The external URL.** Behind a proxy, `getRequestUrl` must return the URL the client signed.
- **A shared store.** With several instances, the memory store lets a proof through once per
  instance; use Redis, D1 or a Durable Object.

The [threat model](security/threat-model.md) goes through each attack and who handles it.

## Benchmarks

```sh
pnpm bench
```

Verification cost depends on the algorithm: RS256 is fastest to verify, ES512 slowest. Parsing and
the memory store are far cheaper than any signature check.
