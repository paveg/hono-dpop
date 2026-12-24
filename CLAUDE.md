# CLAUDE.md

## Project

DPoP (Demonstrating Proof-of-Possession, [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449)) middleware for Hono. Resource-server side proof verification with pluggable replay-cache stores.

## Commands

- `pnpm test` — Run tests (vitest)
- `pnpm build` — Build ESM + CJS (tsup)
- `pnpm lint` — oxlint + oxfmt check (`pnpm lint:fix` fixes both)
- `pnpm lint:fix` — Auto-fix lint issues
- `pnpm format` — Format code
- `pnpm typecheck` — Type check (tsc --noEmit)
- `pnpm knip` — Unused files, exports and dependencies
- `pnpm check:readme` — Type-check every ```ts example in README.md against src/ (globals and stand-ins in scripts/readme-env.d.ts; mark a fence `ts no-check` to skip) and check the README's Hono/Node ranges match package.json
- `pnpm mutation` — mutator (mizchi/mutator, Vitest, type-checked mutants, needs Node 24+); CI breaks below 95%, the suite is at 100%. Accept only equivalent mutants (`mutator accept <key> --reason`, kept in mutator.accepted.json)
- `pnpm test:compat` / `pnpm test:attw` / `pnpm test:dist` — after build: consumer types (tests/type-compat), published type resolution, and a real request through the CJS and ESM builds (tests/package)
- `examples/quickstart.ts` — server + Web Crypto client in one file; type-checked by `check:readme`, run by `test:dist`
- `pnpm bench` — vitest benchmarks (benchmarks/, Vitest 5 `bench` fixture)
- `pnpm release` — Build + changeset publish

## Architecture

- `src/middleware.ts` — `dpop()` factory: header presence + size + multi-header guard, parse, signature/claims verification, optional nonce challenge, optional access-token (`ath`) binding, jti replay check, success-path `DPoP-Nonce` echo
- `src/verify.ts` — Pure proof verification: `parseProof` (rejects `crit`), `verifyProofSignature` (a jwk Web Crypto refuses is a 401), `verifyProofClaims` (with `htuComparison` + `allowFutureIat`), `computeAth`, `normalizeHtu`
- `src/jwk.ts` — JWK validation, RFC 7638 thumbprint, WebCrypto algorithm mapping
- `src/options.ts` — `assertNonNegativeNumber`: every number option of `dpop()` and the stores goes through it at creation, so `NaN` cannot turn a check off
- `src/base64url.ts` — `base64urlEncode` / `base64urlDecode` (no-pad)
- `src/errors.ts` — RFC 9457 Problem Details with `DPoPErrorCode` and RFC 9449 `WWW-Authenticate: DPoP error="..."` headers; `ProblemDetail` carries optional `wwwAuthExtras` and `additionalHeaders` so error constructors (e.g. `useNonce`) can attach `nonce`, `algs`, `DPoP-Nonce`
- `src/jkt-binding.ts` — `assertJktBinding` (throwing) and `verifyJktBinding` (boolean) helpers for comparing the proof thumbprint to the access token's `cnf.jkt`
- `src/stores/types.ts` — `DPoPNonceStore` interface (`check`, `purge`) and `NonceProvider` interface (`issueNonce`, `isValid`)
- `src/stores/memory.ts` — In-process replay cache with TTL sweep
- `src/stores/memory-nonce-provider.ts` — In-process server nonce provider with rotation and previous-nonce grace
- `src/stores/redis.ts` — Redis-backed `SET NX EX` insert-if-absent. Takes ioredis (detected by `call()`, SET sent through `call()`), node-redis (`{ NX, EX }`) or @upstash/redis (`{ nx, ex }`) as is; tests/stores/redis-clients.test.ts runs the real clients against an in-process RESP/REST fake. Native EX expiration → `purge()` is a no-op.
- `src/stores/cloudflare-kv.ts` — Workers KV-backed store. Eventually consistent across POPs; RFC 9449 §11.1 tolerates best-effort enforcement. Optional `raceWindowMs` enables read-back race detection.
- `src/stores/cloudflare-d1.ts` — D1-backed `INSERT OR IGNORE` on a `jti` PRIMARY KEY. Strong consistency from the SQLite primary. `tableName` is regex-validated to prevent injection. `purge()` deletes rows past `expires_at`.
- `src/stores/durable-objects.ts` — DO storage-backed store. Per-object single-writer guarantee makes read-then-write atomic. Lazy expiration on read; `purge()` walks `keyPrefix` for cleanup.

### Store comparison

| Store | Consistency | Atomic insert-if-absent | TTL | Best for |
|-------|-------------|-------------------------|-----|----------|
| memory          | strong (per process) | yes (single thread) | manual sweep | dev, single-instance |
| redis           | strong               | `SET NX EX`         | native EX     | multi-instance servers |
| cloudflare-kv   | eventual             | best-effort         | native        | Workers tolerating rare replays |
| cloudflare-d1   | strong               | `INSERT OR IGNORE`  | manual purge  | Workers needing strict atomicity |
| durable-objects | strong               | single writer       | manual purge  | Workers needing per-tenant isolation |
- `src/types.ts` — `DPoPOptions` (with `nonceProvider`, `maxProofSize`, `maxAccessTokenSize`, `clock`, `htuComparison`, `allowFutureIat`), `DPoPProof`, `DPoPEnv`, `DPoPVerifiedProof`

### Algorithms

ES256, ES384, ES512, RS256, RS384, RS512, PS256, PS384, PS512, EdDSA. `none`, `HS*` always rejected.

### Middleware options

| Option | Type | Description |
|--------|------|-------------|
| `nonceStore` | `DPoPNonceStore` | Required. Replay cache for `jti` |
| `getAccessToken` | `(c: Context) => string \| undefined \| Promise<...>` | Override for `Authorization: DPoP <token>` extraction |
| `iatTolerance` | `number` (seconds) | Freshness window for `iat` (default: `60`) |
| `jtiTtl` | `number` (ms) | How long a `jti` is remembered after `iat` (default: `300000` = 5 min); never less than `iatTolerance` |
| `algorithms` | `string[]` | Allowed `alg` values (default: all supported asymmetric) |
| `getRequestUrl` | `(c: Context) => string` | Override for reverse-proxy scenarios; default uses `c.req.url` |
| `requireAccessToken` | `boolean` | Reject when `Authorization: DPoP` missing (default: `false`) |
| `onError` | `(error: ProblemDetail, c: Context) => Response \| Promise<Response>` | Custom error response |
| `nonceProvider` | `NonceProvider` | Server-issued nonce challenge (RFC 9449 §8). When set, missing/invalid `nonce` claims trigger `use_dpop_nonce` 401 with a fresh `DPoP-Nonce` header |
| `maxProofSize` | `number` (bytes) | DoS shield: reject `DPoP` headers above this size before any decode (default: `8192`) |
| `maxAccessTokenSize` | `number` (bytes) | Same shield for the access token (default: `4096`) |
| `clock` | `() => number` (ms) | Inject a clock for tests/clock-skew compensation (default: `Date.now`) |
| `htuComparison` | `"strict" \| "trailing-slash-insensitive"` | htu equality policy (default: `"strict"`) |
| `allowFutureIat` | `boolean` | When `true`, only past staleness is rejected (default: `false`) |

## Conventions

- [docs/principles.md](docs/principles.md): read before adding an option, an export or a dependency, or answering a feature request
- Package manager: pnpm (not npm)
- Linter: oxlint (`.oxlintrc.json`); formatter: oxfmt (`.oxfmtrc.json`: tabs, double quotes, semicolons, line width 100, sorted imports; Markdown and YAML are not formatted)
- Pre-commit hook: lefthook runs oxlint and `oxfmt --check` on staged files
- Tests: vitest with v8 coverage (100% target excluding barrels and type-only files)
- TDD: write tests first, then implementation
- Error responses: RFC 9457 `application/problem+json` + RFC 9449 `WWW-Authenticate: DPoP` semantics
- Versioning: changesets (`pnpm changeset`)
- GitHub comments and code comments in English

## Decisions

- [ADR-0001: No jose dependency](./docs/adr/0001-no-jose-dependency.md) — Web Crypto only
- [ADR-0002: RFC 9457 Problem Details](./docs/adr/0002-rfc-9457-problem-details.md) — error format (built-in; the optional hono-problem-details path was removed in 2026-12)
- [ADR-0003: 401 for all proof failures](./docs/adr/0003-401-for-all-proof-failures.md) — RFC 9449 §7.1 convention
- [ADR-0004: jti replay via pluggable store](./docs/adr/0004-jti-replay-via-pluggable-store.md) — single-method `check(jti, expiresAt)` interface
- [ADR-0005: pluggable nonce provider](./docs/adr/0005-pluggable-nonce-provider.md) — `issueNonce` / `isValid` interface with previous-nonce grace
- [ADR-0006: htu comparison policy](./docs/adr/0006-htu-comparison-policy.md) — `strict` default, opt-in trailing-slash relaxation
- [ADR-0007: input size limits](./docs/adr/0007-input-size-limits.md) — `maxProofSize` 8192 / `maxAccessTokenSize` 4096 defaults
- [ADR-0008: RFC 9758 Ed25519 acceptance](./docs/adr/0008-rfc-9758-ed25519-acceptance.md) — accept `EdDSA` and `Ed25519` as equivalent
- [ADR-0009: memory store fails closed](./docs/adr/0009-memory-store-fails-closed.md) — a full store refuses new proofs instead of evicting a live `jti`
- [Threat model](./docs/security/threat-model.md) — what we defend, what's left to the caller
