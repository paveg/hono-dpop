# ADR-0002: RFC 9457 Problem Details for errors

## Status
Accepted

## Context
DPoP rejections need to convey three things to a client:

1. A machine-readable code (so a client library can map to a typed error).
2. A human-readable message (so an operator can debug from logs).
3. The RFC 9449 §7.1 `WWW-Authenticate: DPoP error="..."` header (so OAuth-aware clients react correctly).

The Hono ecosystem already has a Problem Details middleware (`hono-problem-details`) that handles content-type negotiation, schema, and serialization for RFC 9457. Forcing every consumer to install it would be heavy for the simple case; bundling it would couple this package to a transitive choice.

## Decision
Errors are modeled as `ProblemDetail` objects (`src/errors.ts`) carrying `type`, `title`, `status`, `detail`, an internal `code`, and a `wwwAuthError` for the `WWW-Authenticate` header.

`problemResponse()` (`src/errors.ts`) builds the response: `Content-Type: application/problem+json; charset=utf-8`, a body with `type`, `title`, `status`, `detail` and `code`, the `WWW-Authenticate: DPoP` header, and any extra headers such as `DPoP-Nonce`. `onError` replaces it when a caller wants another shape.

## Amendment (2026-12-15)

Until 0.3, `hono-problem-details` was an optional peer dependency: `src/compat.ts` lazy-imported it, and when present the body came from `problemDetails().getResponse()`. Once the built-in body was reduced to the same members, both paths produced the same status, headers and body, so the optional peer and the dynamic import were removed. A consumer using `hono-problem-details` gets the same responses as before.

## Consequences
**Positive**

- Errors are spec-compliant out of the box with no peer to install, and match what `hono-problem-details` produces.
- One response code path, no dynamic `import()` for bundlers to handle.

**Negative**

- Callers wanting fully custom error shapes still need to pass `onError` — Problem Details is the default but not a lock-in.
