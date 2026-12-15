# Architecture decision records

Why hono-dpop works the way it does. Read the relevant record before changing the behaviour it covers.

| ADR | Decision |
| --- | --- |
| [0001](0001-no-jose-dependency.md) | Web Crypto only, no JOSE library |
| [0002](0002-rfc-9457-problem-details.md) | Errors are RFC 9457 Problem Details, built in (no optional peer since 2026-12) |
| [0003](0003-401-for-all-proof-failures.md) | Every proof failure is a 401, as RFC 9449 §7.1 does |
| [0004](0004-jti-replay-via-pluggable-store.md) | Replay protection through a two-method store with an atomic `check(jti, expiresAt)` |
| [0005](0005-pluggable-nonce-provider.md) | Server nonces through a pluggable provider that keeps the previous nonce for a grace window |
| [0006](0006-htu-comparison-policy.md) | `htu` is compared strictly; ignoring a trailing slash is opt-in |
| [0007](0007-input-size-limits.md) | The proof and the access token are size-checked before any decoding |
| [0008](0008-rfc-9758-ed25519-acceptance.md) | `EdDSA` and `Ed25519` are accepted as the same algorithm |
| [0009](0009-memory-store-fails-closed.md) | A full memory store refuses new proofs instead of forgetting a live `jti` |
