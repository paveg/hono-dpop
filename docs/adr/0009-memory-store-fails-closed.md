# ADR-0009: The memory store refuses new proofs when it is full

## Status
Accepted (2026-12-15)

## Context
`memoryNonceStore` holds at most `maxSize` `jti` values so a process cannot grow without bound. Until 0.3 it evicted the oldest entry when a new one pushed it past the cap, even if that entry had not expired.

A post-release review showed the eviction is a replay: proofs are cheap to mint with any key, so an attacker can send `maxSize` valid proofs of their own, push a victim's `jti` out, and replay the victim's captured proof while it is still fresh. RFC 9449 §11.1 asks the server not to accept a `jti` twice in its window, and the store interface (ADR-0004) promises exactly that.

A bounded in-process cache cannot both keep every live `jti` and accept every new one. It has to choose between integrity (no replay) and availability (no refusal).

## Decision
The memory store fails closed. When it holds `maxSize` entries, it sweeps expired entries at once; if every entry is still live, `check` returns `false` and the request gets the `JTI_REPLAY` 401. It never forgets a live `jti`.

## Consequences
**Positive**

- Replay protection holds under any load, which is the property the middleware exists for.
- The failure is visible: refused requests are 401s that monitoring can count, not silent replays.

**Negative**

- The same flood that used to evict entries now fills the store, and legitimate proofs are refused until entries expire (at most `max(jtiTtl, iatTolerance + 1 s)`). The README and guide document this trade-off.
- The memory store is therefore for development and single instances. Production deployments should use Redis (with a `noeviction` policy), D1 or Durable Objects, and rate-limit proof submissions upstream.
