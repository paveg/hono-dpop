---
"hono-dpop": patch
---

No breaking changes for valid settings. Security fix: a `NaN` setting turned replay protection off without an error.

- `dpop()` throws a `TypeError` when `iatTolerance`, `jtiTtl`, `maxProofSize` or `maxAccessTokenSize` is not a non-negative number. With `iatTolerance: NaN` or `jtiTtl: NaN` (for example `Number()` of an unset environment variable), a captured proof could be used again.
- The number options of the stores and of `memoryNonceProvider` (`maxSize`, `sweepInterval`, `rotateAfter`, `ttl`, `raceWindowMs`, `defaultTtl`) throw in the same way.
- A `clock` that returns `NaN` gets every proof refused with a 401. It used to make every proof fresh.

A numeric string such as `"60"` throws too: convert it with `Number()`. The types never allowed one, and in 0.4 it kept every `jti` almost forever, which filled the memory store and made Cloudflare KV fail. `Infinity` is still accepted.
