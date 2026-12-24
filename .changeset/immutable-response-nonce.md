---
"hono-dpop": patch
---

No breaking changes.

- With `nonceProvider` set, a handler that returned a `fetch()` response or `Response.redirect()` got a 500, because the `DPoP-Nonce` header was written to immutable headers. The response now goes out with the header.
- A full `memoryNonceStore` no longer walks every entry on each request: it waits until an entry can have expired.
- Decoding the proof is faster, most of all for RSA keys.
