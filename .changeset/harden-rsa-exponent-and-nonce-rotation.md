---
"hono-dpop": patch
---

Reject RSA proof keys whose public exponent `e` is longer than 4 bytes, and make `memoryNonceProvider` drop a nonce after two idle rotation periods instead of keeping it as the previous nonce.
