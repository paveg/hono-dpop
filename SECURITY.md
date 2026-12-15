# Security policy

## Supported versions

The latest `0.x` release gets security fixes. Upgrade to it before reporting.

## Reporting a vulnerability

**Do not open a public issue.** Report it privately through
[GitHub Security Advisories](https://github.com/paveg/hono-dpop/security/advisories/new) with:

- what is wrong, and the version you tested
- a proof: a failing test, a script, or the request that gets the wrong answer
- the impact you expect

You get a first answer within 72 hours. The fix is released before the details are made public,
and you are credited in the advisory unless you prefer otherwise.

## What counts

This middleware checks proofs from untrusted clients, so these are vulnerabilities:

- a forged, expired, or wrong-request proof is accepted
- the same proof is accepted twice by a store that claims strong consistency
- an algorithm outside the allowed list (`none`, `HS*`, a weak RSA key) is accepted
- input from an unauthenticated client causes a 500, an unhandled rejection, or disproportionate work

The [threat model](docs/security/threat-model.md) lists what the middleware defends and what is
left to the application (access-token validation, `cnf.jkt` binding, rate limiting, KV's
best-effort replay detection). A problem in a dependency belongs to that project.
