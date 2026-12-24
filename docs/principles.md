# Principles

How to choose when a change to hono-dpop could go two ways. Read it before you add an option, an
export or a dependency, or answer a feature request. The code and the [ADRs](adr/) decide the
details, and win where they disagree with this page.

## Who it is for

**An API developer whose access tokens must be useless to a thief.** They know OAuth but have not
read all of RFC 9449. They copy the quick start to Workers, Deno, Bun or Node.js. What they did not
read must not hurt them.

The next reader is the client that has to fix its proof and try again.

## What we choose first

When two of these pull apart, the earlier one wins.

1. **When in doubt, refuse.** A proof that cannot be checked, or remembered, is not accepted. A full
   memory store refuses new proofs instead of forgetting one (ADR 0009).
2. **RFC 9449, read literally.** `htu` is compared strictly by default, and a looser comparison is a
   named option (ADR 0006). Cite the section in the code and the pull request.
3. **Say what is left to the app.** We check the proof, not the token. Whatever the app must still
   do is in the README and the [threat model](security/threat-model.md).
4. **An upgrade is boring.** New behavior is opt-in and the default response stays the same. When
   that is not possible, it is a breaking change, and its changeset says what to change.
5. **Small enough to audit.** Web Crypto only, and `hono` is the only peer (ADR 0001, ADR 0002).
   Every option and export is something to keep working for years.

## Before you add an option or an export

Stop at the first answer that works.

1. **A recipe.** If the verified proof on the context does it in a few lines, write it in
   `docs/guide.md`.
2. **An interface we already have.** Another backend is a `DPoPNonceStore`, and other nonces are a
   `NonceProvider` (ADR 0004, ADR 0005). An adapter for a common backend is welcome. Its `check`
   must be atomic, or the README says that it is not.
3. **An option,** when no recipe can do it. Check a new one when the middleware or the store is
   created and throw there, not on a request. If it makes a check looser, it is off by default and
   gets an ADR.
4. **A new export,** when several people ask for the same thing.

When a recipe answers someone else's request, show it in the issue and invite a docs pull request.

## What we do not build

| Not this                                  | Because                                                                   |
| ----------------------------------------- | ------------------------------------------------------------------------- |
| A JOSE library as a dependency            | DPoP needs a few signature algorithms, and Web Crypto has them (ADR 0001) |
| Checking, issuing or introspecting tokens | The app knows its token format. `assertJktBinding` joins the two          |
| Rate limits and audit logs                | They belong in another layer. The verified proof is on the context        |
| Case-insensitive or percent-decoded `htu` | Each one makes different resources look the same (ADR 0006)               |

## Refusing a proof

- Every failure is a 401 with `WWW-Authenticate: DPoP` (ADR 0003) and an RFC 9457 body. `code` is
  public API: renaming one is breaking.
- Check sizes before decoding (ADR 0007), and the signature before calling a nonce provider
  (ADR 0005) or a store.
- A change to what is accepted also updates the threat model.

## When something is wrong

- **Look for the same mistake in every store,** not only the one it was reported in.
- A security problem goes through the private report in `SECURITY.md`. Say nothing in a public
  issue, pull request or commit before the fix is released.

## Words

- The README is for someone who has not decided yet: the problem, a quick start that runs, the
  options. Everything longer goes in the guide.
- Issues, reviews and pull requests are in English, and short.
