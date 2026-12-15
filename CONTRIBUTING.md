# Contributing to hono-dpop

Thanks for helping. This is a security middleware, so every change comes with tests that prove it,
and every rule that a script can check runs in CI.

## Setup

```bash
git clone https://github.com/paveg/hono-dpop.git
cd hono-dpop
pnpm install   # also installs the lefthook pre-commit hook (oxlint + oxfmt on staged files)
```

Node.js 24 or later is needed for mutation testing; everything else runs on Node.js 22.

## Commands

| Command | What it checks |
| --- | --- |
| `pnpm test` | vitest, 100% coverage on every metric (`pnpm test:watch` to watch) |
| `pnpm lint` / `pnpm lint:fix` | oxlint and oxfmt |
| `pnpm typecheck` | `tsc --noEmit` |
| `pnpm knip` | unused files, exports and dependencies |
| `pnpm check:readme` | every ```` ```ts ```` block in README.md and docs/guide.md, and `examples/*.ts`, type-check against `src/`; the README states the Hono and Node.js ranges from package.json |
| `pnpm mutation` | mutation testing with [mutator](https://github.com/mizchi/mutator); CI fails below 95%, the suite is at 100%. `pnpm exec mutator --since origin/main` checks only your branch's lines |
| `pnpm build` | tsup, ESM + CJS |
| `pnpm test:compat` / `pnpm test:attw` / `pnpm test:dist` | after a build: the published types on TypeScript 5.0 to 7.0, type resolution for every entry point, and real requests through the CJS and ESM builds plus `examples/quickstart.ts` |
| `pnpm bench` | benchmarks (Vitest 5 `bench` fixture) |

## Making a change

1. Branch from `main`.
2. Write the failing test first. Test names carry IDs (`RW1`, `K1`, …) so a requirement can be
   traced to its test; end-to-end cases go through `app.request()`.
3. Make it pass, then run `pnpm lint && pnpm typecheck && pnpm test`.
4. Add a changeset (`pnpm changeset`) for anything a user can notice. Its text opens with
   "No breaking changes." or "Breaking change: …". Before 1.0, breaking changes are minor bumps.
5. Open a pull request. The `ci-pass` check must be green.

For a change to verification logic, also read the [threat model](docs/security/threat-model.md)
and update it when the defence changes. Design decisions live in [docs/adr](docs/adr).

## Adding a store

A store implements `DPoPNonceStore` (`src/stores/types.ts`): `check(jti, expiresAt)` must be an
atomic insert-if-absent that returns `false` for a `jti` it still holds, and `expiresAt` is a
wall-clock time in milliseconds. To add one:

1. Create `src/stores/<name>.ts` and `tests/stores/<name>.test.ts`.
2. Add the subpath to `exports` in package.json and to `tsup.config.ts`.
3. Add it to the store tables in README.md, docs/guide.md and llms.txt.

## Releases

Fully automated. Merging to `main` makes [changesets](https://github.com/changesets/changesets)
open or update a "Version Packages" pull request; merging that one publishes to npm from the
[release workflow](.github/workflows/release.yml) through npm Trusted Publishing (OIDC, no token),
with [provenance](https://docs.npmjs.com/generating-provenance-statements). Check a release with
`npm audit signatures`.

## Reporting issues

Use [GitHub Issues](https://github.com/paveg/hono-dpop/issues). Report security issues privately:
see [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the [MIT License](LICENSE).
