# Contributing to hono-dpop

Thank you for your interest in contributing! This guide will help you get started.

## Development Setup

```bash
git clone https://github.com/paveg/hono-dpop.git
cd hono-dpop
pnpm install
```

## Commands

| Command | Description |
|---------|-------------|
| `pnpm test` | Run tests (vitest) |
| `pnpm test:watch` | Run tests in watch mode |
| `pnpm build` | Build ESM + CJS (tsup) |
| `pnpm lint` | Lint (oxlint) and check formatting (oxfmt) |
| `pnpm lint:fix` | Auto-fix lint issues |
| `pnpm format` | Format code |
| `pnpm typecheck` | Type check (tsc --noEmit) |

## Workflow

1. Fork the repository and create a branch from `main`.
2. Write tests first, then implement your changes (TDD).
3. Run `pnpm test` and `pnpm typecheck` to verify.
4. Run `pnpm lint` — a pre-commit hook runs oxlint and oxfmt on staged files.
5. Open a pull request against `main`.

## Code Style

- **Linter**: oxlint. **Formatter**: oxfmt (tabs, double quotes, semicolons, 100-char line width)
- **Tests**: vitest with 100% coverage target (v8 provider)
- **Comments**: English only; write "why", not "what"

## Commit Messages

Keep commit messages concise and descriptive. Use [Changesets](https://github.com/changesets/changesets) for versioning:

```bash
pnpm changeset
```

## Releases

Releases are managed by [Changesets](https://github.com/changesets/changesets). Every change that should appear in the changelog requires a changeset (`pnpm changeset`) committed alongside the code; merging the resulting "Version Packages" PR on `main` triggers the [release workflow](./.github/workflows/release.yml), which publishes to npm. Each published tarball is signed with [npm provenance](https://docs.npmjs.com/generating-provenance-statements) (Sigstore) — the workflow runs on GitHub-hosted runners with `id-token: write` and `publishConfig.provenance` is enabled in `package.json`. Verify a published release with `npm audit signatures hono-dpop` or via the Sigstore badge on the package's [npm page](https://www.npmjs.com/package/hono-dpop).

## Reporting Issues

Use [GitHub Issues](https://github.com/paveg/hono-dpop/issues). For security vulnerabilities, see [SECURITY.md](./SECURITY.md).

## License

By contributing, you agree that your contributions will be licensed under the [MIT License](./LICENSE).
