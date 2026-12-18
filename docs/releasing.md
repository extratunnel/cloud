# Releasing (for maintainers)

This repository is exported from ExtraTunnel's private monorepo, which is the source of truth (see [CONTRIBUTING.md](../CONTRIBUTING.md#pull-requests)). Releases are tagged here, on a "Sync from monorepo" commit.

The Worker is deployed continuously, so releases are named by date: `2026.12.18`, tagged `v2026.12.18`. The API version in `GET /v1` changes only when the API changes in a way clients notice.

1. **Changelog.** Move the `Unreleased` entries in [CHANGELOG.md](../CHANGELOG.md) under the new date.
2. **Tests.** `npm test` passes. For changes to detection, `npm run bench` and compare `BENCH.md`; for changes to the gateway, run `node scripts/e2e/real-clients.mjs`.
3. **Migrations.** New files in `migrations/` only add. Apply them with `npm run migrate:remote` before deploying code that needs them.
4. **Deploy.** `npm run deploy` from a clean checkout of the tag. Check `GET /healthz` and sign in to the console afterwards.
5. **Tag and publish.** Tag `v<date>` and create a GitHub release with the changelog section.

Deploys use the maintainers' Cloudflare account. Its ids and secrets are never committed: `wrangler.toml` keeps the `<your-…>` placeholders, and the real values are set at deploy time.

## One-time repository setup

- **CLA signatures:** create the `cla-signatures` branch (`git switch --orphan cla-signatures && git commit --allow-empty -m "CLA signatures" && git push origin cla-signatures`), protect it from force-pushes and deletion without requiring pull requests, and allow Actions read and write permissions (see `.github/workflows/cla.yml`).
- **Required checks on `main`:** CI and `CLAAssistant`.
- **Private vulnerability reporting:** on, in Settings > Code security.
