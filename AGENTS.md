# AGENTS.md

Instructions for AI coding agents (and a quick orientation for people). This is ExtraTunnel Cloud: one Cloudflare Worker in TypeScript that serves the API (`/v1`, `/mcp`) and the console (`public/`). It finds private values in text, seals them before they reach an AI model, restores them in the answer and signs a receipt for each call. Keep changes small, tested and honest.

## Commands

Node 22.18 or later. There are no npm dependencies; `wrangler` comes through `npx`.

| What | Command |
| --- | --- |
| Tests (in-memory SQLite for D1, an in-memory store for Durable Objects) | `npm test` |
| One test file | `node --test test/redact.test.ts` |
| Local Worker and console | `npm run secrets:dev`, add `DEV_ORIGIN=http://localhost:8799` to `.dev.vars`, then `npm run migrate:local` and `npm run dev` (http://localhost:8799) |
| A stand-in AI provider for the gateway | `npm run mock` (port 8798) |
| Detection benchmark on the in-repo sets | `npm run bench` (rewrites `BENCH.md`) |
| Tuning loop on the public benchmark's dev splits | `node scripts/detect-dev.mjs` (needs [extratunnel/bench](https://github.com/extratunnel/bench) cloned next to this repository) |
| End to end with real clients | `node scripts/e2e/real-clients.mjs` (needs wrangler, uv and claude on `PATH`) |
| Secret scan | `gitleaks dir --config .gitleaks.toml .` |

## Layout

| Path | What |
| --- | --- |
| `src/index.ts` | Routing, CORS, cron jobs, the Durable Object export |
| `src/api.ts` | The `/v1` endpoints |
| `src/detect/` | Detection: patterns and validators, names and places, context cues, strict mode. `namesdata.ts` and `lexicon-data.ts` are generated |
| `src/redact/` | Stand-ins, sealing and restoring |
| `src/gateway.ts`, `src/mcp.ts` | The OpenAI- and Anthropic-compatible gateway, and the MCP server |
| `src/policy.ts`, `src/policies.ts` | Policy rules and presets |
| `src/receipts.ts`, `src/crypto.ts` | Signed, chained receipts; key handling |
| `src/vault.ts` | Vaults and redaction sessions (encrypted, in Durable Objects) |
| `src/auth.ts`, `src/appauth.ts`, `src/otp.ts`, `src/sms.ts`, `src/mail.ts` | Console sign-in, app sign-in by phone or email, SMS and email delivery |
| `src/devices.ts`, `src/intel.ts`, `src/breach.ts` | Device check-ins, the threat-intel domain list, breach checks |
| `migrations/` | D1 schema. Add a new numbered file; don't edit an applied one |
| `public/` | The console: plain JavaScript, no build step |
| `test/` | `node --test` tests; `corpus.ts` and `holdout.ts` are the detection sets |
| `docs/` | API docs, architecture, privacy, self-hosting, releasing |

## Conventions

- Every new source file starts with the two SPDX lines used in the files around it (`SPDX-License-Identifier: AGPL-3.0-only`).
- Private values don't go into D1, logs, receipts or error messages: only types and counts. Anything that keeps a value encrypts it in a Durable Object first. A new outbound connection needs a row in `docs/privacy.md`.
- When the Worker can't seal a request, it doesn't forward it. Keep every failure path that way, and cover it with a test.
- A detection change comes with a test in `test/detect.test.ts` or `test/scenarios.test.ts`. Don't tune on `test/holdout.ts`; it is kept out of tuning so it stays a fair check.
- Test data is made up: fictional people ("Alex"), `example.com` addresses, reserved test numbers (`+1 555 0100` to `0199`, `+44 7700 900000` to `900999`), test card numbers.
- No Cloudflare account, database or namespace ids in the repository: `wrangler.toml` keeps the `<your-…>` placeholders.

## Claims and wording

ExtraTunnel is a security product, so wording is part of correctness. In UI text, docs and commit messages:

- Don't write "never", "guarantee", "100%", "fully private", "nothing leaves" or similar absolutes. Say what was tested, and on what.
- Say **readiness**, not compliance. ExtraTunnel doesn't make anyone compliant or certified.
- Detection numbers come from `BENCH.md` or the [benchmark](https://github.com/extratunnel/bench), with the set they were measured on.
- Plain language, short sentences, no marketing superlatives.

## Pull requests

One change per pull request, `npm test` passing, and the checklist in the pull request template. A maintainer reviews every change (see `.github/CODEOWNERS`). Contributors sign the CLA once.
