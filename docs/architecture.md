# Architecture

ExtraTunnel Cloud is a single Cloudflare Worker (`src/index.ts`) with three kinds of storage. The same code serves the API and the console; which one a request gets depends on its hostname.

```
                 ┌───────────────────────────── Worker ─────────────────────────────┐
 api.<domain>  ─►│ routing, auth (API key, app token or console session), CORS      │
 console.<dom> ─►│  ├─ /v1/*      API (src/api.ts)                                  │
                 │  ├─ /mcp       MCP server (src/mcp.ts)                           │
                 │  ├─ /v1/gateway/{openai,anthropic}/…  (src/gateway.ts) ─────────►│─► AI provider
                 │  └─ other paths on the console host: static console (public/)    │
                 │ detect (src/detect) ─► policy (src/policy.ts) ─► redact          │
                 └──────┬────────────────────────┬────────────────────────┬─────────┘
                        ▼                        ▼                        ▼
                D1 control plane        Durable Objects (VaultStore)   KV (INTEL)
                accounts, keys,         vault records and redaction    threat-intel
                policies, receipts,     sessions, encrypted, one       domain list
                audit, usage            object per vault / workspace
```

## Request flow

1. **Route and authenticate.** `handle()` in `src/index.ts` picks the host kind (`api.`, `console.` or both), checks the API key (`et_live_…`, stored hashed), an app token from the ExtraTunnel apps, or a console session cookie (console host only, with an `x-et-csrf` header on writes). Each route declares the permission it needs; roles are in `src/env.ts`.
2. **Detect.** `src/detect/index.ts` runs pattern detectors with validators (cards with Luhn, IBANs, national ids, keys and tokens), name and place lists (`namesdata.ts`), context cues (`context.ts`) and, in strict mode, keeps only words from a public vocabulary (`lexicon-data.ts`, `strict.ts`). Each finding has a type, a confidence and categories.
3. **Apply the policy.** `src/policy.ts` decides per category and per type: seal (`redact`, in one of the modes `synthetic`, `token`, `mask`, `hash` or `label`), `block` or `allow`, above a minimum confidence. It also limits providers, models, vault regions and agent tools. Presets per framework are in `src/policies.ts`.
4. **Seal.** `src/redact/` swaps values for stand-ins of the same shape (or tokens) and keeps the mapping in a redaction session. `standins.ts` makes the stand-ins; `variants.ts` knows the ways a model may rewrite one (date formats, last four digits) so `reidentify` can still restore it.
5. **Forward (gateway only).** `src/gateway.ts` doesn't translate between providers: it sends the sealed request in the provider's own wire format, with the provider key from the request or the workspace, and restores the answer as it streams.
6. **Receipt.** `src/receipts.ts` writes a receipt with kinds and counts, hashes it in canonical JSON, chains it to the previous one and signs it with `RECEIPT_SIGNING_KEY` (Ed25519).

## Storage

- **D1** (`migrations/`) is the control plane. It doesn't hold the sealed values.
- **Durable Objects** (`VaultStore` in `src/vault.ts`) hold ciphertext only: the Worker encrypts before writing. Each vault has its own data key, wrapped by `MASTER_KEY`. Vaults in the `eu` region are created in Cloudflare's EU jurisdiction.
- **KV** holds the threat-intel domain list as one gzip file and 64 lookup shards.

## Scheduled jobs

`[triggers]` in `wrangler.toml`: daily at 03:17 UTC, expired sign-in links, codes, sessions and breach-cache rows are deleted and retention is applied; every 6 hours the intel list is rebuilt from the feeds in [INTEL_SOURCES.md](../INTEL_SOURCES.md).

## The console

`public/` is plain JavaScript modules with no build step: `app.js` is the shell and router, `pages/` has one file per screen, `lib.js` the helpers. It calls the same `/v1` API with the session cookie. Fonts, flags and logos are served from the Worker; nothing is loaded from other origins.

## Tests

`npm test` runs `node --test` over `test/*.test.ts`. `test/helpers.ts` runs the real `handle()` in Node with `node:sqlite` in memory for D1, an in-memory store for the Durable Object and generated secrets, so the tests go through routing, auth and storage. `test/corpus.ts` is the tuning set and `test/holdout.ts` the held-out set for detection; `npm run bench` scores both into `BENCH.md`.
