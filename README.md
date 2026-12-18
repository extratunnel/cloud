<!-- readme:hero -->
<div align="center">

# ExtraTunnel Cloud

**An API, AI gateway and console that find private details in text, seal them before the text reaches an AI model, and put the real values back in the answer. One Cloudflare Worker that you can use hosted or run yourself.**

[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-0c0c0d.svg)](LICENSE)
[![CI](https://github.com/extratunnel/cloud/actions/workflows/ci.yml/badge.svg)](https://github.com/extratunnel/cloud/actions/workflows/ci.yml)
[![Latest release](https://img.shields.io/github/v/release/extratunnel/cloud?include_prereleases&label=release&color=ff5a1f)](https://github.com/extratunnel/cloud/releases)
[![Cloudflare Workers](https://img.shields.io/badge/runs%20on-Cloudflare%20Workers-0c0c0d.svg)](docs/self-hosting.md)

[Console](https://console.extratunnel.ai/?utm_source=github&utm_medium=readme&utm_campaign=cloud) · [Quickstart](docs/quickstart.md) · [Self-hosting](docs/self-hosting.md) · [How it works](#how-it-works) · [What leaves your device](#what-leaves-your-device) · [Contributing](CONTRIBUTING.md) · [Security](SECURITY.md)

<br>

<img src="docs/images/console-gateway.png" width="820" alt="The console's AI gateway page: a base URL to paste into an OpenAI or Anthropic SDK, and the provider keys saved for the workspace">

</div>

<!-- readme:h:what-it-does -->
## What it does

| | |
| --- | --- |
| **Detect** | `POST /v1/detect` finds names, emails, phone numbers, card numbers, national ids, health record numbers, API keys and about 50 other types, each with a confidence and its categories (PII, PHI, PCI, SECRET) |
| **Seal and restore** | `POST /v1/redact` swaps each value for a stand-in of the same shape (or a token); `POST /v1/reidentify` puts the real values back into the model's answer |
| **AI gateway** | An OpenAI- and Anthropic-compatible base URL. Your code changes one line; requests are sealed, forwarded with your provider key, and the answer comes back restored, streaming included |
| **MCP server** | `detect`, `redact`, `reidentify` and more for agents, at `/mcp` |
| **Tool-call guard** | Checks the arguments of an agent's tool call before it runs: restore real values for your own tools, seal them for third-party ones, block what the policy blocks |
| **Vaults** | Encrypted field storage with tokens. Each vault has its own data key; EU vaults are kept in Cloudflare's EU jurisdiction |
| **Signed receipts** | Every protected call writes a receipt with the kinds and counts of what was found and sealed (not the values), signed with Ed25519 and chained, so a changed or missing receipt shows |
| **Console** | Workspaces, members and roles, API keys, policies and presets, the audit log, usage, devices, and a playground |
| **Phone and device APIs** | Phone sign-in, device check-ins, a threat-intel domain list and breach checks, used by the ExtraTunnel apps |

The full list of endpoints is in [docs/api-reference.md](docs/api-reference.md) and [docs/openapi.yaml](docs/openapi.yaml).

<!-- readme:h:install -->
## Install

**Hosted.** Sign in at [console.extratunnel.ai](https://console.extratunnel.ai/?utm_source=github&utm_medium=readme&utm_campaign=cloud) with your work email. You get a free sandbox workspace; create an API key and follow the [quickstart](docs/quickstart.md). The hosted API is `https://api.extratunnel.ai`.

**Self-hosted.** Deploy this repository to your own Cloudflare account: one Worker, one D1 database, one KV namespace and a Durable Object class. [docs/self-hosting.md](docs/self-hosting.md) walks through it.

The desktop and phone apps that can sign in to a Cloud workspace are at [extratunnel.ai/download](https://extratunnel.ai/download?utm_source=github&utm_medium=readme&utm_campaign=cloud).

<!-- readme:cta -->

<!-- readme:h:build-from-source -->
## Build from source

You need **Node 22.18 or later**. The Worker has no npm dependencies: TypeScript runs through Node's type stripping, and Cloudflare's `wrangler` is fetched with `npx` when you run or deploy.

```sh
git clone https://github.com/extratunnel/cloud.git
cd cloud
npm ci
npm test                   # 78 unit, API and gateway tests against an in-memory database, a few seconds
```

Run it locally (wrangler simulates D1, KV and Durable Objects on your machine):

```sh
npm run secrets:dev        # writes .dev.vars with fresh keys and DEV=1 (git-ignored)
echo "DEV_ORIGIN=http://localhost:8799" >> .dev.vars
npm run migrate:local      # creates the local database
npm run dev                # http://localhost:8799: the console, and the API under /v1
```

`DEV_ORIGIN` lets one local address serve both the console and the API. With `DEV=1`, sign-in links are returned in the response instead of being emailed. `npm run mock` starts a stand-in AI provider on port 8798 for trying the gateway without a provider key.

<!-- readme:h:how-it-works -->
## How it works

```
  your code / agent / ExtraTunnel app               ExtraTunnel Cloud (one Worker)
 ┌──────────────────────────────┐        ┌──────────────────────────────────────────────┐
 │ OpenAI or Anthropic SDK      │  text  │ detect ─► policy ─► seal (stand-ins)         │
 │ with the base URL changed,   ├───────►│   mapping kept, encrypted, in a Durable      │
 │ or /v1/redact, or MCP        │        │   Object in the workspace's region           │
 │                              │        │                    │ sealed text             │
 │                              │        │                    ▼                         │
 │                              │        │        AI provider (your key)                │
 │                              │ answer │                    │ answer                  │
 │                              │◄───────┤ restore real values ◄┘   + signed receipt    │
 └──────────────────────────────┘        │ D1: accounts, keys, policies, receipts,      │
                                         │     audit, usage (none of the sealed values) │
                                         └──────────────────────────────────────────────┘
```

- `src/detect/` finds values: patterns with checksums (cards, IBANs, national ids), names and places from word lists, context cues, and a strict mode that keeps only known public words.
- `src/redact/` makes stand-ins that keep the shape (a US ZIP keeps its state's prefix, a card number keeps its first digit and length and passes the Luhn check) and puts values back, also when a model rewrites a date or quotes only the last four digits.
- `src/gateway.ts` speaks the OpenAI and Anthropic wire formats, including streaming; `src/mcp.ts` is the MCP server; `src/receipts.ts` signs and chains receipts; `src/vault.ts` holds the encrypted vaults and redaction sessions.
- `public/` is the console: plain JavaScript, no build step, served by the same Worker.

More in [docs/architecture.md](docs/architecture.md).

<!-- readme:h:what-leaves-your-device -->
## What leaves your device

The Cloud is a server, so this table is about what your code sends to it, what it keeps, and what it sends on. For the hosted service, ExtraTunnel runs it on Cloudflare; self-hosted, all of it is in your own Cloudflare account.

| What | Where to | When |
| --- | --- | --- |
| The text you send, with its private values | The Worker (`api.extratunnel.ai`, or your own) | Each call. It is processed in memory |
| The mapping from stand-ins to real values | A Durable Object for your workspace, encrypted with a key derived from `MASTER_KEY` | For reversible calls, until the session expires (1 to 30 days by plan); `session: false` keeps nothing |
| Vault records | A Durable Object per vault, each field encrypted with AES-GCM | Until you delete them |
| Your account (email, and name and phone number if given), API key hashes, policies, receipts, audit log, usage | D1 | Receipts and the audit log hold kinds and counts of what was sealed, not the values. Retention is configurable |
| The **sealed** text | The AI provider you call through the gateway (OpenAI or Anthropic), with your provider key | Gateway calls only |
| Your email address | The SMTP server in `SMTP_HOST` (Spacemail for the hosted service) | Sign-in links |
| Your phone number | The SMS provider, if one is switched on (Twilio, MSG91 or Vonage) | Phone sign-in. Off by default |
| An email address to check | Have I Been Pwned or XposedOrNot, if a key is set | `POST /v1/breach/email`. Off by default |
| Device name, model, OS and app version; security check results | D1 | Only when an ExtraTunnel app is signed in and check-ins are on |
| Nothing from you | Public threat-intel feeds on GitHub | Every 6 hours, to rebuild the domain list |

No analytics, no third-party scripts in the console. Details and code paths: [docs/privacy.md](docs/privacy.md). The hosted service's [privacy policy](https://extratunnel.ai/legal/privacy?utm_source=github&utm_medium=readme&utm_campaign=cloud) and [DPA](public/legal/dpa.html).

<!-- readme:h:status-and-roadmap -->
## Status and roadmap

**Preview.** The API version is `2026-12-14`.

- **Tested:** 78 tests run on every change (`npm test`): detection, stand-ins and restore, policies, the gateway in both wire formats with streaming, receipts, vaults, auth, phone sign-in and the intel list. A recorded end-to-end run with real clients (curl, the OpenAI and Anthropic SDKs, Claude Code and an MCP client) checks that no planted value reaches the model (`scripts/e2e/real-clients.mjs`). Detection numbers and their limits: [BENCH.md](BENCH.md).
- **Not done yet:** billing (plans are listed, nothing is charged), SSO and SCIM, an SMS provider and breach-check key on the hosted service, and routing SMS by country.
- **Coming:** more gateway providers, console sign-in for the desktop app, and per-country SMS routing.

See [CHANGELOG.md](CHANGELOG.md).

<!-- readme:h:what-are-we-selling -->
## What are we selling?

ExtraTunnel is **open core**, and we'd rather say so plainly:

- **Free:** this code, the desktop app and gateway, the browser extension, the Android app and the benchmark, under the AGPL-3.0. Run the Cloud yourself, change it, ship your changes under the same licence. If you offer a changed version as a network service, the AGPL asks you to offer its source to its users.
- **Paid:** the hosted [ExtraTunnel Cloud](https://extratunnel.ai/pricing?utm_source=github&utm_medium=readme&utm_campaign=cloud) for teams (we run it, keep it updated and support it), and a [commercial licence](COMMERCIAL-LICENSE.md) for companies that want to embed ExtraTunnel in a closed product or can't accept the AGPL.

There are no ads, and we don't sell data.

<!-- readme:h:extratunnel-repositories -->
## ExtraTunnel repositories

| Repository | What it is |
| --- | --- |
| [shield-android](https://github.com/extratunnel/shield-android) | The Android app |
| [desktop](https://github.com/extratunnel/desktop) | The Mac and Windows app, with the on-device sealing engine and gateway |
| [browser-extension](https://github.com/extratunnel/browser-extension) | Seals ChatGPT, Claude and Gemini in the browser through your gateway |
| **[cloud](https://github.com/extratunnel/cloud)** | This repository |
| [bench](https://github.com/extratunnel/bench) | The detection benchmark and its held-out data |

<!-- readme:h:contributing -->
## Contributing

Detection fixes with a test, new country formats, gateway adapters and docs are all welcome. Start with [CONTRIBUTING.md](CONTRIBUTING.md); AI coding agents read [AGENTS.md](AGENTS.md). Before your first pull request is merged you sign the [Contributor Licence Agreement](CLA.md) by replying to the CLA bot: you keep your copyright, and ExtraTunnel may offer your contribution under the AGPL-3.0 and under its commercial licence. Everyone follows the [Code of Conduct](CODE_OF_CONDUCT.md).

<!-- readme:h:security -->
## Security

Found a vulnerability? Please don't open a public issue. Report it privately through [GitHub](https://github.com/extratunnel/cloud/security/advisories/new) or email **someet@extratunnel.ai**. We confirm within 3 working days. See [SECURITY.md](SECURITY.md).

<!-- readme:h:license -->
## License

- **Code:** [GNU Affero General Public License v3.0 only](LICENSE).
- **Commercial licence:** for closed products and enterprise terms, see [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) or email someet@extratunnel.ai.
- **Docs and screenshots:** [CC BY 4.0](LICENSE-docs).
- **Third-party material** (the Inter font, flag icons, product logos, word lists) keeps its own licence: see [NOTICE](NOTICE).

<!-- readme:h:trademarks-and-forks -->
## Trademarks and forks

Forks and self-hosted copies are welcome. "ExtraTunnel", the logo and the icons are trademarks and aren't covered by the licences above, so **a service you run for others needs its own name and logo**, and its own domains, sender address and legal pages. [CONTRIBUTING.md](CONTRIBUTING.md#forks-and-rebranding) lists the places to change, and [TRADEMARKS.md](TRADEMARKS.md) has the full policy. "Based on ExtraTunnel" is fine.

<!-- readme:footer -->
