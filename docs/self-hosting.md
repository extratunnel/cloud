# Self-hosting

ExtraTunnel Cloud is one Cloudflare Worker. Running your own copy needs a Cloudflare account and about fifteen minutes. Everything it stores stays in your account: one D1 database, one KV namespace and the `VaultStore` Durable Object class.

This guide lists the names of the secrets and settings, never their values. Keep the values in Cloudflare's secret store (`wrangler secret put`) or in `.dev.vars` for local work, which is git-ignored.

## What you need

- Node 22.18 or later.
- A Cloudflare account. The free plan runs it; the full phishing list (`INTEL_FULL_PHISHING`) needs Workers Paid for its CPU time.
- An SMTP mailbox that can send the sign-in links (port 465, TLS).
- Optional: an SMS provider (Twilio, MSG91 or Vonage) for phone sign-in, and a Have I Been Pwned or XposedOrNot key for breach checks.

`wrangler` is run through `npx wrangler@4`; `npx wrangler@4 login` signs it in to your account once.

## 1. Try it locally

```sh
npm ci
npm test
npm run secrets:dev        # .dev.vars with DEV=1 and fresh MASTER_KEY and RECEIPT_SIGNING_KEY
echo "DEV_ORIGIN=http://localhost:8799" >> .dev.vars
npm run migrate:local
npm run dev                # http://localhost:8799
```

With `DEV=1`, sign-in links come back in the response and are not emailed. `wrangler dev` rewrites each request to the first hostname in `routes`; with `DEV_ORIGIN` set to the address your browser uses, one local address serves both the console and the API.

## 2. Create the resources

```sh
npx wrangler@4 d1 create extratunnel-cloud
npx wrangler@4 kv namespace create extratunnel-intel
```

Each command prints an id. Put them into `wrangler.toml`, which ships with placeholders:

| Placeholder in `wrangler.toml` | Value |
| --- | --- |
| `account_id = "<your-cloudflare-account-id>"` | Your account id (`npx wrangler@4 whoami`) |
| `database_id = "<your-d1-database-id>"` | From `d1 create` |
| `id = "<your-kv-namespace-id>"` | From `kv namespace create` |

Then create the tables:

```sh
npm run migrate:remote
```

## 3. Change the names and addresses

| Setting | Where | What to put |
| --- | --- | --- |
| `routes` | `wrangler.toml` | Your two hostnames. A host that starts with `api.` serves only the API (no cookies); one that starts with `console.` serves the console and its API. Any other host, such as `*.workers.dev`, serves both |
| `CONSOLE_ORIGIN`, `API_ORIGIN` | `[vars]` in `wrangler.toml` | The full origins of those hostnames, used in links and emails |
| `SMTP_HOST`, `SMTP_USER` | `[vars]` | Your mail server and the sending address |
| `TEST_NUMBERS` | `[vars]` | Phone numbers that sign in with `TEST_CODE` and get no SMS (for app review and smoke tests). The shipped value is a reserved test number |
| `STATIC_ORIGINS` | `src/index.ts` | The browser origins allowed to call the app endpoints. Replace the ExtraTunnel ones with yours |
| Sender name and footer | `src/mail.ts` | The `EHLO` name, `Message-ID` domain and the footer line |
| Links in API answers | `src/index.ts` (`GET /v1` and the API host's root) | Your docs and console addresses |
| Legal pages | `public/legal/` | Your own terms; the shipped DPA is ExtraTunnel's |

[CONTRIBUTING.md](../CONTRIBUTING.md#forks-and-rebranding) lists the brand files to change if you run it as a service for others.

## 4. Set the secrets

Required:

| Name | What it is |
| --- | --- |
| `MASTER_KEY` | 32 random bytes, base64. Wraps each vault's data key and derives the per-workspace keys. **Keep it stable**: replacing it makes stored vault data, redaction sessions and saved provider keys unreadable |
| `RECEIPT_SIGNING_KEY` | An Ed25519 private key (PKCS#8, base64) that signs receipts. Its public key is served at `GET /v1/receipts/public-key` |
| `SMTP_PASS` | The password for `SMTP_USER` |
| `TEST_CODE` | The fixed six-digit code for `TEST_NUMBERS` |

`npm run secrets:put` generates `MASTER_KEY` and `RECEIPT_SIGNING_KEY` and pipes them into `wrangler secret put` without printing them. Set the others with `npx wrangler@4 secret put NAME`.

Optional (each feature stays off until its secrets are set):

| Name | Turns on |
| --- | --- |
| `SMS_PROVIDER` (a var: `twilio`, `msg91` or `vonage`) | SMS for phone sign-in |
| `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_VERIFY_SID` | Twilio Verify |
| `MSG91_AUTH_KEY`, `MSG91_TEMPLATE_ID` | MSG91 (needs DLT registration for India) |
| `VONAGE_API_KEY`, `VONAGE_API_SECRET`, `VONAGE_FROM` | Vonage |
| `HIBP_API_KEY` or `XON_API_KEY` | Email breach checks (`POST /v1/breach/email`) |
| `INTEL_FULL_PHISHING` (a var, `"1"`) | The full Phishing.Database list in the threat-intel domain list |

Local development only: `DEV` (`"1"`) and `DEV_ORIGIN`. Leave `DEV` unset in production: it returns sign-in links in responses.

[AUTH.md](../AUTH.md) compares the SMS and breach-check providers.

## 5. Deploy

```sh
npm run deploy
```

Open your console address, sign in with your email, and the first workspace is yours. The cron triggers in `wrangler.toml` clean up expired sign-in links and sessions daily and rebuild the threat-intel list every 6 hours; the first request after a deploy also starts a rebuild.

## Plans and limits

New workspaces start on the `free` plan, the only one whose limits are enforced (10,000 calls a month, 60 a minute). On your own copy, lift them for a workspace with:

```sh
npx wrangler@4 d1 execute extratunnel-cloud --remote \
  --command "UPDATE workspaces SET plan = 'enterprise' WHERE id = 'ws_…'"
```

The plan definitions are `PLANS` in `src/db.ts`.

## Updating

Pull the new version, read [CHANGELOG.md](../CHANGELOG.md), run `npm run migrate:remote` if `migrations/` changed, then `npm run deploy`. Migrations only add; they don't rewrite applied ones.

## Backups

D1's Time Travel restores the database to any minute in the last 30 days on Workers Paid (7 days on the free plan); see Cloudflare's D1 docs. Vault records live in Durable Objects and are encrypted with keys derived from `MASTER_KEY`, so keep a copy of `MASTER_KEY` somewhere safe, outside Cloudflare.
