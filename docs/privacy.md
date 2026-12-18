# Privacy and data flows

What ExtraTunnel Cloud receives, stores and sends on, with the code that does it. It matches the README's "What leaves your device" table. For the hosted service, ExtraTunnel is the operator and the [privacy policy](https://extratunnel.ai/legal/privacy?utm_source=github&utm_medium=readme&utm_campaign=cloud) and [DPA](../public/legal/dpa.html) apply; for a copy you run, you are. If you find a flow that isn't listed here, please [report it](../SECURITY.md).

## What it stores

| Data | Where | How long | Code |
| --- | --- | --- | --- |
| Text sent to detect, redact, files, guard, MCP or the gateway | Memory only, for the length of the request | Not stored | `src/api.ts`, `src/gateway.ts`, `src/mcp.ts` |
| The mapping from stand-ins to real values (a redaction session) | The workspace's Durable Object, AES-GCM with a key derived from `MASTER_KEY` | Until the session expires: 1, 7 or 30 days by plan, or `ttl_seconds`. `session: false` keeps nothing. An hourly job drops expired sessions | `src/vault.ts` (redaction sessions) |
| Vault records | One Durable Object per vault. Each field is encrypted on its own with the vault's data key, which `MASTER_KEY` wraps. EU vaults are created in Cloudflare's EU jurisdiction; other regions are location hints | Until deleted | `src/vault.ts` |
| Saved provider keys (OpenAI, Anthropic) | D1, encrypted | Until deleted | `src/api.ts` (`/v1/provider-keys`) |
| Accounts: email; name and phone number if given; workspaces, members and roles | D1 | Until the account is deleted (`DELETE /v1/me`) | `src/auth.ts`, `src/appauth.ts` |
| API keys | D1, as SHA-256 hashes | Until revoked | `src/auth.ts` |
| Receipts | D1: surface, verdict, provider, model, timing and the **kinds and counts** of what was found and sealed. No values | Forever by default; 30 to 3650 days if set | `src/receipts.ts`, `src/privacy.ts` |
| Audit log | D1: who did what, when, from which IP | Forever by default; 90 to 3650 days if set | `src/db.ts`, `src/privacy.ts` |
| Usage counters, rate-limit windows, clients seen | D1 | Rolling | `src/db.ts` |
| Data-subject requests | D1, as a keyed hash of the subject, not the value | Until deleted | `src/privacy.ts` |
| Sign-in links, email and SMS codes, sessions | D1 | Minutes to days; a daily job deletes expired ones | `src/auth.ts`, `src/otp.ts` |
| Devices (from the ExtraTunnel apps): name, model, OS, app version, an install hash; security check results | D1 | Until the device is removed | `src/devices.ts` |
| Phone numbers reported as scams by app users, with a category and note | D1 | No automatic expiry | `src/intel.ts` |
| Breach-check results | D1, keyed by a hash of the email | 2 days | `src/breach.ts` |
| The threat-intel domain list | KV (`INTEL`) | Rebuilt every 6 hours | `src/intel.ts` |

Cloudflare, which runs the Worker, D1, KV and Durable Objects, is a processor for all of the above. Worker logs (`[observability]` in `wrangler.toml`) record requests (path, status, timing) and a few events. Sign-in events log phone numbers and email addresses masked (`+14••••••123`); request bodies are not logged.

## Where it connects

| Destination | What is sent | When | Code |
| --- | --- | --- | --- |
| `api.openai.com`, `api.anthropic.com` | The **sealed** request, with your provider key | Gateway calls | `src/gateway.ts` |
| `SMTP_HOST` (port 465, TLS) | Your email address and a sign-in link or code | Sign-in | `src/mail.ts` |
| `verify.twilio.com`, `control.msg91.com` or `rest.nexmo.com` | Your phone number (and, for MSG91 and Vonage, the code) | Phone sign-in, only when `SMS_PROVIDER` is set | `src/sms.ts` |
| `haveibeenpwned.com` or `api.xposedornot.com` | The email address being checked | `POST /v1/breach/email`, only when a key is set | `src/breach.ts` |
| `raw.githubusercontent.com`, `github.com` | Nothing from users: plain downloads of the public feeds in [INTEL_SOURCES.md](../INTEL_SOURCES.md) | Every 6 hours | `src/intel.ts` |

There are no analytics, trackers or third-party scripts in the console; its content security policy allows only its own origin.

## Choices an operator makes

- **Retention** of receipts and the audit log: Settings in the console (the workspace's `retention` setting). `POST /v1/privacy/retention/run` applies it at once; a daily job applies it otherwise.
- **Session length:** per workspace, within the plan's limit.
- **Region** of each vault, fixed when it is created.
- **SMS and breach checks:** off until their secrets are set ([self-hosting.md](self-hosting.md)).
