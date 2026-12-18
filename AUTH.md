<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi) -->
# ExtraTunnel Cloud: app sign-in, devices, threat intel and breach checks

This is the contract for the ExtraTunnel security apps (Android first, then iOS, Windows, macOS and Linux).

- **Base URL:** `https://api.extratunnel.ai`. All bodies are JSON unless a section says otherwise.
- **Source:** `src/appauth.ts`, `src/sms.ts`, `src/otp.ts`, `src/devices.ts`, `src/intel.ts`, `src/breach.ts` and migration `0003_phone_auth_intel.sql`.
- **Tests:** `test/mobile.test.ts`. Run them with `npm test`.

Errors always look like this:

```json
{ "error": { "code": "wrong_code", "message": "That code is not right. 4 tries left.", "attempts_left": 4 } }
```

Show `message` to the person. Branch on `code`. A `429` carries `retry_after` in seconds.

## Sign-in flow

```
phone/start ──► phone/verify ──► token ──► (needs_profile?) profile ──► email/verify
                                   │
                                   └──► devices, posture, intel reports, breach check, me, logout, delete
```

1. The app asks for a phone number and calls `phone/start`.
2. The person types the 6-digit SMS code, and the app calls `phone/verify`. The response holds the **token**.
3. If `needs_profile` is true, the app asks for a name and email and calls `profile`. That sends a 6-digit code by email.
4. The person types that code, and the app calls `email/verify`.

### Tokens

We use **opaque bearer tokens, not JWTs**:

- Format: `ets_` followed by 48 characters from `[A-Za-z0-9]`.
- Send it as `Authorization: Bearer ets_…`.
- The server stores only a SHA-256 hash of the token.
- A token lasts **90 days** and is extended to 90 days again on use (at most once a day). An unused token expires after 90 days.
- We chose opaque tokens so that sign-out and account deletion take effect at once. Each call already reads D1, so this costs nothing extra.
- `401` with `invalid_token` means the token has expired, was signed out or the account was deleted. The app should then start the sign-in flow again.
- Store the token in Android Keystore-backed EncryptedSharedPreferences, or in the OS keychain on desktop.

A phone account owns a **personal workspace** (name "Personal", role `owner`), so it uses the same accounts, workspaces and members as the console. Console email sign-in (`/auth/start`, `/auth/verify`) is unchanged.

## Endpoints

### `POST /v1/auth/phone/start`

Request:

```json
{ "phone": "+15555550123" }
```

The number must be in E.164 form. Spaces, dashes, dots and brackets are removed, and a leading `00` becomes `+`.

Success (`200`):

```json
{ "challenge_id": "pc_…", "delivery": "sms", "retry_after": 30, "expires_in": 300 }
```

- `delivery` is `"sms"` when a provider sent a text message.
- `delivery` is `"test"` when the number is in the `TEST_NUMBERS` allow-list. These numbers never get a text message: they sign in with the `TEST_CODE` secret, which the tester already knows. This works like Firebase test numbers and is meant for app review, demos and smoke tests. Only in local development (`DEV=1`) does the response also include `"dev_code": "<6 digits>"`; in production the code is not echoed.
- When no SMS provider is configured and the number is not a test number, the call fails with `503`:

  ```json
  { "error": { "code": "sms_unavailable", "delivery": "unavailable", "message": "Phone sign-in by SMS is not switched on yet. …" } }
  ```

  No code is created and no `dev_code` is returned.

Codes are 6 digits and expire in 5 minutes. They are stored as `HMAC-SHA256(pepper, salt | challenge_id | code)`. The pepper is derived from `MASTER_KEY`, and each challenge has its own salt.

A new code closes any earlier open code for the same number.

Limits:

| Limit | Value | Error code |
|---|---|---|
| Wait between codes to one number | 30 s | `too_soon` (429) |
| Codes per number | 5 per hour, 10 per day | `rate_limited` (429) |
| Codes per IP address | 10 per 10 min, 30 per day | `rate_limited` (429) |
| Number lockout | After 3 locked codes in an hour, the number is locked for 1 hour | `phone_locked` (429) |

Other errors:

- `bad_phone` (400)
- `sms_failed` (502)

### `POST /v1/auth/phone/verify`

Request:

```json
{ "challenge_id": "pc_…", "code": "123456" }
```

Success (`200`):

```json
{
  "token": "ets_…",
  "token_type": "Bearer",
  "expires_in": 7776000,
  "user": { "id": "usr_…", "phone": "+15555550123", "name": null, "email": null, "email_verified": false },
  "needs_profile": true
}
```

- `needs_profile` is true until the account has a name and a verified email.
- Each code allows **5 tries**. Every try is counted before it is checked, so parallel guesses cannot get round the limit.
- A wrong code returns `wrong_code` (400) with `attempts_left`.
- The fifth wrong try, and any try after it, returns `too_many_attempts` (429). The right code no longer works after that.
- An expired or used code returns `code_expired` (400).
- A code that is not 6 digits returns `bad_code` (400).
- Each IP address may verify 30 times per 10 minutes.
- Signing in again with the same number returns the same account.

### `POST /v1/auth/profile` (Bearer)

Request:

```json
{ "name": "Asha Rao", "email": "asha@example.com" }
```

Success (`200`):

```json
{ "sent": true, "email": "asha@example.com", "expires_in": 600, "retry_after": 30 }
```

- The name is saved straight away. The email is saved only after it is verified. Until then, `GET /v1/me` shows it as `pending_email`.
- The email has a 6-digit code. It is branded (ExtraTunnel mark, night background, orange accents), comes from `someet@extratunnel.ai` through Spacemail, and expires in **10 minutes** with **5 tries**.
- Any email domain is allowed here. The work-email-only rule applies to console sign-in only.
- If the email is already verified on this account, the response is `{ "sent": false, "email_verified": true }` and no email is sent.
- If the email belongs to another account that has a **different** phone number, the call fails with `409 email_in_use`.

Limits:

| Limit | Value |
|---|---|
| Wait between emails | 30 s |
| Emails per account | 3 per 10 min, 8 per day |
| Emails per address | 5 per day |

Errors:

- `mail_failed` (502)
- `mail_not_configured` (503)

### `POST /v1/auth/email/verify` (Bearer)

Request:

```json
{ "code": "123456" }
```

Success (`200`):

```json
{ "email_verified": true, "linked": false, "user": { … } }
```

The errors are the same as for the phone code: `wrong_code` with `attempts_left`, `too_many_attempts`, `code_expired` and `no_pending_email`.

**Account linking:** the email may already have an ExtraTunnel account, for example a console user who signed in by email link. Proving the email is all the console asks for, so this phone account is folded into that account:

- the phone moves to the existing account;
- the same token keeps working;
- the response has `"linked": true`, and `user.id` is now the existing account's id;
- devices move across with the account;
- the empty personal workspace is removed.

### `POST /v1/auth/email/resend` (Bearer)

Sends a fresh code to the pending email. It has the same limits as `profile`.

If nothing is pending, it fails with `400 no_pending_email`.

### `GET /v1/me` (Bearer)

The response keeps the console's fields (`kind`, `id`, `role`, `permissions`, `workspace`, `workspaces`). For people it adds:

```json
{ "user": { "id": "…", "phone": "…", "name": "…", "email": "…", "email_verified": true }, "needs_profile": false, "pending_email": null }
```

### `POST /v1/auth/logout` (Bearer)

Response:

```json
{ "signed_out": true }
```

Only this token is ended.

### `DELETE /v1/me` (Bearer): account deletion

The Play Store requires this. Response:

```json
{ "deleted": true }
```

It deletes:

- the user;
- every session and app token;
- devices and their posture history;
- number reports;
- pending codes;
- cached breach results;
- memberships;
- every workspace where the person is the **only member**, including its keys, policies, vaults (whose stored data is wiped), receipts and audit.

If the person is the only owner of a workspace that has other members, the call fails with `409 last_owner`. The response lists those workspaces, and the person must make someone else an owner first.

### `POST /v1/devices` (Bearer): register a device

Request:

```json
{ "platform": "android", "model": "Pixel 9", "os": "Android 16", "app_version": "0.1.0", "name": "Asha's phone", "install_id": "<random id the app keeps>" }
```

- `platform` must be one of `android`, `ios`, `windows`, `macos` or `linux`.
- `install_id` is optional but recommended. It is stored as a hash. Registering again with the same `install_id` updates the existing device and returns it with `"existing": true`, instead of creating a duplicate.
- Success is `201` with the device, including `id` and a `posture` that starts as `null`.
- An account can have up to 20 devices (`409 too_many_devices`).

### `POST /v1/devices/{id}/posture` (Bearer)

Request:

```json
{ "checks": { "screen_lock": true, "no_root": false, "play_protect": null, "filevault": "n_a" }, "score": 82 }
```

Each check value can be:

- `true` or `"pass"`
- `false` or `"fail"`
- `null` or `"unknown"`
- `"n_a"` (not applicable)

`checks` can also be a list like `[{ "id": "screen_lock", "status": "pass" }]`.

Known check ids:

- **Phone:** `screen_lock`, `encryption`, `patch_recent`, `no_root`, `bootloader_locked`, `play_protect`, `usb_debug_off`, `dev_options_off`, `unknown_sources_off`, `wifi_secure`, `private_dns`, `dns_shield_on`, `firewall_on`, `call_screening_on`, `notif_guard_on`, `no_risky_apps`, `no_screen_share_running`, `breach_clear`, `password_safe`, `ai_shield_on`, `lan_no_unknown`, `no_open_ports`, `tls_not_intercepted`.
- **Desktop:** `filevault`, `bitlocker`, `firewall_os`, `gatekeeper`, `sip`, `os_updates`, `defender`.

Response:

```json
{ "device_id": "…", "score": 82, "computed_score": 80, "passed": 4, "failed": 1, "unknown": 1, "ignored": ["contacts"], "at": 1797… }
```

- Unknown ids are not stored. They come back in `ignored`.
- If you send `score` (0 to 100), it is stored. Otherwise the server stores `computed_score`, which is `round(100 × passed / (passed + failed))`.
- **Only check results, the score and the counts are stored.** Never send message contents, contacts, call logs or app lists. Fields other than known check ids are dropped.
- The last 30 posture reports per device are kept.
- Each device may report 60 times per hour.

### `GET /v1/devices` (Bearer)

The response has `data`: your devices, with the latest posture of each.

For console roles that can read usage, the response also includes:

- `devices`: every device in the workspace (for the future family and company console);
- the earlier fields: `enrollment` and `products`.

### `DELETE /v1/devices/{id}` (Bearer)

Removes the device and its posture history.

### `GET /v1/intel/domains?since=<version>`: the blocklist (no auth)

This returns a **gzip file** (`content-type: application/gzip`) with the full list. Decompress it on the device.

The file looks like this:

```
# ExtraTunnel threat-intel domain blocklist
# version: a990c833956c91d8e275
# generated: 2026-12-17T11:12:38.000Z
# format: <domain> <category>  (category: phishing | malware | scam | tracker); an entry also covers its subdomains
example-bad.com malware
```

- **An entry covers its subdomains.** For example, `evil.com` also blocks `a.evil.com`. Match the name, then each parent, down to two labels.
- Response headers:
  - `ETag: "<version>"`
  - `x-intel-version`
  - `x-intel-count`
  - `x-intel-generated`
- Send `?since=<version>`, or `If-None-Match: "<version>"`, to get `304` with no body when the list has not changed.
- The list is rebuilt every 6 hours by a Cron Trigger. A good polling rate is every 6 to 12 hours.
- Size: about 40,000 domains, which is about 300 KB as gzip.
- When the list is not built yet, the call fails with `503 intel_not_ready` and `retry_after: 60`.

### `GET /v1/intel/sources` (no auth)

Returns the current version, the counts per category, and every feed with its licence. See `INTEL_SOURCES.md`.

### `GET /v1/intel/domain/{name}` (no auth)

Returns the verdict for a single domain, from 64 KV shards of the same list. Example:

```json
{ "domain": "login.bad.example", "verdict": "block", "category": "phishing", "matched": "bad.example", "version": "…" }
```

- `verdict` is `"block"` or `"allow"`.
- `name` may also be a URL. Only its host name is used.
- Each IP address may look up 240 domains per minute.
- Use the downloaded list on the device for every DNS lookup. This endpoint is for one-off checks, such as a link in a message.

### `GET /v1/intel/number/{e164}` (no auth)

`+` may be sent as is or as `%2B`. Example response:

```json
{
  "e164": "+15555550124", "score": 45, "label": "telemarketing", "categories": ["telemarketing"],
  "reports": 0, "counts": { "scam": 0, "spam": 0, "telemarketing": 0, "fraud": 0, "safe": 0 },
  "min_reporters": 3, "community": false,
  "pattern": { "id": "in_trai_140", "note": "India 140-series: TRAI assigns this series to registered telemarketers…" }
}
```

How the score is worked out:

- **Community reports count only once at least 3 different people have reported a bad category** (`scam`, `spam`, `telemarketing` or `fraud`). Below that the community score is 0.
- Each person has one report per number. A new report replaces their old one. Reports older than a year are ignored.
- The weighted sum is: `fraud` × 1, `scam` × 1, `spam` × 0.6, `telemarketing` × 0.35.
- `score = round(100 × (1 − e^(−weighted/4)) × bad / (bad + safe))`. So "safe" reports pull the score down.
- `label` can be one of these:
  - `likely_scam` or `likely_fraud` (score 60 or more)
  - `possible_scam` or `possible_fraud`
  - `spam`
  - `telemarketing`
  - `reported_safe` (3 or more safe reports, and more safe than bad)
  - a pattern label (`telemarketing`, `business_service`, `premium_rate` or `fictional`)
  - `unknown`
- Seed patterns are published numbering rules only. We do not keep lists of "known scam numbers". If a pattern gives a higher score than the community, the pattern's score and label win.

| Pattern | Numbers | Label | Score |
|---|---|---|---|
| `in_trai_140` | +91 140XXXXXXX (TRAI's telemarketer series) | `telemarketing` | 45 |
| `in_trai_1600` | +91 1600XXXXXX (DoT/TRAI series for bank and financial-service calls) | `business_service` | 0 |
| `nanp_900` | +1 900XXXXXXX (premium rate) | `premium_rate` | 35 |
| `uk_09` | +44 9XXXXXXXXX (premium rate) | `premium_rate` | 35 |
| `nanp_555_01` | +1 NXX 555-01XX (reserved for fiction) | `fictional` | 0 |

- Report notes are never returned by this endpoint.
- Each IP address may look up 120 numbers per minute.

### `POST /v1/intel/number/report` (Bearer)

Request:

```json
{ "e164": "+14155550125", "category": "scam", "note": "said I won a prize" }
```

- `category` must be one of `scam`, `spam`, `telemarketing`, `fraud` or `safe`.
- `note` is optional, up to 280 characters. It is stored and never shown.
- The response is `{ "reported": true, …, "number": <same as the lookup> }`.
- Each account may send 20 reports per hour and 60 per day.
- You cannot report your own number (`400 own_number`).

### `POST /v1/breach/email` (Bearer)

Request: `{}`. You may also send `{ "email": "<your own verified email>" }`.

- Checks only the caller's own **verified** email.
  - Without a verified email: `403 email_not_verified`.
  - With any other address: `403 not_your_email`.
- When no breach provider is configured, the response is:

  ```json
  { "available": false, "reason": "…" }
  ```

  This is the current state.
- When a provider is configured, the response is:

  ```json
  { "available": true, "provider": "hibp", "email": "…", "breached": true, "count": 1,
    "breaches": [{ "name": "Adobe", "date": "2013-10-04", "data_classes": ["Email addresses", "Passwords"] }],
    "checked_at": 1797…, "cached": false, "attribution": "Breach data from Have I Been Pwned…" }
  ```

- Results are cached for 24 hours, keyed by a hash of the provider and the email.
- Each account may make 10 fresh lookups per day.
- **Show the `attribution` text in the app.** HIBP's licence requires it.
- Provider order: HIBP (`HIBP_API_KEY`) first, then XposedOrNot with a paid key (`XON_API_KEY`). The free XposedOrNot API is for non-commercial use only, so it is not used. See `INTEL_SOURCES.md`.

### Pwned Passwords: on the device only

There is no server endpoint for this. The apps check passwords with k-anonymity:

1. Compute SHA-1 of the password.
2. Call `GET https://api.pwnedpasswords.com/range/<first 5 hex>` with the header `Add-Padding: true`.
3. Compare the remaining 35 characters locally.

The password, and its full hash, never leave the device. No key is needed. The data is licensed CC BY 4.0, so credit Have I Been Pwned in the app.

## Security notes

- **Codes and tokens:** codes are stored as salted and peppered HMACs. Tokens and install ids are stored as SHA-256. Code checks use constant-time comparison.
- **Logs:** they never contain codes, full phone numbers or full emails. Phones are masked (`+91•••••••210`) and emails are masked (`a••@e••••••.com`).
- **Audit:** the audit log labels phone-only users by their masked phone.
- **CORS:** the app endpoints are meant for native apps, which send no `Origin`. Browser preflights for `/v1/auth/*`, `/v1/intel/*`, `/v1/devices*`, `/v1/breach/*` and `DELETE /v1/me` are answered only for these origins:
  - `https://console.extratunnel.ai`
  - `https://extratunnel.ai`
  - `https://www.extratunnel.ai`
  - `http://localhost` and `http://127.0.0.1`, on any port (desktop app web views)
- **Clean-up:** the daily cron removes expired codes, app sessions and breach-cache rows.

## Configuration

| Name | Kind | Purpose |
|---|---|---|
| `TEST_NUMBERS` | var (`wrangler.toml`) | Comma-separated E.164 numbers that never get an SMS. Now `+15555550100`. |
| `TEST_CODE` | secret | The fixed 6-digit code for test numbers. Keep the team's copy in a password manager or the system keychain, not in a file. |
| `SMS_PROVIDER` | var | `twilio`, `msg91` or `vonage`. Unset means SMS is off. **Unset now.** |
| `TWILIO_ACCOUNT_SID`, `TWILIO_AUTH_TOKEN`, `TWILIO_VERIFY_SID` | secrets | Twilio Verify |
| `MSG91_AUTH_KEY`, `MSG91_TEMPLATE_ID` | secrets | MSG91 OTP API. The template must be DLT-registered. |
| `VONAGE_API_KEY`, `VONAGE_API_SECRET`, `VONAGE_FROM` | secrets / var | Vonage SMS API |
| `HIBP_API_KEY` | secret | Breach checks through Have I Been Pwned. **Unset now.** |
| `XON_API_KEY` | secret | Breach checks through XposedOrNot xonPlus (paid). **Unset now.** |
| `INTEL_FULL_PHISHING` | var | `"1"` adds the full Phishing.Database list (about 400,000 domains, about 4 MB gzip). It needs Workers Paid CPU time. |
| `INTEL` | KV binding | Namespace `extratunnel-intel` (`<your-kv-namespace-id>`) |

To switch SMS on:

```sh
npx wrangler@4 secret put TWILIO_ACCOUNT_SID   # …and the other secrets for the chosen provider
```

Then add `SMS_PROVIDER = "twilio"` under `[vars]` in `wrangler.toml` and deploy.

## Choosing an SMS provider

Nothing paid is switched on by default. Until you choose a provider, only the test numbers can sign in. All prices are rough, as of late 2026, before tax. Check the providers' own pricing pages before you decide.

| Provider | How it works here | India (+91) | US (+1) | Setup and registration |
|---|---|---|---|---|
| **Twilio Verify** | Twilio makes, sends and checks the code ("managed"). We still count tries and lock out. | About $0.05 per successful verification plus the SMS fee (about $0.08 per text). Roughly **$0.13 each**. | $0.05 plus about $0.01 for the text. Roughly **$0.06 each**. | Fastest to start. Verify uses Twilio's own registered senders and templates in most countries, so no 10DLC work is needed in the US. Confirm with Twilio how India DLT is handled for your account. Has fraud guard against SMS pumping. |
| **MSG91** | Our own code, sent through MSG91's OTP API with your template. | About ₹0.20–0.25 per SMS (**~$0.003**). The cheapest option for India. | Available, but priced per country. Much dearer than India, and US sending needs a registered sender. | **India requires DLT registration** before any SMS goes out. Register the business as a Principal Entity on a DLT portal (Jio, Airtel, Vi or BSNL; some portals charge a one-time fee of about ₹5,900). Register a 6-character sender header, register the OTP text as a template, then put MSG91's matching template id in `MSG91_TEMPLATE_ID`. This takes a few days. |
| **Vonage** | Our own code, sent through the Vonage SMS API. | About $0.05–0.08 per SMS. Needs DLT registration through Vonage. | About $0.008 per SMS plus carrier fees. | US A2P SMS needs 10DLC or toll-free verification first. Vonage Verify (managed, like Twilio) exists but is not wired in. |

A common setup is **MSG91 for +91 and Twilio Verify for everything else**. Today `SMS_PROVIDER` picks one provider. Routing by country code would be a small change in `src/sms.ts`.

## Choosing a breach-check provider

| Option | Cost | Commercial use |
|---|---|---|
| **Have I Been Pwned API** (`HIBP_API_KEY`) | From about $4.50 a month for 10 requests per minute (the "Pwned 1" tier). Higher tiers for more. | Allowed. Attribution (CC BY 4.0) required. |
| XposedOrNot xonPlus (`XON_API_KEY`) | From $9 a month | Allowed under a paid plan. The **free API is non-commercial only**, so we do not use it. |

Until a key is set, `POST /v1/breach/email` answers `{ "available": false, "reason": … }`. Pwned Passwords is free and runs on the device.
