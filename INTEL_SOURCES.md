<!-- SPDX-License-Identifier: CC-BY-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi) -->
# Threat-intel sources and their terms

ExtraTunnel is a commercial product, so we only redistribute feeds whose licences allow commercial use. We checked each licence or terms page on **17 December 2026**. Re-check them before adding a feed.

`GET /v1/intel/sources` returns the live list of feeds with their licence and entry count.

The blocklist is rebuilt every 6 hours by a Cron Trigger (`23 */6 * * *`), and the first request after a deploy also starts a rebuild. It is stored in KV namespace `extratunnel-intel`.

## Used

| Feed | Category | Licence or terms | Notes |
|---|---|---|---|
| [ShadowWhisperer BlockLists](https://github.com/ShadowWhisperer/BlockLists): `Lists/Malware` | malware | **Unlicense** (public domain) | Malware, browser hijackers, PUPs, phishing sites and remote-support scammers. About 27,000 domains. |
| ShadowWhisperer BlockLists: `Lists/Scam` | scam | **Unlicense** | Fake shops, fake freight, gift-card and tech-support scams. About 6,000 domains. |
| [Scam Blocklist by DurableNapkin](https://github.com/durablenapkin/scamblocklist) (`hosts.txt`) | scam | **MIT** | About 2,000 domains. |
| [FadeMind hosts.extras](https://github.com/FadeMind/hosts.extras): `add.Risk` | malware | **MIT** | One of the MIT-licensed inputs to StevenBlack/hosts (see below). About 2,000 domains. |
| FadeMind hosts.extras: `add.2o7Net` | tracker | **MIT** | Adobe/Omniture (2o7) tracking hosts. A StevenBlack/hosts input. About 2,000 domains. |
| [AdGuard cname-trackers](https://github.com/AdguardTeam/cname-trackers): `combined_original_trackers_justdomains.txt` | tracker | **MIT** | Trackers that are often hidden behind CNAMEs. About 100 domains. |
| [Phishing.Database](https://github.com/Phishing-Database/Phishing.Database): `phishing-domains-NEW-today.txt` | phishing | **MIT** | New phishing domains each day. Each refresh adds them to a rolling 30-day set kept in KV (`phish:recent`). The set starts small, so the phishing category grows over the first weeks. |
| Phishing.Database: `phishing-domains-ACTIVE.txt` (**opt-in**, `INTEL_FULL_PHISHING=1`) | phishing | **MIT** | About 393,000 domains (11 MB raw, about 4 MB gzip). Off by default because a rebuild takes about 0.5 s of CPU and would make the phone download 13 times bigger. Turn it on once the account is on Workers Paid if you want full coverage. |

Total today: about 40,000 domains, about 300 KB as gzip.

A built-in never-block list keeps a bad feed entry from breaking phones. It covers the exact names `google.com`, `apple.com`, `amazonaws.com`, `github.io`, `000webhostapp.com`, `workers.dev` and the like (see `NEVER` in `src/intel.ts`). Subdomains of those can still be listed.

## Asked for but not used

| Feed | Why not |
|---|---|
| **abuse.ch URLhaus** | Since 21 Oct 2026, file exports need an Auth-Key from auth.abuse.ch, so registration is required. Under abuse.ch's Terms of Use, free access is for **not-for-profit purposes**: "those with commercial or for-profit needs may require a paid subscription" through Spamhaus. URLhaus data is *not* CC0; only Feodo Tracker, SSL Blacklist and YARAify are. Mirrors of it, such as malware-filter/urlhaus-filter, carry the same data and the same terms. Skipped. |
| **StevenBlack/hosts** (unified `hosts`) | The repository is MIT, but the unified file merges sources with their own licences. These include the **MVPS hosts file (CC BY-NC-SA 4.0)** and **Dan Pollock's someonewhocares list (non-commercial, with attribution)**, which do not allow commercial redistribution. We use StevenBlack's MIT-licensed inputs directly instead (FadeMind add.Risk and add.2o7Net). StevenBlack's own ad-hoc list (MIT) could be added as well. Other inputs: AdAway (CC BY 3.0, attribution needed), KADhosts (CC BY-SA 4.0, share-alike) and yoyo.org (no stated licence). Each of those needs a separate decision. |
| **OpenPhish Community feed** | The feed's README says "**Non-commercial use only**" and refers to openphish.com/terms.html. Skipped. OpenPhish sells commercial feeds. |
| **PhishTank** | Needs registration for an application key, and its terms limit use. Skipped. |
| **Hagezi DNS blocklists** (including the threat-intel and "fake" scam lists) | High quality, but **GPL-3.0**. Redistributing them would put our combined list under GPL-3.0 terms. That may be acceptable, but it is an open decision. Not used. |
| **Phishing Army** | CC BY-NC 4.0 (non-commercial). Not used. |

## Breach-check providers

| Provider | Terms | Status |
|---|---|---|
| **Have I Been Pwned API v3** | Paid API key (from about $4.50 a month). Commercial use allowed. Data licensed **CC BY 4.0**, so attribution is required: the API returns an `attribution` string for the app to show. | Built, **off** until `HIBP_API_KEY` is set. |
| **XposedOrNot** | Terms section 5: the free API may be used in "personal projects, research, education, and free or open-source tools", and only if you "do not charge for or earn revenue from the tool or the data". "If you are building our data into a paid product … [a] xonPlus subscription is your license for commercial use." Attribution is required. The free tier is limited to 2 requests a second, 25 an hour and 100 a day per IP. Bulk harvesting and redistributing raw breach data are not allowed. | The free tier is **not** usable for ExtraTunnel. Built for a paid xonPlus key (`XON_API_KEY`, sent as `x-api-key`; check the header name against the xonPlus documentation when you subscribe). **Off.** |
| **Pwned Passwords** (range API) | Free, no key, CC BY 4.0. | Checked on the device only, using k-anonymity. There is no server endpoint. |

## Phone-number intel

There are no third-party number feeds. Scores come from **community reports** (at least 3 different reporters before a number gets a score) plus **published numbering rules** only:

- TRAI's 140 telemarketer series and the 1600 series for financial-service calls in India.
- Premium-rate +1 900 and UK 09 numbers.
- The NANP 555-01XX fictional range.

We do not seed "known scam numbers".
