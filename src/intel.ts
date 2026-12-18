// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Threat intel for the security apps:
//  - a domain blocklist (phishing, malware, scam, tracker) built by a Cron Trigger from open feeds with licences
//    that allow commercial use (INTEL_SOURCES.md), kept in KV as one gzip file plus 64 lookup shards;
//  - phone number reputation from community reports, plus a few well-known numbering patterns.
import type { Ctx, Env, KV } from "./env.ts";
import { HttpError, now, str } from "./util.ts";
import { sha256hex } from "./crypto.ts";
import { all, one, run, rateLimit, ipKey } from "./db.ts";
import { requireUser } from "./appauth.ts";
import { normalizePhone, maskPhone } from "./otp.ts";

// ================================================================== domains
export type DomainCategory = "phishing" | "malware" | "scam" | "tracker";
/** Later categories win when a domain is on several lists. */
const SEVERITY: DomainCategory[] = ["tracker", "scam", "malware", "phishing"];

export interface Source { id: string; name: string; url: string; category: DomainCategory; licence: string; home: string; optional?: (env: Env) => boolean }

export const SOURCES: Source[] = [
  { id: "phishdb-new", name: "Phishing.Database: new today", category: "phishing", licence: "MIT", home: "https://github.com/Phishing-Database/Phishing.Database",
    url: "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-NEW-today.txt" },
  { id: "phishdb-active", name: "Phishing.Database: all active (opt-in, ~400k)", category: "phishing", licence: "MIT", home: "https://github.com/Phishing-Database/Phishing.Database",
    url: "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE.txt", optional: (env) => env.INTEL_FULL_PHISHING === "1" },
  { id: "sw-malware", name: "ShadowWhisperer BlockLists: Malware", category: "malware", licence: "Unlicense (public domain)", home: "https://github.com/ShadowWhisperer/BlockLists",
    url: "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Malware" },
  { id: "fademind-risk", name: "FadeMind hosts.extras: add.Risk (via StevenBlack/hosts)", category: "malware", licence: "MIT", home: "https://github.com/FadeMind/hosts.extras",
    url: "https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.Risk/hosts" },
  { id: "sw-scam", name: "ShadowWhisperer BlockLists: Scam", category: "scam", licence: "Unlicense (public domain)", home: "https://github.com/ShadowWhisperer/BlockLists",
    url: "https://raw.githubusercontent.com/ShadowWhisperer/BlockLists/master/Lists/Scam" },
  { id: "durablenapkin-scam", name: "Scam Blocklist by DurableNapkin", category: "scam", licence: "MIT", home: "https://github.com/durablenapkin/scamblocklist",
    url: "https://raw.githubusercontent.com/durablenapkin/scamblocklist/master/hosts.txt" },
  { id: "fademind-2o7", name: "FadeMind hosts.extras: add.2o7Net (via StevenBlack/hosts)", category: "tracker", licence: "MIT", home: "https://github.com/FadeMind/hosts.extras",
    url: "https://raw.githubusercontent.com/FadeMind/hosts.extras/master/add.2o7Net/hosts" },
  { id: "adguard-cname", name: "AdGuard CNAME-cloaked trackers (original)", category: "tracker", licence: "MIT", home: "https://github.com/AdguardTeam/cname-trackers",
    url: "https://raw.githubusercontent.com/AdguardTeam/cname-trackers/master/data/combined_original_trackers_justdomains.txt" },
];

/** Never block these exact names, whatever a feed says (a bad feed entry must not break phones). Subdomains can still be listed. */
const NEVER = new Set(("localhost local broadcasthost google.com googleapis.com gstatic.com android.com apple.com icloud.com microsoft.com windows.com " +
  "live.com office.com amazon.com amazonaws.com cloudflare.com cloudflare-dns.com github.com githubusercontent.com whatsapp.com whatsapp.net " +
  "facebook.com instagram.com youtube.com wikipedia.org mozilla.org extratunnel.ai 000webhostapp.com blogspot.com wordpress.com " +
  "sslip.io nip.io duckdns.org ngrok.io ngrok-free.app vercel.app netlify.app pages.dev workers.dev web.app firebaseapp.com " +
  "herokuapp.com azurewebsites.net windows.net cloudfront.net akamaihd.net github.io gitlab.io").split(" "));

const HOST_LINE = /^(?:(?:0\.0\.0\.0|127\.0\.0\.1|::1?)\s+)?([a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9_])?(?:\.[a-z0-9_](?:[a-z0-9_-]{0,62}[a-z0-9_])?)+)\.?\s*(?:#.*)?$/;
const IPV4 = /^\d+\.\d+\.\d+\.\d+$/;

export function parseList(text: string): string[] {
  const out: string[] = [];
  for (let line of text.split("\n")) {
    line = line.trim().toLowerCase();
    if (!line || line[0] === "#" || line[0] === "!") continue;
    const m = HOST_LINE.exec(line);
    if (!m) continue;
    const d = m[1];
    if (d.length > 253 || IPV4.test(d) || NEVER.has(d)) continue;
    out.push(d);
  }
  return out;
}

const SHARDS = 64;
export function shardOf(domain: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < domain.length; i++) { h ^= domain.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0) % SHARDS;
}

export interface IntelMeta {
  etag: string; generated_at: number; count: number; counts: Record<string, number>; bytes: number;
  sources: { id: string; name: string; category: string; licence: string; home: string; count: number; ok: boolean }[];
}

async function gzip(text: string): Promise<ArrayBuffer> {
  return new Response(new Blob([text]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer();
}

const RECENT_PHISH_DAYS = 30;

/** Fetch every feed, merge, and publish a new list version to KV. Returns the new meta, or null if nothing changed. */
export async function refreshIntel(env: Env, fetcher: typeof fetch = fetch): Promise<IntelMeta | null> {
  const kv = env.INTEL;
  if (!kv) throw new Error("INTEL KV is not bound");
  const prev = (await kv.get("domains:meta", "json")) as IntelMeta | null;
  const active = SOURCES.filter((s) => !s.optional || s.optional(env));
  const texts = await Promise.all(active.map(async (s) => {
    try {
      const res = await fetcher(s.url, { headers: { "user-agent": "ExtraTunnel-Intel/1 (+https://extratunnel.ai)" }, signal: AbortSignal.timeout(20_000) } as RequestInit);
      if (!res.ok) return null;
      return await res.text();
    } catch { return null; }
  }));
  const failed = active.filter((_, i) => texts[i] === null);
  // Keep the old list if a feed failed, unless the old one is more than 3 days old.
  if (failed.length && prev && now() - prev.generated_at < 3 * 86400) {
    console.log(JSON.stringify({ event: "intel.refresh_skipped", failed: failed.map((s) => s.id) }));
    return null;
  }

  // Phishing domains are short-lived: remember each "new today" domain for 30 days.
  const today = Math.floor(now() / 86400);
  const recent: Record<string, number> = ((await kv.get("phish:recent", "json")) as Record<string, number> | null) || {};
  const map = new Map<string, DomainCategory>();
  const perSource: Record<string, number> = {};
  for (const cat of SEVERITY) {
    if (cat === "phishing") {
      const idx = active.findIndex((s) => s.id === "phishdb-new");
      if (idx >= 0 && texts[idx]) for (const d of parseList(texts[idx]!)) if (!(d in recent)) recent[d] = today;
      for (const [d, day] of Object.entries(recent)) if (today - day > RECENT_PHISH_DAYS) delete recent[d];
    }
    active.forEach((s, i) => {
      if (s.category !== cat || texts[i] === null) return;
      const list = s.id === "phishdb-new" ? Object.keys(recent) : parseList(texts[i]!);
      perSource[s.id] = list.length;
      for (const d of list) map.set(d, cat);
    });
  }
  await kv.put("phish:recent", JSON.stringify(recent));

  const domains = [...map.keys()].sort();
  const lines = domains.map((d) => d + " " + map.get(d));
  const body = lines.join("\n");
  const etag = (await sha256hex(body)).slice(0, 20);
  if (prev && prev.etag === etag) return null;

  const counts: Record<string, number> = { phishing: 0, malware: 0, scam: 0, tracker: 0 };
  for (const c of map.values()) counts[c]++;
  const generated = now();
  const header = [
    "# ExtraTunnel threat-intel domain blocklist",
    "# version: " + etag,
    "# generated: " + new Date(generated * 1000).toISOString(),
    "# format: <domain> <category>  (category: phishing | malware | scam | tracker); an entry also covers its subdomains",
    "# sources and licences: https://api.extratunnel.ai/v1/intel/sources",
    "",
  ].join("\n");
  const gz = await gzip(header + body + "\n");

  const shards: string[][] = Array.from({ length: SHARDS }, () => []);
  for (const l of lines) shards[shardOf(l.slice(0, l.indexOf(" ")))].push(l);
  // shards are versioned by etag and expire on their own, so readers always see one consistent version
  await Promise.all(shards.map((s, i) => kv.put(`dshard:${etag}:${i}`, "\n" + s.join("\n") + "\n", { expirationTtl: 4 * 86400 })));
  await kv.put("domains:gz", gz);
  const meta: IntelMeta = {
    etag, generated_at: generated, count: domains.length, counts, bytes: gz.byteLength,
    sources: active.map((s, i) => ({ id: s.id, name: s.name, category: s.category, licence: s.licence, home: s.home, count: perSource[s.id] || 0, ok: texts[i] !== null })),
  };
  await kv.put("domains:meta", JSON.stringify(meta));
  console.log(JSON.stringify({ event: "intel.refreshed", etag, count: meta.count, bytes: meta.bytes }));
  return meta;
}

async function meta(env: Env): Promise<IntelMeta | null> {
  if (!env.INTEL) return null;
  return (await env.INTEL.get("domains:meta", { type: "json", cacheTtl: 60 })) as IntelMeta | null;
}

/** First caller after a deploy (or after a failed cron) starts a refresh; a 10-minute lock stops pile-ups. */
async function kick(ctx: Ctx) {
  const kv = ctx.env.INTEL!;
  if (await kv.get("refresh:lock")) return;
  await kv.put("refresh:lock", String(now()), { expirationTtl: 600 });
  ctx.exec.waitUntil(refreshIntel(ctx.env).catch((e) => console.error("intel.refresh_failed", String(e?.message || e).slice(0, 200))));
}

export async function domainsList(ctx: Ctx): Promise<Response> {
  if (!ctx.env.INTEL) throw new HttpError(503, "intel_not_configured", "The threat-intel store is not bound on this deployment.");
  const m = await meta(ctx.env);
  if (!m) { await kick(ctx); throw new HttpError(503, "intel_not_ready", "The blocklist is being built. Try again in a minute.", { retry_after: 60 }); }
  if (now() - m.generated_at > 86400) await kick(ctx);
  const since = ctx.url.searchParams.get("since") || (ctx.req.headers.get("if-none-match") || "").replace(/^W\//, "").replace(/"/g, "");
  const headers: Record<string, string> = {
    etag: `"${m.etag}"`, "x-intel-version": m.etag, "x-intel-count": String(m.count), "x-intel-generated": new Date(m.generated_at * 1000).toISOString(),
    "cache-control": "public, max-age=900",
  };
  if (since && since === m.etag) return new Response(null, { status: 304, headers });
  const gz = await ctx.env.INTEL.get("domains:gz", { type: "arrayBuffer", cacheTtl: 300 });
  if (!gz) { await kick(ctx); throw new HttpError(503, "intel_not_ready", "The blocklist is being built. Try again in a minute.", { retry_after: 60 }); }
  return new Response(gz, { status: 200, headers: { ...headers, "content-type": "application/gzip", "content-disposition": 'attachment; filename="extratunnel-domains.txt.gz"' } });
}

export async function intelSources(ctx: Ctx) {
  const m = await meta(ctx.env);
  return {
    version: m?.etag ?? null, generated_at: m?.generated_at ?? null, count: m?.count ?? 0, counts: m?.counts ?? {}, bytes: m?.bytes ?? 0,
    sources: m?.sources ?? SOURCES.filter((s) => !s.optional || s.optional(ctx.env)).map((s) => ({ id: s.id, name: s.name, category: s.category, licence: s.licence, home: s.home })),
    docs: "Licences and terms for each feed are recorded in INTEL_SOURCES.md in the ExtraTunnel Cloud source.",
  };
}

export function normalizeDomain(raw: string): string | null {
  let d = raw.trim().toLowerCase().replace(/\.$/, "");
  try { if (/^[a-z]+:\/\//.test(d)) d = new URL(d).hostname; } catch { return null; }
  if (d.length > 253 || !/^[a-z0-9_-]+(\.[a-z0-9_-]+)+$/.test(d) || IPV4.test(d)) return null;
  return d;
}

export async function domainVerdict(ctx: Ctx, raw: string) {
  await rateLimit(ctx.env, "intel-dom:" + (await ipKey(ctx.ip)), 240, 60);
  const domain = normalizeDomain(raw);
  if (!domain) throw new HttpError(400, "bad_domain", "Send a domain name like example.com.");
  if (!ctx.env.INTEL) throw new HttpError(503, "intel_not_configured", "The threat-intel store is not bound on this deployment.");
  const m = await meta(ctx.env);
  if (!m) { await kick(ctx); throw new HttpError(503, "intel_not_ready", "The blocklist is being built. Try again in a minute.", { retry_after: 60 }); }
  const labels = domain.split(".");
  for (let i = 0; i <= labels.length - 2; i++) {
    const cand = labels.slice(i).join(".");
    if (i > 0 && NEVER.has(cand)) break; // a listed parent like amazonaws.com is never applied to its subdomains
    const shard = (await ctx.env.INTEL.get(`dshard:${m.etag}:${shardOf(cand)}`, { cacheTtl: 3600 })) as string | null;
    if (!shard) continue;
    const at = shard.indexOf("\n" + cand + " ");
    if (at >= 0) {
      const end = shard.indexOf("\n", at + 1);
      const category = shard.slice(at + 1 + cand.length + 1, end) as DomainCategory;
      return { domain, verdict: "block", category, matched: cand, version: m.etag };
    }
  }
  return { domain, verdict: "allow", category: null, matched: null, version: m.etag };
}

// ================================================================== phone numbers
export const REPORT_CATEGORIES = ["scam", "spam", "telemarketing", "fraud", "safe"] as const;
type ReportCategory = typeof REPORT_CATEGORIES[number];
export const MIN_REPORTERS = 3;
const WEIGHT: Record<string, number> = { fraud: 1, scam: 1, spam: 0.6, telemarketing: 0.35 };

/** Well-known numbering patterns. Only published, documented series; no lists of "known scam numbers". */
export const PATTERNS: { id: string; rx: RegExp; label: string; category: string; score: number; note: string }[] = [
  { id: "in_trai_140", rx: /^\+91140\d{7}$/, label: "telemarketing", category: "telemarketing", score: 45,
    note: "India 140-series: TRAI assigns this series to registered telemarketers for promotional calls." },
  { id: "in_trai_1600", rx: /^\+911600\d{6}$/, label: "business_service", category: "safe", score: 0,
    note: "India 1600-series: assigned by DoT/TRAI for service and transactional calls from banks and other regulated financial entities." },
  { id: "nanp_900", rx: /^\+1900\d{7}$/, label: "premium_rate", category: "premium_rate", score: 35,
    note: "US/Canada 1-900: premium-rate numbers; calling them costs extra." },
  { id: "uk_09", rx: /^\+449\d{9}$/, label: "premium_rate", category: "premium_rate", score: 35,
    note: "UK 09: premium-rate numbers; calling them costs extra." },
  { id: "nanp_555_01", rx: /^\+1\d{3}55501\d{2}$/, label: "fictional", category: "fictional", score: 0,
    note: "NANP 555-0100 to 555-0199: reserved for fiction and testing; not real subscribers." },
];

export async function numberIntel(env: Env, e164: string) {
  const rows = await all<{ category: string; n: number }>(env,
    "SELECT category, COUNT(*) AS n FROM number_reports WHERE e164 = ? AND updated_at > ? GROUP BY category", e164, now() - 365 * 86400);
  const counts: Record<string, number> = { scam: 0, spam: 0, telemarketing: 0, fraud: 0, safe: 0 };
  for (const r of rows) counts[r.category] = r.n;
  const bad = counts.scam + counts.spam + counts.telemarketing + counts.fraud;
  const reports = bad + counts.safe;
  let score = 0;
  if (bad >= MIN_REPORTERS) {
    const weighted = counts.fraud * WEIGHT.fraud + counts.scam * WEIGHT.scam + counts.spam * WEIGHT.spam + counts.telemarketing * WEIGHT.telemarketing;
    score = Math.round(100 * (1 - Math.exp(-weighted / 4)) * (bad / (bad + counts.safe)));
  }
  const pattern = PATTERNS.find((p) => p.rx.test(e164));
  const categories = Object.entries(counts).filter(([, n]) => n > 0).map(([c]) => c);
  if (pattern && !categories.includes(pattern.category)) categories.push(pattern.category);
  let label = "unknown";
  if (bad >= MIN_REPORTERS && score >= 30) {
    const top = (["fraud", "scam", "spam", "telemarketing"] as const).reduce((a, b) => (counts[b] > counts[a] ? b : a), "fraud" as const);
    label = top === "fraud" || top === "scam" ? (score >= 60 ? "likely_" + top : "possible_" + top) : top;
  } else if (counts.safe >= MIN_REPORTERS && counts.safe > bad) label = "reported_safe";
  if (pattern && score < pattern.score) { score = pattern.score; label = pattern.label; }
  else if (pattern && label === "unknown") label = pattern.label;
  return {
    e164, score, label, categories, reports, counts, min_reporters: MIN_REPORTERS,
    community: bad >= MIN_REPORTERS || counts.safe >= MIN_REPORTERS,
    pattern: pattern ? { id: pattern.id, note: pattern.note } : null,
  };
}

function parseE164(raw: string): string {
  const s = raw.startsWith("+") || raw.startsWith("00") ? raw : "+" + raw.replace(/^\s+/, "");
  const e = normalizePhone(s);
  if (!e) throw new HttpError(400, "bad_number", "Send the number in international format, like +14155550123.");
  return e;
}

export async function numberLookup(ctx: Ctx, raw: string) {
  await rateLimit(ctx.env, "intel-num:" + (await ipKey(ctx.ip)), 120, 60);
  return numberIntel(ctx.env, parseE164(raw));
}

export async function numberReport(ctx: Ctx, body: any) {
  const p = requireUser(ctx);
  const e164 = parseE164(str(body.e164 ?? body.number, "e164", { max: 32 }));
  const category = String(body.category || "") as ReportCategory;
  if (!REPORT_CATEGORIES.includes(category)) throw new HttpError(400, "bad_category", `\`category\` must be one of ${REPORT_CATEGORIES.join(", ")}.`);
  const note = body.note === undefined || body.note === null ? null : str(body.note, "note", { max: 280 }).trim() || null;
  const self = await one<{ phone: string }>(ctx.env, "SELECT phone FROM users WHERE id = ?", p.userId);
  if (self?.phone === e164) throw new HttpError(400, "own_number", "You cannot report your own number.");
  await rateLimit(ctx.env, "num-report:" + p.userId, 20, 3600);
  await rateLimit(ctx.env, "num-report-day:" + p.userId, 60, 86400);
  await run(ctx.env, `INSERT INTO number_reports(e164, user_id, category, note, created_at, updated_at) VALUES(?,?,?,?,?,?)
    ON CONFLICT(e164, user_id) DO UPDATE SET category = excluded.category, note = excluded.note, updated_at = excluded.updated_at`,
    e164, p.userId, category, note, now(), now());
  console.log(JSON.stringify({ event: "number.report", number: maskPhone(e164), category }));
  return { reported: true, e164, category, number: await numberIntel(ctx.env, e164) };
}

export type { KV };
