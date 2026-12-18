// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Breach check for the signed-in person's own verified email. Two providers behind one interface:
//   hibp         Have I Been Pwned v3 (paid key HIBP_API_KEY; commercial use allowed, attribution required).
//   xposedornot  XposedOrNot. Its free API is for non-commercial use only, so it is used only with a paid
//                xonPlus key (XON_API_KEY). See INTEL_SOURCES.md.
// With neither key set the endpoint answers { available: false, reason }. Results are cached 24 hours under a hash.
// Pwned Passwords is not here on purpose: apps check passwords on the device with k-anonymity (AUTH.md).
import type { Ctx, Env } from "./env.ts";
import { HttpError, now } from "./util.ts";
import { sha256hex } from "./crypto.ts";
import { one, run, rateLimit } from "./db.ts";
import { requireUser } from "./appauth.ts";
import { normalizeEmail } from "./auth.ts";

export interface Breach { name: string; date: string | null; data_classes: string[] }
export interface BreachProvider { id: "hibp" | "xposedornot"; attribution: string; check(email: string): Promise<Breach[]> }

const UA = "ExtraTunnel-Cloud/1 (+https://extratunnel.ai)";

export function hibp(env: Env): BreachProvider | null {
  const key = env.HIBP_API_KEY;
  if (!key) return null;
  return {
    id: "hibp", attribution: "Breach data from Have I Been Pwned (haveibeenpwned.com), licensed CC BY 4.0.",
    async check(email) {
      const res = await fetch(`https://haveibeenpwned.com/api/v3/breachedaccount/${encodeURIComponent(email)}?truncateResponse=false`,
        { headers: { "hibp-api-key": key, "user-agent": UA } });
      if (res.status === 404) return [];
      if (!res.ok) throw new HttpError(502, "breach_provider_error", `The breach service answered ${res.status}. Try again later.`);
      const j = (await res.json()) as any[];
      return j.map((b) => ({ name: String(b.Title || b.Name), date: b.BreachDate || null, data_classes: Array.isArray(b.DataClasses) ? b.DataClasses.slice(0, 20) : [] }));
    },
  };
}

export function xposedOrNot(env: Env): BreachProvider | null {
  const key = env.XON_API_KEY;
  if (!key) return null;
  return {
    id: "xposedornot", attribution: "Breach data from XposedOrNot (xposedornot.com).",
    async check(email) {
      const res = await fetch(`https://api.xposedornot.com/v1/check-email/${encodeURIComponent(email)}`, { headers: { "x-api-key": key, "user-agent": UA } });
      if (res.status === 404) return [];
      if (!res.ok) throw new HttpError(502, "breach_provider_error", `The breach service answered ${res.status}. Try again later.`);
      const j = (await res.json()) as any;
      if (j?.Error) return [];
      const names: string[] = Array.isArray(j?.breaches) ? (Array.isArray(j.breaches[0]) ? j.breaches[0] : j.breaches) : [];
      return names.slice(0, 200).map((n) => ({ name: String(n), date: null, data_classes: [] }));
    },
  };
}

export function breachProvider(env: Env): BreachProvider | null {
  return hibp(env) || xposedOrNot(env);
}

const CACHE_SECONDS = 24 * 3600;

export async function breachEmail(ctx: Ctx, body: any) {
  const p = requireUser(ctx);
  const u = await one<any>(ctx.env, "SELECT email, email_verified_at FROM users WHERE id = ?", p.userId);
  if (!u?.email || !u.email_verified_at) throw new HttpError(403, "email_not_verified", "Confirm your email first. Breach checks only run on your own confirmed email.");
  if (body?.email !== undefined && normalizeEmail(body.email) !== u.email) {
    throw new HttpError(403, "not_your_email", "Breach checks only run on your own confirmed email.");
  }
  const provider = breachProvider(ctx.env);
  if (!provider) {
    return { available: false, reason: "Breach checks are not switched on yet. They need a Have I Been Pwned key or a paid XposedOrNot plan; the free XposedOrNot API does not allow commercial use." };
  }
  const key = await sha256hex("breach|" + provider.id + "|" + u.email);
  const cached = await one<any>(ctx.env, "SELECT result, fetched_at FROM breach_cache WHERE key_hash = ? AND fetched_at > ?", key, now() - CACHE_SECONDS);
  if (cached) {
    const breaches = JSON.parse(cached.result) as Breach[];
    return { available: true, provider: provider.id, email: u.email, breached: breaches.length > 0, count: breaches.length, breaches, checked_at: cached.fetched_at, cached: true, attribution: provider.attribution };
  }
  await rateLimit(ctx.env, "breach:" + p.userId, 10, 86400);
  const breaches = await provider.check(u.email);
  await run(ctx.env, "INSERT INTO breach_cache(key_hash, provider, result, fetched_at) VALUES(?,?,?,?) ON CONFLICT(key_hash) DO UPDATE SET result = excluded.result, fetched_at = excluded.fetched_at",
    key, provider.id, JSON.stringify(breaches), now());
  return { available: true, provider: provider.id, email: u.email, breached: breaches.length > 0, count: breaches.length, breaches, checked_at: now(), cached: false, attribution: provider.attribution };
}
