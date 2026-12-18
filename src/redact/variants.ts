// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Variants: models rewrite stand-ins. A date comes back in another format, a card as "ending in 4242", a person's name read
// off a stand-in email ("jasper.jansen@…" -> "Dear Jasper Jansen"). For each stand-in we derive those rewrites and map each
// one to the same rewrite of the real value, so the answer still comes back with real values.
import type { SessionEntry } from "./redact.ts";

const MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];
const MON_IX = new Map<string, number>();
MONTHS.forEach((m, i) => { MON_IX.set(m.toLowerCase(), i + 1); MON_IX.set(m.slice(0, 3).toLowerCase(), i + 1); });
MON_IX.set("sept", 9);

interface Ymd { y: number; m: number; d: number }

export function parseDate(s: string): Ymd | null {
  const t = s.trim();
  let r: RegExpExecArray | null;
  const ok = (y: number, m: number, d: number) => (m >= 1 && m <= 12 && d >= 1 && d <= 31 && y >= 1000 && y <= 2999 ? { y, m, d } : null);
  if ((r = /^(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})$/.exec(t))) return ok(+r[1], +r[2], +r[3]);
  if ((r = /^(\d{1,2})([/.-])(\d{1,2})\2(\d{4})$/.exec(t))) return +r[1] > 12 || r[2] === "." ? ok(+r[4], +r[3], +r[1]) : ok(+r[4], +r[1], +r[3]);
  if ((r = /^(\d{1,2})(?:st|nd|rd|th)?\s+([A-Za-z]{3,9})\.?,?\s+(\d{4})$/.exec(t)) && MON_IX.has(r[2].toLowerCase())) return ok(+r[3], MON_IX.get(r[2].toLowerCase())!, +r[1]);
  if ((r = /^([A-Za-z]{3,9})\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})$/.exec(t)) && MON_IX.has(r[1].toLowerCase())) return ok(+r[3], MON_IX.get(r[1].toLowerCase())!, +r[2]);
  return null;
}

const p2 = (n: number) => String(n).padStart(2, "0");
/** The common ways a model writes one date. Ambiguous day/month orders are only produced when the day is above 12. */
export function dateForms({ y, m, d }: Ymd): string[] {
  const M = MONTHS[m - 1], Mo = M.slice(0, 3);
  const out = [`${y}-${p2(m)}-${p2(d)}`, `${m}/${d}/${y}`, `${p2(m)}/${p2(d)}/${y}`, `${d} ${M} ${y}`, `${M} ${d}, ${y}`, `${M} ${d} ${y}`,
    `${Mo} ${d}, ${y}`, `${d} ${Mo} ${y}`, `${p2(d)}.${p2(m)}.${y}`, `${y}/${p2(m)}/${p2(d)}`];
  if (d > 12) out.push(`${d}/${m}/${y}`, `${p2(d)}/${p2(m)}/${y}`);
  return out;
}

const nameFromLocal = (local: string): string[] | null => {
  const parts = local.split(/[._-]+/).filter(Boolean);
  if (parts.length < 2 || parts.length > 3 || parts.some((p) => !/^[a-z]{2,}$/i.test(p))) return null;
  return parts.map((p) => p[0].toUpperCase() + p.slice(1).toLowerCase());
};

/** Extra (stand-in variant -> real variant) pairs for whole-word matching. */
export function variantEntries(entries: SessionEntry[]): SessionEntry[] {
  const out: SessionEntry[] = [];
  for (const e of entries) {
    if (e.t === "DATE" || e.t === "DATE_OF_BIRTH" || e.t === "CARD_EXPIRY") {
      const a = parseDate(e.r), b = parseDate(e.v);
      if (a && b) {
        const fa = dateForms(a), fb = dateForms(b);
        fa.forEach((f, i) => { if (f !== e.r) out.push({ r: f, v: fb[i], t: e.t }); });
      }
    } else if (e.t === "EMAIL_ADDRESS") {
      const a = nameFromLocal(e.r.slice(0, e.r.lastIndexOf("@"))), b = nameFromLocal(e.v.slice(0, e.v.lastIndexOf("@")));
      if (a && b && a.length === b.length) {
        out.push({ r: a.join(" "), v: b.join(" "), t: "PERSON_NAME" });
        if (a[0].length >= 3) out.push({ r: a[0], v: b[0], t: "PERSON_NAME" });
        // the local part on its own ("jasper.jansen") as a handle
        out.push({ r: e.r.slice(0, e.r.lastIndexOf("@")), v: e.v.slice(0, e.v.lastIndexOf("@")), t: "USERNAME" });
      }
    }
  }
  return out;
}

/** Last four digits of card stand-ins -> last four of the real card, for "ending in 4242", "**** 4242", "x4242". */
export function lastFourMap(entries: SessionEntry[]): Map<string, string> {
  const m = new Map<string, string>(), clash = new Set<string>();
  for (const e of entries) {
    if (e.t !== "CREDIT_CARD") continue;
    const a = e.r.replace(/\D/g, "").slice(-4), b = e.v.replace(/\D/g, "").slice(-4);
    if (a.length !== 4 || b.length !== 4) continue;
    if (m.has(a) && m.get(a) !== b) clash.add(a); else m.set(a, b);
  }
  for (const c of clash) m.delete(c);
  return m;
}
export const LAST_FOUR_RX = /((?:ending(?:\s+in)?|ends(?:\s+in|\s+with)?|last\s+(?:four|4)(?:\s+digits)?(?:\s+(?:of|are|is))?|card\s+(?:no\.?\s*)?)[\s:#-]*|(?:[*•xX]{2,}[\s-]?){1,3})(\d{4})(?!\d)/g;
