// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// detect(text) -> entities. Runs every detector, resolves overlaps (longer and surer wins), and tags
// compliance categories. Personal data found in medical text is also tagged PHI.
import { scanPatterns, type Hit } from "./patterns.ts";
import { scanSecrets } from "./secrets.ts";
import { scanNames } from "./names.ts";
import { scanContext } from "./context.ts";
import { scanStrict } from "./strict.ts";
import { scanMedical, medicalContext } from "./medical.ts";
import { ENTITY_TYPES, type Entity, type Category } from "./types.ts";

export { ENTITY_TYPES, CATEGORIES } from "./types.ts";
export type { Entity, Category } from "./types.ts";

export interface DetectOptions {
  types?: string[];          // only these entity types
  minConfidence?: number;    // drop entities below this score (default 0.5)
  medical?: boolean;         // force medical context on or off
  mode?: "smart" | "strict"; // strict: fail closed, every word outside public English vocabulary is sealed (prose only)
}

export const MAX_DETECT_CHARS = 500_000;

const PHI_UPGRADE = new Set(["PERSON_NAME", "EMAIL_ADDRESS", "PHONE_NUMBER", "STREET_ADDRESS", "POSTAL_CODE", "DATE_OF_BIRTH", "DATE",
  "US_SSN", "IP_ADDRESS", "CUSTOMER_ID", "NATIONAL_ID", "PASSPORT_NUMBER", "DRIVER_LICENSE", "UK_NINO", "IN_AADHAAR", "CA_SIN", "BANK_ACCOUNT"]);

// "96 King Street West, London SW1A 2AA", "126 Avenida Paulista, Paris 75001", "188 Calle Mayor, Austin, TX 78701": the city and
// postcode after a street address belong to it
const ADDR_TAIL = /^(?:\s(?:West|East|North|South|[NSEW])\b)?(?:,?\s(?:Apt|Apartment|Suite|Ste|Unit|Flat|Floor)\.?\s?#?\w{1,6})?,\s?(\p{Lu}[\p{Ll}'’.-][\p{L}'’.-]*(?:\s\p{Lu}[\p{Ll}'’.-][\p{L}'’.-]*){0,2})(?:,\s?[A-Z]{2,3})?(?:,?\s(?:[A-Z]{1,2}\d[A-Z\d]?\s?\d[A-Z]{2}|[A-Z]\d[A-Z]\s?\d[A-Z]\d|[A-Z]\d{2}\s?[A-Z0-9]{4}|\d{4,6}(?:-\d{3,4})?|[A-Z]{2}\s\d{5}(?:-\d{4})?))?(?:,\s?(?:USA|UK|United States|United Kingdom|Canada|Australia|Germany|France|Spain|Italy|Brazil|India|Singapore|Ireland|Switzerland|Netherlands|Sweden|Japan))?/u;
function extendAddresses(text: string, hits: Hit[]): Hit[] {
  for (const h of hits) {
    if (h.type !== "STREET_ADDRESS") continue;
    const m = ADDR_TAIL.exec(text.slice(h.end, h.end + 90));
    // only with a postcode or a second comma part: "Paris 75001", "Austin, TX 78701"; a bare ", Paris" may start a new clause
    if (m && (/\d/.test(m[0]) || /,\s?[A-Z]{2,3}\b/.test(m[0].slice(m[1] ? m[0].indexOf(m[1]) + m[1].length : 0)))) h.end += m[0].length;
  }
  return hits;
}

function score(h: Hit) { return (h.end - h.start) * h.conf + h.conf * 4; }

function resolve(hits: Hit[]): Hit[] {
  hits.sort((a, b) => a.start - b.start || b.end - a.end || b.conf - a.conf);
  const kept: Hit[] = [];
  for (const h of hits) {
    if (h.end <= h.start) continue;
    const last = kept[kept.length - 1];
    if (!last || h.start >= last.end) { kept.push(h); continue; }
    // overlap: a validated identifier beats a fuzzy span that swallows it; otherwise the higher score wins
    const hStrong = h.conf >= 0.93, lStrong = last.conf >= 0.93;
    const winner = hStrong !== lStrong ? (hStrong && h.end - h.start >= (last.end - last.start) * 0.5 ? h : lStrong ? last : h)
      : score(h) > score(last) ? h : last;
    if (winner === h) {
      // remove every earlier kept hit that overlaps the winner
      while (kept.length && kept[kept.length - 1].end > h.start) kept.pop();
      kept.push(h);
    }
  }
  return kept;
}

export function detect(text: string, opts: DetectOptions = {}): Entity[] {
  if (!text) return [];
  const t = text.length > MAX_DETECT_CHARS ? text.slice(0, MAX_DETECT_CHARS) : text;
  const medical = opts.medical ?? medicalContext(t);
  const hits = [...scanSecrets(t), ...scanPatterns(t), ...scanMedical(t, medical), ...scanNames(t), ...scanContext(t)];
  if (opts.mode === "strict") hits.push(...scanStrict(t, hits));
  const min = opts.minConfidence ?? 0.5;
  const only = opts.types && opts.types.length ? new Set(opts.types) : null;
  const out: Entity[] = [];
  for (const h of resolve(extendAddresses(t, hits))) {
    if (h.conf < min || (only && !only.has(h.type))) continue;
    const info = ENTITY_TYPES[h.type];
    if (!info) continue;
    const cats = new Set<Category>(info.categories);
    if (medical && PHI_UPGRADE.has(h.type)) cats.add("PHI");
    out.push({
      type: h.type, start: h.start, end: h.end, text: t.slice(h.start, h.end), confidence: Math.round(h.conf * 100) / 100,
      categories: [...cats], ...(h.subtype ? { subtype: h.subtype } : {}), detector: h.detector,
    });
  }
  return out;
}

export function summarize(entities: Entity[]): { by_type: Record<string, number>; by_category: Record<string, number>; total: number } {
  const by_type: Record<string, number> = {}, by_category: Record<string, number> = {};
  for (const e of entities) {
    by_type[e.type] = (by_type[e.type] || 0) + 1;
    for (const c of e.categories) by_category[c] = (by_category[c] || 0) + 1;
  }
  return { by_type, by_category, total: entities.length };
}
