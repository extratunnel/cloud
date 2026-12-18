// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Redaction and re-identification.
// Modes: synthetic (stand-ins), token (tok_… handles), mask (••••), hash (keyed, one-way), label ([EMAIL_ADDRESS]).
// synthetic and token are reversible inside a session: the Sealer remembers replacement -> real value.
import { variantEntries, lastFourMap, LAST_FOUR_RX } from "./variants.ts";
import { hmac } from "../crypto.ts";
import { hex } from "../util.ts";
import { detect, type Entity, type DetectOptions } from "../detect/index.ts";
import { makeStandIn, rngFrom, shortType } from "./standins.ts";

export type Mode = "synthetic" | "token" | "mask" | "hash" | "label";
export const MODES: Mode[] = ["synthetic", "token", "mask", "hash", "label"];
export type Action = "redact" | "block" | "allow";
export interface Rule { action: Action; mode: Mode }
export type RuleFor = (e: Entity) => Rule;

export interface SessionEntry { r: string; v: string; t: string; cs?: boolean } // replacement, real value, type, case-sensitive

export interface RedactedItem {
  type: string; start: number; end: number; categories: string[]; confidence: number;
  action: Action; mode?: Mode; replacement?: string;
}

const B32 = "abcdefghijkmnpqrstuvwxyz23456789";
const b32 = (bytes: Uint8Array, n: number) => Array.from(bytes.slice(0, n), (b) => B32[b % 32]).join("");

export function mask(type: string, value: string): string {
  const keepLast = ["CREDIT_CARD", "IBAN", "BANK_ACCOUNT", "PHONE_NUMBER", "US_SSN", "IN_AADHAAR"].includes(type) ? 4 : 0;
  const digits = value.replace(/[^A-Za-z0-9]/g, "").length;
  let seen = 0;
  return value.replace(/[A-Za-z0-9]/g, (c) => (++seen > digits - keepLast ? c : "•"));
}

export class Sealer {
  key: CryptoKey;
  entries = new Map<string, SessionEntry>();        // replacement (lower-case unless cs) -> entry
  private byReal = new Map<string, string>();        // mode|type|real -> replacement
  private reals = new Set<string>();

  constructor(key: CryptoKey, restore?: SessionEntry[]) {
    this.key = key;
    for (const e of restore || []) this.remember(e);
  }

  private remember(e: SessionEntry) {
    this.entries.set(e.cs ? e.r : e.r.toLowerCase(), e);
  }

  private source = "";

  private taken(r: string, real: string): boolean {
    const hit = this.entries.get(r.toLowerCase()) || this.entries.get(r);
    if ((!!hit && hit.v !== real) || this.reals.has(r.toLowerCase())) return true;
    // a stand-in that already appears as a word in the text would be "restored" where the user wrote it
    if (this.source && r.length < 40) {
      const i = this.source.indexOf(r.toLowerCase());
      if (i >= 0 && new RegExp(`(?<![a-z0-9])${r.toLowerCase().replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?![a-z0-9])`).test(this.source)) return true;
    }
    return false;
  }

  private async seed(domain: string, value: string, i = 0): Promise<Uint8Array> {
    return hmac(this.key, `${domain}|${i}|${value}`);
  }

  private async standInFor(type: string, real: string, position: "first" | "last" = "first"): Promise<string> {
    for (let i = 0; i < 12; i++) {
      const s = makeStandIn(type, real, rngFrom(await this.seed("syn|" + type + "|" + position, real.toLowerCase(), i)), position);
      if (s !== real && !this.taken(s, real)) return s;
    }
    return makeStandIn(type, real, rngFrom(crypto.getRandomValues(new Uint8Array(16))), position);
  }

  async replacement(type: string, real: string, mode: Mode): Promise<string> {
    const k = mode + "|" + type + "|" + real;
    const known = this.byReal.get(k);
    if (known) return known;
    let r: string;
    if (mode === "synthetic") {
      if (type === "PERSON_NAME" && /\s/.test(real.trim())) {
        // each word gets its own stand-in, so "Elena Gonzalez" and "Maria Gonzalez" keep the shared surname
        const parts = real.split(/(\s+)/);
        const words = parts.filter((p) => p.trim());
        const out: string[] = [];
        let wi = 0;
        for (const p of parts) {
          if (!p.trim()) { out.push(p); continue; }
          const pos: "first" | "last" = wi === words.length - 1 ? "last" : "first";
          wi++;
          if (/^[A-Z]\.?$/.test(p)) { out.push(p); continue; }
          // keyed by the exact spelling: "Bill" and "BILL" get their own stand-ins so each restores in its own case
          const sk = "synword|" + pos + "|" + p;
          let w = this.byReal.get(sk);
          if (!w) {
            w = await this.standInFor("PERSON_NAME", p, pos);
            this.byReal.set(sk, w);
            if (w.replace(/['’]s$/, "").length >= 3) this.remember({ r: w.replace(/['’]s$/, ""), v: p.replace(/['’]s$/, ""), t: type, cs: true });
          }
          out.push(w);
        }
        r = out.join("");
      } else if (type === "PERSON_NAME") {
        // a lone "Okafor" after "Samuel Okafor" keeps the same surname stand-in
        const word = real.trim();
        r = this.byReal.get("synword|last|" + word) || this.byReal.get("synword|first|" + word) || await this.standInFor(type, real, "first");
      } else {
        r = await this.standInFor(type, real, "first");
      }
    } else if (mode === "token") {
      r = `tok_${shortType(type)}_${b32(await this.seed("tok|" + type, real), 10)}`;
    } else if (mode === "hash") {
      r = `[${shortType(type)}:${hex(await this.seed("hash|" + type, real)).slice(0, 12)}]`;
    } else if (mode === "mask") {
      r = mask(type, real);
    } else {
      r = `[${type}]`;
    }
    this.byReal.set(k, r);
    if (mode === "synthetic" || mode === "token") this.remember({ r, v: real, t: type, cs: mode === "token" });
    return r;
  }

  /** Seal `text`. Entities whose rule says block are reported and left out of the output text. */
  async seal(text: string, rule: RuleFor, opts: DetectOptions = {}): Promise<{ text: string; items: RedactedItem[]; blocked: string[]; entities: Entity[] }> {
    const entities = detect(text, opts);
    this.source = text.length <= 200_000 ? text.toLowerCase() : "";
    for (const e of entities) this.reals.add(e.text.toLowerCase());
    const items: RedactedItem[] = [];
    const blocked: string[] = [];
    let out = "", last = 0;
    for (const e of entities) {
      const r = rule(e);
      const base = { type: e.type, start: e.start, end: e.end, categories: e.categories, confidence: e.confidence, action: r.action };
      if (r.action === "allow") { items.push(base); continue; }
      if (r.action === "block") blocked.push(e.type);
      const mode = r.action === "block" ? "label" : r.mode;
      const rep = await this.replacement(e.type, e.text, mode);
      out += text.slice(last, e.start) + rep;
      last = e.end;
      items.push({ ...base, mode, replacement: rep });
    }
    out += text.slice(last);
    return { text: out, items, blocked: [...new Set(blocked)], entities };
  }

  sessionEntries(): SessionEntry[] {
    return [...this.entries.values()];
  }
}

// ------------------------------------------------------------------ re-identification
function matchCase(found: string, real: string): string {
  if (found.length > 1 && found === found.toUpperCase() && found !== found.toLowerCase()) return real.toUpperCase();
  return real;
}

export function reidPattern(entries: SessionEntry[]): RegExp | null {
  const list = entries.filter((e) => e.r && e.r.length >= 3).sort((a, b) => b.r.length - a.r.length);
  if (!list.length) return null;
  const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // an underscore may touch a stand-in: "Jonathan_565" was sealed as "Victor_565"
  return new RegExp(`(?<![A-Za-z0-9])(?:${list.map((e) => esc(e.r)).join("|")})(?![A-Za-z])`, "gi");
}

export class Reidentifier {
  entries: SessionEntry[];
  rx: RegExp | null;
  private exact = new Map<string, SessionEntry>();
  private loose = new Map<string, SessionEntry>();
  longest: number;
  count = 0;

  private last4: Map<string, string>;

  constructor(entries: SessionEntry[]) {
    this.entries = entries;
    for (const e of entries) (e.cs ? this.exact : this.loose).set(e.cs ? e.r : e.r.toLowerCase(), e);
    // rewrites of stand-ins (another date format, a name read off a stand-in email) restore too, unless they clash
    const extra = variantEntries(entries).filter((e) => !this.loose.has(e.r.toLowerCase()) && !this.exact.has(e.r));
    for (const e of extra) this.loose.set(e.r.toLowerCase(), e);
    this.last4 = lastFourMap(entries);
    this.rx = reidPattern([...entries, ...extra]);
    this.longest = Math.max(30, [...entries, ...extra].reduce((m, e) => Math.max(m, e.r.length), 0));
  }

  apply(text: string): string {
    if (!this.rx || !text) return text;
    let out = text.replace(this.rx, (m) => {
      const e = this.exact.get(m) || this.loose.get(m.toLowerCase());
      if (!e) return m; // case-sensitive entry seen in another case ("grace" vs "Grace")
      this.count++;
      return m === e.r ? e.v : matchCase(m, e.v);
    });
    if (this.last4.size) out = out.replace(LAST_FOUR_RX, (m, cue: string, four: string) => {
      const real = this.last4.get(four);
      if (!real) return m;
      this.count++;
      return cue + real;
    });
    return out;
  }

  /** Walk a JSON value and re-identify every string in it. */
  deep<T>(v: T): T {
    if (typeof v === "string") return this.apply(v) as T;
    if (Array.isArray(v)) return v.map((x) => this.deep(x)) as T;
    if (v && typeof v === "object") {
      const o: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v)) o[k] = this.deep(x);
      return o as T;
    }
    return v;
  }
}

/** Re-identifies a streamed answer, holding back only enough text never to cut a stand-in in half. */
export class ReidStream {
  reid: Reidentifier;
  private buf = "";
  constructor(reid: Reidentifier) { this.reid = reid; }

  feed(chunk: string): string {
    if (!this.reid.rx) return chunk;
    this.buf += chunk;
    let cut = this.buf.length - (this.reid.longest + 1);
    if (cut <= 0) return "";
    const rx = new RegExp(this.reid.rx.source, "gi");
    for (let m; (m = rx.exec(this.buf)); ) {
      if (m.index < cut && cut < m.index + m[0].length) { cut = m.index; break; }
      if (m.index >= cut) break;
    }
    // never split right after a letter that could start a stand-in: back up to a word boundary
    const floor = cut;
    while (cut > 0 && /[A-Za-z0-9_]/.test(this.buf[cut - 1]) && /[A-Za-z0-9_]/.test(this.buf[cut] || "")) cut--;
    if (cut === 0 && this.buf.length > 4 * this.reid.longest + 256) cut = floor; // one very long word: let it through
    const ready = this.buf.slice(0, cut);
    this.buf = this.buf.slice(cut);
    return this.reid.apply(ready);
  }

  flush(): string {
    const rest = this.buf;
    this.buf = "";
    return this.reid.apply(rest);
  }
}
