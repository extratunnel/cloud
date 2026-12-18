// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Stand-ins: realistic made-up values of the same shape as the real ones ("Dana Whitlock", "(415) 555-0147",
// a Luhn-valid card number, an IBAN with correct check digits). The idea comes from the desktop app's
// shield.py. Each stand-in is seeded by an HMAC of the real value under a per-workspace key, so the same
// value always gets the same stand-in in that workspace and nobody can work back from one to the other.
import * as V from "../detect/validators.ts";

export type Rng = () => number;

/** Deterministic PRNG (sfc32) from 16 bytes of seed. */
export function rngFrom(seed: Uint8Array): Rng {
  const dv = new DataView(seed.buffer, seed.byteOffset, 16);
  let a = dv.getUint32(0), b = dv.getUint32(4), c = dv.getUint32(8), d = dv.getUint32(12);
  return () => {
    a |= 0; b |= 0; c |= 0; d |= 0;
    const t = (((a + b) | 0) + d) | 0;
    d = (d + 1) | 0;
    a = b ^ (b >>> 9);
    b = (c + (c << 3)) | 0;
    c = (c << 21) | (c >>> 11);
    c = (c + t) | 0;
    return (t >>> 0) / 4294967296;
  };
}

const pick = <T>(rng: Rng, arr: readonly T[]): T => arr[Math.floor(rng() * arr.length)];
const digit = (rng: Rng, from = 0) => String(from + Math.floor(rng() * (10 - from)));

export const FIRST_POOL = ("Dana Robin Morgan Casey Jordan Avery Quinn Rowan Elliot Harper Reese Emery Sasha Noor Lena Mira Tomas Arlo " +
  "Iris Felix Nadia Owen Clara Hugo Leah Milo Vera Ezra Talia Jonah Selma Rafael Ines Bruno Yara Marco Elif Kenji Amara Theo Lucia " +
  "Daniel Grace Samuel Hannah Victor Alina Oscar Freya Mateo Zara Luca Maren Adrian Celia Nikhil Asha Rohan Kavya Arjun Meera Tariq " +
  "Leila Omar Salma Kofi Ama Thabo Zanele Wei Lin Hiro Yuki Minh Linh Diego Paula Andre Sofia Pavel Anya Lars Ingrid Henrik Sanne " +
  "Bram Femke Jakub Zofia Mehmet Elif Dmitri Olga Caleb Nora Isaac Ruth Simon Alma Jasper Wren Gideon Hazel Calvin June Ivo Petra").split(" ");
export const LAST_POOL = ("Whitlock Marsh Ellery Vance Hollis Calder Prescott Lindqvist Okonjo Haddad Moreau Castell Brandt Novak " +
  "Kovacs Lindgren Sato Tanaka Mehta Varma Iyer Raman Kapoor Malhotra Achebe Mensah Boateng Dlamini Nakamura Fischer Becker Ruiz " +
  "Navarro Ortega Silva Costa Rossi Bianchi Conti Dubois Laurent Fontaine Jansen Visser Bakker Nowak Wojcik Horvat Petrov Ivanova " +
  "Andersen Holm Berg Strand Quinlan Mercer Holloway Pemberton Ashford Kingsley Thorne Garrick Delaney Corwin Faulkner Hargrove " +
  "Langley Merritt Radford Sinclair Talbot Wardell Yardley Abbott Barlow Carver Draper Easton Fairfax Gilmore Hensley Ingram " +
  "Jarvis Keaton Lowell Monroe Norwood Oakley Pruitt Ramsey Stratton Tolliver Upton Vickery Whitmore Zeller Alder Bellamy").split(" ");
const STREETS = ("Maple Cedar Willow Juniper Harbor Orchard Linden Hawthorne Chestnut Birch Alder Sycamore Magnolia Laurel Aspen " +
  "Briar Kestrel Meadow Rowan Ashford Elmwood Fairview Glenwood Hillcrest Lakeview Northgate Parkside Riverside Southwick Westbrook").split(" ");
const CITIES = ("Springfield Fairview Riverton Lakewood Brookfield Ashland Clayton Greenville Kingsport Milford Oakdale Westfield " +
  "Bridgeport Hampton Lexington Marlow Northam Redfield Stanton Weston").split(" ");

function caseLike(original: string, s: string): string {
  if (original.length > 1 && original === original.toUpperCase() && /[A-Z]/.test(original)) return s.toUpperCase();
  if (original === original.toLowerCase() && /[a-z]/.test(original)) return s.toLowerCase();
  return s;
}

/** Same shape: digits for digits, letters for letters (same case), punctuation kept. The first `keep` chars stay. */
export function like(rng: Rng, original: string, keep = 0): string {
  let out = "";
  for (let i = 0; i < original.length; i++) {
    const ch = original[i];
    if (i < keep) out += ch;
    else if (/\d/.test(ch)) out += digit(rng);
    else if (/[A-Z]/.test(ch)) out += String.fromCharCode(65 + Math.floor(rng() * 26));
    else if (/[a-z]/.test(ch)) out += String.fromCharCode(97 + Math.floor(rng() * 26));
    else out += ch;
  }
  return out;
}

/** Replace the digits of `shape` in order with `digits`. */
function fillDigits(shape: string, digits: string): string {
  let i = 0;
  return shape.replace(/\d/g, () => digits[i++] ?? "0");
}

function randomDigits(rng: Rng, n: number, firstNonZero = false): string {
  let s = "";
  for (let i = 0; i < n; i++) s += digit(rng, i === 0 && firstNonZero ? 1 : 0);
  return s;
}

function nameToken(rng: Rng, original: string, position: "first" | "last"): string {
  if (/^[A-Z]\.?$/.test(original)) return String.fromCharCode(65 + Math.floor(rng() * 26)) + (original.endsWith(".") ? "." : "");
  const poss = /['’]s$/.exec(original);
  const core = poss ? original.slice(0, -2) : original;
  let w = pick(rng, position === "first" ? FIRST_POOL : LAST_POOL);
  for (let i = 0; i < 6 && w.slice(0, 3).toLowerCase() === core.slice(0, 3).toLowerCase(); i++) w = pick(rng, position === "first" ? FIRST_POOL : LAST_POOL);
  return caseLike(core, w) + (poss ? poss[0] : "");
}

const MONTH_NAMES = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October", "November", "December"];

function fakeDate(rng: Rng, original: string): string {
  const year = (y: string) => {
    const base = y.length === 2 ? 1900 + +y : +y;
    const ny = base + Math.floor(rng() * 7) - 3;
    return y.length === 2 ? String(ny % 100).padStart(2, "0") : String(ny);
  };
  const m = 1 + Math.floor(rng() * 12), d = 1 + Math.floor(rng() * 28);
  const p2 = (v: number, like: string) => (like.length === 2 ? String(v).padStart(2, "0") : String(v));
  let r: RegExpExecArray | null;
  if ((r = /^(\d{4})-(\d{2})-(\d{2})$/.exec(original))) return `${year(r[1])}-${p2(m, "00")}-${p2(d, "00")}`;
  if ((r = /^(\d{1,2})([/.-])(\d{1,2})\2(\d{4})$/.exec(original))) {
    // keep which slot holds the month: if the first field > 12 it is a day
    const dayFirst = +r[1] > 12;
    return dayFirst ? `${p2(d, r[1])}${r[2]}${p2(m, r[3])}${r[2]}${year(r[4])}` : `${p2(m, r[1])}${r[2]}${p2(d, r[3])}${r[2]}${year(r[4])}`;
  }
  const mon = MONTH_NAMES[m - 1];
  return original
    .replace(/\b(19|20)\d{2}\b/, (y) => year(y))
    .replace(/\b\d{1,2}(?=(st|nd|rd|th)?\b)/, String(d))
    .replace(/[A-Za-z]{3,9}\.?/, (w) => (w.length <= 4 ? caseLike(w, mon.slice(0, 3)) + (w.endsWith(".") ? "." : "") : caseLike(w, mon)));
}

function fakeAddress(rng: Rng, original: string): string {
  const [line, ...rest] = original.split(",");
  let out = line.replace(/^(\D*?)(\d+)([A-Za-z]?)\s+(.*)$/, (_a, pre: string, num: string, letter: string, tail: string) => {
    const words = tail.split(/\s+/);
    const suffix = words.length > 1 ? words[words.length - 1] : "Street";
    return `${pre}${randomDigits(rng, num.length, true)}${letter} ${pick(rng, STREETS)} ${suffix}`;
  });
  if (out === line) out = like(rng, line);
  const tail = rest.map((part) => part.replace(/\b[A-Z][a-z]+(?:\s[A-Z][a-z]+)*\b/g, (w) => (/^(?:Apt|Apartment|Suite|Ste|Unit|Flat|Floor|Fl)$/.test(w) ? w : pick(rng, CITIES)))
    // a US ZIP keeps its first three digits so it stays consistent with the state ("CA 94105" -> "CA 941xx")
    .replace(/\b([A-Z]{2}\s)(\d{3})(\d{2})(-\d{4})?\b/, (_m, st: string, z3: string, z2: string, plus?: string) => st + z3 + fakeZipTail(rng, z2) + (plus ? "-" + randomDigits(rng, 4) : "") + "\u0000")
    .replace(/\d(?![^\u0000]*\u0000)/g, () => digit(rng)).replace(/\u0000/g, ""));
  return [out, ...tail].join(",");
}

function fakeZipTail(rng: Rng, z2: string): string {
  for (let i = 0; i < 20; i++) { const t = randomDigits(rng, 2); if (t !== z2 && t !== "00") return t; }
  return z2 === "01" ? "02" : "01";
}

/** US ZIP (and ZIP+4): the 3-digit prefix stays so the region and state still match; the rest is new. */
function fakeZip(rng: Rng, original: string): string {
  const m = /^(\d{3})(\d{2})(-\d{4})?$/.exec(original.trim());
  if (!m) return like(rng, original);
  return m[1] + fakeZipTail(rng, m[2]) + (m[3] ? "-" + randomDigits(rng, 4) : "");
}

/** A US SSN stand-in that passes every format rule (area 001-665 or 667-899, group and serial not zero) and is never
 * one of the well-known published numbers. */
export function fakeSsn(rng: Rng, original: string): string {
  for (let i = 0; i < 200; i++) {
    const s = like(rng, original);
    if (V.usSsn(s) && s !== original) return s;
  }
  return fillDigits(original, "219" + "45" + "6789".slice(0, 4));
}

function fakePhone(rng: Rng, original: string): string {
  const d = V.digitsOf(original);
  const usShape = /^(?:\+?1[\s.-]?)?\(?\d{3}\)?[\s.-]?\d{3}[\s.-]?\d{4}$/.test(original.trim());
  if (usShape && (d.length === 10 || (d.length === 11 && d[0] === "1"))) {
    // 555-01xx numbers are reserved for fiction in North America
    const area = String(2 + Math.floor(rng() * 8)) + randomDigits(rng, 2);
    const digits = (d.length === 11 ? "1" : "") + area + "555" + "01" + randomDigits(rng, 2);
    return fillDigits(original, digits);
  }
  const cc = /^\+\d{1,3}/.exec(original);
  const keep = cc ? cc[0].length : original.startsWith("0") ? 1 : 0;
  return like(rng, original, keep);
}

function fakeCard(rng: Rng, original: string): string {
  const d = V.digitsOf(original);
  const body = d[0] + randomDigits(rng, d.length - 2);
  return fillDigits(original, body + V.luhnCheckDigit(body));
}

function fakeIban(rng: Rng, original: string): string {
  const a = V.alnumOf(original);
  const cc = a.slice(0, 2);
  const bban = like(rng, a.slice(4));
  const check = String(98 - V.mod97(bban + cc + "00")).padStart(2, "0");
  const flat = cc + check + bban;
  let i = 0;
  return original.replace(/[A-Za-z0-9]/g, () => flat[i++]);
}

function fakeChecked(rng: Rng, original: string, valid: (s: string) => boolean, keep = 0): string {
  for (let i = 0; i < 60; i++) {
    const s = like(rng, original, keep);
    if (valid(s) && s !== original) return s;
  }
  return like(rng, original, keep);
}

function fakeSecret(rng: Rng, original: string): string {
  if (original.startsWith("-----BEGIN")) {
    return original.replace(/(-----[A-Z ]+-----)([\s\S]*?)(-----[A-Z ]+-----|$)/, (_m, a: string, body: string, c: string) => a + like(rng, body) + c);
  }
  let keep = 0;
  for (let i = 0; i < Math.min(14, original.length); i++) if ("_-.".includes(original[i])) keep = i + 1;
  if (original.startsWith("eyJ")) keep = 3;
  return like(rng, original, keep);
}

/** One stand-in for a value of entity `type`. `position` matters for single name tokens. */
export function makeStandIn(type: string, original: string, rng: Rng, position: "first" | "last" = "first"): string {
  switch (type) {
    case "PERSON_NAME": {
      const toks = original.split(/(\s+)/);
      const words = toks.filter((t) => t.trim());
      let wi = 0;
      return toks.map((t) => {
        if (!t.trim()) return t;
        const pos: "first" | "last" = words.length === 1 ? position : wi === words.length - 1 ? "last" : "first";
        wi++;
        return nameToken(rng, t, pos);
      }).join("");
    }
    case "EMAIL_ADDRESS": {
      const at = original.lastIndexOf("@");
      const local = original.slice(0, at);
      const f = pick(rng, FIRST_POOL).toLowerCase(), l = pick(rng, LAST_POOL).toLowerCase();
      const sep = /[._-]/.exec(local)?.[0] ?? ".";
      const tld = original.slice(original.lastIndexOf(".") + 1).toLowerCase();
      const domain = pick(rng, ["example", "example", "example"]) + "." + (["com", "org", "net"].includes(tld) ? tld : "com");
      return caseLike(local, /[._-]/.test(local) ? f + sep + l : f + l.slice(0, 1)) + "@" + domain;
    }
    case "PHONE_NUMBER": return fakePhone(rng, original);
    case "CREDIT_CARD": return fakeCard(rng, original);
    case "IBAN": return fakeIban(rng, original);
    case "IN_AADHAAR": return fakeChecked(rng, original, (s) => V.inAadhaar(s));
    case "UK_NHS_NUMBER": return fakeChecked(rng, original, (s) => V.ukNhs(s));
    case "US_SSN": return fakeSsn(rng, original);
    case "POSTAL_CODE": {
      const st = /^([A-Z]{2}\s)(\d{5}(?:-\d{4})?)$/.exec(original.trim());   // "CA 94105": the state stays, the ZIP keeps its prefix
      if (st) return st[1] + fakeZip(rng, st[2]);
      return /^\d{5}(?:-\d{4})?$/.test(original.trim()) ? fakeZip(rng, original) : like(rng, original);
    }
    case "ES_DNI": { const dd = randomDigits(rng, 8); return dd + V.esDniLetter(dd); }
    case "CA_SIN": return fakeChecked(rng, original, (s) => V.caSin(s));
    case "BR_CPF": return fakeChecked(rng, original, (s) => V.brCpf(s));
    case "IT_FISCAL_CODE": return fakeChecked(rng, original, (s) => V.itCf(s));
    case "SG_NRIC": return fakeChecked(rng, original, (s) => V.sgNric(s), 1);
    case "IN_PAN": return fakeChecked(rng, original, (s) => V.inPan(s), 3);
    case "UK_NINO": return fakeChecked(rng, original, (s) => V.ukNino(s));
    case "DATE": case "DATE_OF_BIRTH": return fakeDate(rng, original);
    case "STREET_ADDRESS": return fakeAddress(rng, original);
    case "IP_ADDRESS":
      if (original.includes(":")) return `2001:db8::${Math.floor(rng() * 0xffff).toString(16)}:${Math.floor(rng() * 0xffff).toString(16)}`;
      return `${pick(rng, ["192.0.2", "198.51.100", "203.0.113"])}.${1 + Math.floor(rng() * 254)}`;
    case "MAC_ADDRESS": return "02" + like(rng, original.slice(2)).replace(/[g-zG-Z]/g, (c) => "abcdef"[c.charCodeAt(0) % 6]);
    case "IN_UPI_ID": return pick(rng, FIRST_POOL).toLowerCase() + randomDigits(rng, 2) + original.slice(original.indexOf("@"));
    case "CRYPTO_ADDRESS": return like(rng, original, original.startsWith("0x") ? 2 : original.startsWith("bc1") ? 3 : 1);
    case "API_KEY": case "ACCESS_TOKEN": case "JWT": case "PRIVATE_KEY": case "PASSWORD": case "CREDENTIAL":
      return fakeSecret(rng, original);
    default:
      // anything shaped like an SSN (an unvalidated national id) still gets a format-valid SSN stand-in
      if (/^\d{3}-\d{2}-\d{4}$/.test(original)) return fakeSsn(rng, original);
      return like(rng, original);
  }
}

const SHORT: Record<string, string> = {
  PERSON_NAME: "name", EMAIL_ADDRESS: "email", PHONE_NUMBER: "phone", STREET_ADDRESS: "addr", POSTAL_CODE: "zip", DATE_OF_BIRTH: "dob",
  DATE: "date", CREDIT_CARD: "card", CARD_CVV: "cvv", CARD_EXPIRY: "exp", IBAN: "iban", US_SSN: "ssn", API_KEY: "key", PASSWORD: "pw",
  ACCESS_TOKEN: "token", JWT: "jwt", PRIVATE_KEY: "pkey", CREDENTIAL: "secret", IP_ADDRESS: "ip", MEDICAL_RECORD_NUMBER: "mrn",
};
export const shortType = (type: string): string => SHORT[type] || type.toLowerCase().replace(/_number$|_id$/, "").replace(/_/g, "");
