// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Pattern detectors for identifiers, contact details, network and wallet addresses and postal addresses.
// Ported from the desktop engine (app/extratunnel/engine/detect/patterns.py). Where a check digit exists the
// validator decides, so a random nine-digit number is not called an SSN. Numbers without a checksum need a cue
// word nearby ("account", "passport", "phone"...).
import * as V from "./validators.ts";

export interface Hit { start: number; end: number; type: string; conf: number; detector: string; subtype?: string }

// ------------------------------------------------------------------ cue words
type Cue = [string, string, string];
const CUES: Cue[] = [
  ["CREDIT_CARD", "card", "(?:credit|debit|payment|bank)?\\s?card(?:\\s?(?:no|number|num|#))?|amex|visa|mastercard|cc(?:\\s?(?:no|number|num|#))"],
  ["PHONE_NUMBER", "phone", "phone|mobile|cell(?:phone)?|tel(?:ephone)?|fax|whatsapp|contact\\s(?:no|number)|call(?:\\sme)?(?:\\son|\\sat)?|text(?:\\sme)?(?:\\son|\\sat)|ph|mob|t[ée]l[ée]phone|telefon[o]?|handy"],
  ["BANK_ACCOUNT", "account", "account|acct|a/c|acc(?:\\s?(?:no|number|num|#))|iban|sort\\s?code|bsb|routing|aba|rtn|konto|compte|cuenta|conto"],
  ["NATIONAL_ID", "gov_id", "ssn|social\\s?security|sin|tfn|tax\\s?file|medicare|aadhaa?r|uidai|nhs|national\\s?insurance|nino|ni\\s?number|" +
    "steuer(?:-?id|nummer)?|tin|itin|ein|tax\\s?id|cpf|nric|fin|dni|nie|nif|curp|rfc|codice\\s?fiscale|bsn|burgerservicenummer|pesel|" +
    "s[ée]curit[ée]\\s?sociale|nir|insee|personnummer|national\\s?id|id\\s?card|identity\\s?(?:card|number)|voter\\s?id"],
  ["PASSPORT_NUMBER", "passport", "passport|passeport|pasaporte|reisepass"],
  ["DRIVER_LICENSE", "licence", "driver'?s?\\s?licen[cs]e|driving\\s?licen[cs]e|licen[cs]e\\s?(?:no|number|num|#)|dl\\s?(?:no|number|#)"],
  ["MEDICAL_RECORD_NUMBER", "mrn", "mrn|medical\\s?record(?:\\s?(?:no|number|num|#))?|patient\\s?(?:no|number|id|#)|chart\\s?(?:no|number|#)|hospital\\s?(?:no|number|id)"],
  ["HEALTH_PLAN_ID", "health_plan", "member\\s?(?:no|number|id|#)|insurance\\s?(?:no|number|id|#)|subscriber\\s?(?:no|number|id|#)|health\\s?plan(?:\\s?(?:no|number|id|#))?|medicaid(?:\\s?(?:no|number|id|#))?|policy\\s?(?:no|number|id|#)|group\\s?(?:no|number|#)"],
  ["CUSTOMER_ID", "customer", "customer\\s?(?:no|number|id|#)|client\\s?(?:no|number|id|#)|membership\\s?(?:no|number|id|#)|" +
    "employee\\s?(?:no|number|id|#)|claim\\s?(?:no|number|id|#)|loan\\s?(?:no|number|id|#)|case\\s?(?:no|number|id|#)|" +
    "folio|cif|crn|ucc|registration\\s?(?:no|number)|reg\\s?(?:no|number)|vin|imei|serial\\s?(?:no|number)"],
];
const CUE_ALT = CUES.map((c, i) => `(?<c${i}>${c[2]})`).join("|");
const CUE_RX = new RegExp(`(?<![A-Za-z])(?:${CUE_ALT})(?![A-Za-z])`, "gi");
const CUE_TAIL = /^(?:\s?(?:no|number|num|nr|nbr|id|code|#))?\.?\s*(?:is|was|=|:|-|–|#|of)?\s*["'(\[]?\s*$/i;
const CUE_TAIL2 = /^[\s\w'’.,]{0,24}?(?:is|was|:|=|-)\s*["'(\[]?\s*$/i;
const CUE_AFTER = new RegExp(`^["')\\]]?\\s*,?\\s*(?:as|is|for|was)\\s+(?:(?:a|an|the|his|her|my|their|our|your)\\s+)?(?:valid\\s+|new\\s+|old\\s+)?(?:${CUE_ALT})(?![A-Za-z])`, "i");

function cueIndex(groups: Record<string, string | undefined> | undefined): number {
  for (const k in groups || {}) if (groups![k] !== undefined) return +k.slice(1);
  return -1;
}

export function cueBefore(text: string, pos: number, window = 48): Cue | null {
  let seg = text.slice(Math.max(0, pos - window), pos);
  const nl = seg.lastIndexOf("\n");
  if (nl >= 0) seg = seg.slice(nl + 1);
  let best: RegExpExecArray | null = null;
  CUE_RX.lastIndex = 0;
  for (let m; (m = CUE_RX.exec(seg)); ) {
    const rest = seg.slice(m.index + m[0].length);
    if (CUE_TAIL.test(rest) || CUE_TAIL2.test(rest)) best = m;
  }
  if (!best) return null;
  const i = cueIndex(best.groups);
  return i >= 0 ? CUES[i] : null;
}

function cueAfter(text: string, end: number): Cue | null {
  const m = CUE_AFTER.exec(text.slice(end, end + 64));
  if (!m) return null;
  const i = cueIndex(m.groups);
  return i >= 0 ? CUES[i] : null;
}

export const cueNear = (text: string, s: number, e: number): Cue | null => cueBefore(text, s) || cueAfter(text, e);

// --------------------------------------------------------- numeric candidates
const EXT = "(?:\\s?(?:x|ext\\.?|extension)\\s?\\d{1,6})?";
// After "digit," only skip what continues a thousands-separated number (1,234,567); in CSV rows the next cell is its own value.
const NOT_AFTER = "(?<!\\d\\.)(?<!\\d,(?=\\d{3}(?:,\\d{3})*(?![\\d\\s\\-./])))";
const NUM_CAND = new RegExp(`(?<![\\w])${NOT_AFTER}\\+?\\(?\\d[\\d()\\-. /]{3,44}\\d${EXT}(?![\\w])|(?<![\\w])${NOT_AFTER}\\d{5,}(?![\\w])`, "gi");
const EXT_TAIL = /\s?(?:x|ext\.?|extension)\s?\d{1,6}$/i;
const TOKEN = /\+?\(?\d[\d().\-]*/g;
const LOCAL_IPS = new Set(["127.0.0.1", "0.0.0.0", "255.255.255.255", "255.255.255.0", "255.255.0.0", "255.0.0.0"]);
const SHAPES_SSN = new Set(["ddd-dd-dddd", "ddd dd dddd", "ddd.dd.dddd"]);
const SHAPES_333 = new Set(["ddd-ddd-ddd", "ddd ddd ddd", "ddd.ddd.ddd"]);
const SHAPES_US_PHONE = new Set(["ddd-ddd-dddd", "ddd.ddd.dddd", "ddd ddd dddd", "(ddd) ddd-dddd", "(ddd)ddd-dddd", "(ddd) ddd dddd",
  "(ddd) ddd.dddd", "d-ddd-ddd-dddd", "d ddd ddd dddd", "d (ddd) ddd-dddd", "d.ddd.ddd.dddd"]);
const SHAPES_PHONE = new Set(["ddddd ddddd", "ddddd-ddddd", "dddd dddddd", "ddddd dddddd", "dddd ddd dddd", "ddd dddd dddd", "dddd ddd ddd",
  "dd dd dd dd dd", "dd.dd.dd.dd.dd", "ddd-dddd-dddd", "dd-dddd-dddd", "(dd) dddd-dddd", "(dd) ddddd-dddd", "ddd ddd ddd ddd",
  "dd dddd dddd", "ddd dddd ddd", "dddd dddd dddd", "(ddd) dddd dddd", "(dddd) ddd ddd", "(dddd) dddddd", "(ddddd) dddddd"]);
const shapeOf = (raw: string) => raw.replace(/\d/g, "d");

type Cls = [string, string, number] | null; // type, detector, confidence

function classifyNumber(raw: string, text: string, start: number): Cls {
  const ext = EXT_TAIL.exec(raw);
  if (ext) {
    const hit = classifyNumber(raw.slice(0, ext.index), text, start);
    return hit && hit[0] === "PHONE_NUMBER" ? hit : null;
  }
  const d = V.digitsOf(raw), n = d.length, shape = shapeOf(raw);
  const seps = new Set([...raw].filter((c) => !/\d/.test(c)));
  const plus = raw.startsWith("+");

  if (/^d{1,3}\.d{1,3}\.d{1,3}\.d{1,3}$/.test(shape) && V.ipv4(raw)) return LOCAL_IPS.has(raw) ? null : ["IP_ADDRESS", "ipv4", 0.9];
  if (plus && n >= 8 && n <= 15 && [...seps].every((c) => "+ -().".includes(c))) return ["PHONE_NUMBER", "phone_e164", 0.92];

  const groups = raw.replace(/^[()+]+|[()+]+$/g, "").split(/[ \-.]/).filter(Boolean);
  const lens = groups.map((g) => g.length);
  const oneSep = seps.size <= 1;
  const L = lens.join(",");

  if (n >= 13 && n <= 19 && oneSep && groups.every((g) => /^\d+$/.test(g)) && V.card(d)) {
    const cardish = groups.length === 1 || ["4,6,5", "4,6,4", "4,4,5"].includes(L) ||
      (groups.length >= 3 && lens.slice(0, -1).every((l) => l === 4) && lens[lens.length - 1] >= 1 && lens[lens.length - 1] <= 4);
    if (cardish) return ["CREDIT_CARD", "luhn", 0.99];
  }
  if (n === 12 && oneSep && (L === "4,4,4" || groups.length === 1) && V.inAadhaar(d)) return ["IN_AADHAAR", "verhoeff", 0.97];
  if (SHAPES_SSN.has(shape)) {
    if (V.usItin(d)) return ["US_ITIN", "itin", 0.93];
    if (V.usSsn(d)) return ["US_SSN", "ssn", 0.93];
  }
  if (SHAPES_333.has(shape)) {
    const before = text.slice(Math.max(0, start - 40), start);
    const tfnCue = /tfn|tax\s?file/i.test(before), sinCue = /\bsin\b|social\s?insurance/i.test(before);
    if (tfnCue && V.auTfn(d)) return ["AU_TFN", "mod11", 0.95];
    if (sinCue && V.caSin(d)) return ["CA_SIN", "luhn", 0.95];
    if (!tfnCue && V.caSin(d)) return ["CA_SIN", "luhn", 0.8];
    if (!sinCue && V.auTfn(d)) return ["AU_TFN", "mod11", 0.8];
  }
  if (shape === "ddd ddd dddd" && V.ukNhs(d) && /nhs/i.test(text.slice(Math.max(0, start - 40), start))) return ["UK_NHS_NUMBER", "mod11", 0.97];
  if ((shape === "dd ddd ddd ddd" || shape === "ddddddddddd") && V.auAbn(d) && /abn/i.test(text.slice(Math.max(0, start - 30), start)))
    return ["TAX_ID", "abn", 0.9];
  if (["dddd ddddd d", "dddd ddddd d d", "dddd ddddd d-d", "dddddddddd"].includes(shape) && V.auMedicare(d) &&
      /medicare/i.test(text.slice(Math.max(0, start - 40), start))) return ["AU_MEDICARE", "medicare", 0.95];
  if (shape === "ddd.ddd.ddd-dd" && V.brCpf(d)) return ["BR_CPF", "cpf", 0.97];
  if (shape === "dd.ddd.ddd/dddd-dd" && V.brCnpj(d)) return ["TAX_ID", "cnpj", 0.95];
  if (n === 15 && (shape === "ddddddddddddddd" || shape === "d dd dd dd ddd ddd dd") && V.frNir(d)) return ["FR_NIR", "nir", 0.95];
  if ((shape === "dddddd-dddd" || shape === "dddddddd-dddd") && V.sePersonnummer(d)) return ["SE_PERSONNUMMER", "luhn", 0.9];
  if (n === 11 && groups.length === 1 && V.deSteuerId(d) && /steuer|tax/i.test(text.slice(Math.max(0, start - 40), start)))
    return ["DE_TAX_ID", "steuerid", 0.95];

  const cue = cueNear(text, start, start + raw.length);
  if (cue && n >= 4 && [...seps].every((c) => " -.()/+".includes(c))) {
    const [type, kind] = cue;
    if (type === "CREDIT_CARD") return n >= 12 ? ["CREDIT_CARD", "card_cue", 0.8] : null;
    if (type === "PHONE_NUMBER") return n >= 6 && n <= 15 ? ["PHONE_NUMBER", "phone_cue", 0.88] : null;
    if (kind === "gov_id") {
      const before = text.slice(Math.max(0, start - 48), start).toLowerCase();
      if (n === 9 && V.usSsn(d) && /ssn|social/.test(before)) return ["US_SSN", "ssn_cue", 0.95];
      if (n === 9 && /\bbsn\b|burgerservice/.test(before)) return V.nlBsn(d) ? ["NL_BSN", "elfproef", 0.95] : null;
      if (n === 11 && /pesel/.test(before)) return V.plPesel(d) ? ["PL_PESEL", "pesel", 0.95] : null;
      if (/\b(?:ein|tax\s?id|tin|itin)\b/.test(before)) return ["TAX_ID", "tax_cue", 0.85];
      if (/nhs/.test(before) && V.ukNhs(d)) return ["UK_NHS_NUMBER", "mod11", 0.97];
      if (/aadhaa?r|uidai/.test(before)) return V.inAadhaar(d) ? ["IN_AADHAAR", "verhoeff", 0.97] : ["IN_AADHAAR", "aadhaar_cue", 0.75];
      if (/medicare/.test(before)) return ["AU_MEDICARE", "medicare_cue", 0.8];
      return ["NATIONAL_ID", "gov_cue", 0.8];
    }
    if (kind === "account") {
      if (n === 9 && V.aba(d) && /routing|aba|rtn/i.test(text.slice(Math.max(0, start - 48), start))) return ["ROUTING_NUMBER", "aba", 0.95];
      return ["BANK_ACCOUNT", "account_cue", 0.85];
    }
    return [type, kind + "_cue", 0.85];
  }
  if (SHAPES_US_PHONE.has(shape) && n >= 10) return ["PHONE_NUMBER", "phone_shape", 0.8];
  if (SHAPES_PHONE.has(shape) && (raw[0] === "0" || raw[0] === "(" || n >= 10)) return ["PHONE_NUMBER", "phone_shape", 0.75];
  if (n === 10 && groups.length === 1 && "6789".includes(d[0]) && new Set(d).size > 3) return ["PHONE_NUMBER", "phone_in", 0.6];
  if (n === 11 && groups.length === 1 && d.startsWith("07")) return ["PHONE_NUMBER", "phone_uk", 0.7];
  return null;
}

function numeric(text: string, out: Hit[]) {
  NUM_CAND.lastIndex = 0;
  for (let m; (m = NUM_CAND.exec(text)); ) {
    let raw = m[0], base = m.index;
    if (raw[0] === "(" && !raw.includes(")")) { raw = raw.slice(1); base += 1; }
    const hit = classifyNumber(raw, text, base);
    if (hit) { out.push({ start: base, end: base + raw.length, type: hit[0], detector: hit[1], conf: hit[2] }); continue; }
    const toks = [...raw.matchAll(TOKEN)];
    if (toks.length < 2 && !(toks.length && toks[0][0].length < raw.length)) continue;
    const taken = new Array(toks.length).fill(false);
    for (let size = toks.length > 1 ? toks.length - 1 : 1; size > 0; size--) {
      for (let i = 0; i + size <= toks.length; i++) {
        if (taken.slice(i, i + size).some(Boolean)) continue;
        let s = toks[i].index!;
        const e = toks[i + size - 1].index! + toks[i + size - 1][0].length;
        let sub = raw.slice(s, e).replace(/[.\-/(]+$/, "");
        if (sub[0] === "(" && !sub.includes(")")) { sub = sub.slice(1); s += 1; }
        if ((sub.match(/\d/g) || []).length < 6) continue;
        const h = classifyNumber(sub, text, base + s);
        if (h) {
          out.push({ start: base + s, end: base + s + sub.length, type: h[0], detector: h[1], conf: h[2] });
          for (let k = i; k < i + size; k++) taken[k] = true;
        }
      }
    }
  }
}

// ------------------------------------------------------ alphanumeric candidates
const ALNUM_CAND = /(?<![\w@./\\-])(?=[A-Za-z0-9]{0,33}\d)(?=\d{0,33}[A-Za-z])[A-Za-z0-9]{8,34}(?![\w@-])/g;
const RX_BIC = /^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}(?:[A-Z0-9]{3})?$/;
const RX_MBI = /^[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y]{2}\d{2}$/;

function classifyAlnum(tok: string, text: string, start: number): Cls {
  const up = tok.toUpperCase(), n = up.length;
  if (n === 10 && /^[A-Z]{5}\d{4}[A-Z]$/.test(up) && V.inPan(up)) return ["IN_PAN", "pan", 0.9];
  if (n === 15 && V.inGstin(up)) return ["TAX_ID", "gstin", 0.95];
  if (n >= 15 && /^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/.test(up) && V.iban(up)) return ["IBAN", "mod97", 0.99];
  if (n === 9) {
    if (V.ukNino(up)) return ["UK_NINO", "nino", 0.9];
    if (V.esDni(up)) return ["ES_DNI", "dni", 0.93];
    if (V.esNie(up)) return ["ES_NIE", "nie", 0.93];
    if (V.sgNric(up)) return ["SG_NRIC", "nric", 0.95];
  }
  if (n === 11 && tok === up && RX_MBI.test(up)) return ["HEALTH_PLAN_ID", "us_mbi", 0.85];
  if (n === 16 && V.itCf(up)) return ["IT_FISCAL_CODE", "cf", 0.97];
  if (tok === up && V.euVat(up) && /^(AT|BE|DE|DK|ES|FI|FR|GB|IE|IT|NL|PL|PT|SE|LU|CZ|HU|EL|RO|SK|SI|HR|BG|CY|EE|LT|LV|MT)/.test(up)
      && /vat|tax|btw|ust|tva|iva|mwst/i.test(text.slice(Math.max(0, start - 40), start))) return ["TAX_ID", "eu_vat", 0.9];
  const cue = cueNear(text, start, start + tok.length);
  if (cue) {
    const [type, kind] = cue;
    if (kind === "account" && (n === 8 || n === 11) && RX_BIC.test(up) && V.bic(up)) return ["SWIFT_BIC", "bic", 0.9];
    if (type === "CREDIT_CARD" || type === "PHONE_NUMBER") return null;
    if (kind === "gov_id") return ["NATIONAL_ID", "gov_cue", 0.8];
    return [type, kind + "_cue", 0.85];
  }
  return null;
}

function alnum(text: string, out: Hit[]) {
  ALNUM_CAND.lastIndex = 0;
  for (let m; (m = ALNUM_CAND.exec(text)); ) {
    const h = classifyAlnum(m[0], text, m.index);
    if (h) out.push({ start: m.index, end: m.index + m[0].length, type: h[0], detector: h[1], conf: h[2] });
  }
}

// ---------------------------------------------------- whole-text patterns
export const RE_EMAIL = /(?<![\w.+-])[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?\.[A-Za-z]{2,24}(?![\w-])/g;
const RE_IBAN_SPACED = /(?<![\w])[A-Za-z]{2}\d{2}(?:[ -][A-Za-z0-9]{4}){2,7}(?:[ -][A-Za-z0-9]{1,4})?(?![\w])/g;
const RE_NINO_SPACED = /(?<![\w])[A-Z]{2} ?\d{2} ?\d{2} ?\d{2} ?[A-Da-d](?![\w])/g;
const RE_MAC = /(?<![\w:-])[0-9A-Fa-f]{2}([:-])[0-9A-Fa-f]{2}(?:\1[0-9A-Fa-f]{2}){4}(?![\w:-])/g;
const RE_IPV6 = /(?<![\w:.])(?:[0-9A-Fa-f]{1,4}:){2,7}(?::?[0-9A-Fa-f]{1,4}){0,6}(?:::[0-9A-Fa-f]{1,4})?(?![\w:])|(?<![\w:.])::(?:[0-9A-Fa-f]{1,4}:){0,6}[0-9A-Fa-f]{1,4}(?![\w:])/g;
const RE_ETH = /(?<![\w])0x[0-9a-fA-F]{40}(?![\w])/g;
const RE_BTC = /(?<![\w])[13][1-9A-HJ-NP-Za-km-z]{25,34}(?![\w])/g;
const RE_BECH32 = /(?<![\w])(?:bc1|tb1|ltc1)[02-9ac-hj-np-z]{11,71}(?![\w])/g;
const UPI_PSP = "okaxis|okhdfcbank|oksbi|okicici|ybl|paytm|upi|ibl|axl|apl|icici|sbi|hdfcbank|axisbank|kotak|yesbank|idfcbank|pnb|" +
  "barodampay|aubank|indus|federal|jupiteraxis|fam|slice|ptyes|ptsbi|pthdfc|ptaxis|airtel|freecharge|dbs|rbl|waaxis|wahdfcbank|wasbi|waicici|naviaxis";
const RE_UPI = new RegExp(`(?<![\\w.@-])[A-Za-z0-9][A-Za-z0-9._-]{1,63}@(?:${UPI_PSP})(?![\\w.-])`, "gi");
const RE_BIC_CUE = /(?<![A-Za-z])(?:swift|bic)(?:\s?(?:code|number|no))?\.?(?:\s*(?:is|was|:|=|-|#)\s*|\s+)["'(]?([A-Z]{6}[A-Z0-9]{2}(?:[A-Z0-9]{3})?)(?![\w-])/gi;
const RE_DOC_CUE = /(?<![A-Za-z])(passport|passeport|pasaporte|reisepass|driver'?s?\s?licen[cs]e|driving\s?licen[cs]e|licen[cs]e|national\s?id|id\s?card|identity\s?card|voter\s?id|permit)(?:\s?(?:no|number|num|nr|#))?\.?(?:\s*(?:is|was|:|=|-|#)\s*|\s+)["'(]?([A-Z0-9][A-Z0-9-]{4,19})(?![\w-])/gi;
const RE_CVV = /(?<![A-Za-z])(?:cvv2?|cvc2?|csc|security\s?code)\s*(?:is|was|:|=|-|#)?\s*(\d{3,4})(?!\d)/gi;
// record, member and customer numbers written in spaced groups ("Member ID: XGH 449 201 776")
const RE_SPACED_ID = /(?<![\w-])[A-Z0-9]{2,6}(?: [A-Z0-9]{2,6}){1,4}(?![\w-])/g;
const RE_EXPIRY = /(?<![A-Za-z])(?:exp(?:iry|ires|iration)?(?:\s?date)?|valid\s?(?:thru|through|until))\s*(?:is|:|=|-)?\s*((?:0[1-9]|1[0-2])\s?\/\s?(?:\d{2}|20\d{2}))(?!\d)/gi;

// addresses
/** Make the letters of a pattern fragment case-insensitive (JS has no inline (?i:) on Node 22). */
function ci(src: string): string {
  let out = "";
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "\\") { out += c + src[i + 1]; i++; continue; }
    out += /[a-z]/.test(c) ? `[${c}${c.toUpperCase()}]` : c;
  }
  return out;
}
const ST_STRONG = "street|st\\.|avenue|ave\\.?|road|rd\\.?|boulevard|blvd\\.?|lane|ln\\.?|highway|hwy\\.?|parkway|pkwy\\.?|crescent|terrace|main\\sroad|cross\\sroad";
const ST_WEAK = "st|drive|dr\\.?|court|ct\\.?|way|place|pl\\.?|close|square|sq\\.?|circle|cir\\.?|trail|row|walk|gardens|grove|mews|nagar|marg|islands?|falls?|ports?|springs?|skyway|meadows?|keys?|path|spur|hills?|quay|plaza|heights|ridges?|valleys?|views?|crossing|junctions?|points?|pike|shoals?|stream|summit|village|villes?|vista|wells?|track|trace|turnpike|alley|bypass|canyon|cape|causeway|centers?|cliffs?|commons?|corners?|course|coves?|creek|crest|curve|dale|dam|estates?|expressway|extensions?|fields?|flats?|fords?|forest|forges?|forks?|fort|freeway|gateway|glens?|greens?|harbou?rs?|haven|hollow|inlet|knolls?|lakes?|landing|lights?|loop|mall|manors?|mills?|mission|motorway|mount|mountains?|neck|orchard|oval|overpass|parks?|pass|pines?|plains?|prairie|ramp|ranch|rapids?|route|shores?|stravenue|throughway|tunnel|underpass|viaduct|vista|wall|ways";
const UNIT = "(?:,?\\s(?:[Aa]pt|[Aa]partment|[Ss]uite|[Ss]te|[Uu]nit|[Ff]lat|[Ff]loor|[Ff]l|#)\\.?\\s?#?\\w{1,6})?";
const TAIL = "(?:,\\s?[A-Z][a-z.'-]+(?:\\s[A-Z][a-z.'-]+){0,2})?(?:,?\\s[A-Z]{2}\\s\\d{5}(?:-\\d{4})?|,?\\s[A-Z]{1,2}\\d[A-Z\\d]?\\s?\\d[A-Z]{2}|,?\\s\\d{5,6})?";
const RE_ADDR_EN = new RegExp(`(?<![\\w])(?:(?:[Ff]lat|[Aa]pt|[Uu]nit|[Nn]o\\.?|[Pp]lot|[Hh]ouse)\\s?#?\\d+[A-Za-z]?,\\s)?\\d{1,5}[A-Za-z]?(?:\\s(?:[NSEW]\\.?|North|South|East|West))?(?:\\s(?:\\d{1,3}(?:st|nd|rd|th)|[A-Z][A-Za-z'’.-]*)){1,4}?\\s(?:${ci(ST_STRONG)}|${ci(ST_WEAK)})(?![A-Za-z])${UNIT}${TAIL}`, "g");
const RE_ADDR_DE = /(?<![\w])(?:\d{1,4}[a-z]?\s)?[A-ZÄÖÜ][\wäöüß.-]*(?:stra(?:ß|ss)e|str\.|weg|platz|allee|gasse|ring|damm|ufer|v[äa]gen|gatan|gade|vej)(?:\s\d{1,4}[a-z]?)?(?:,\s\d{4,5}\s[A-ZÄÖÜ][\wäöüß-]+)?(?![\wäöüß])/g;
const RE_ADDR_NL = /(?<![\w])[A-Z][\w.-]*(?:straat|laan|plein|gracht|kade|singel|dreef)\s\d{1,4}[a-z]?(?:,\s\d{4}\s?[A-Z]{2}\s[A-Z][\w-]+)?/g;
const RE_ADDR_ROMANCE = /(?<![\w])(?:\d{1,4}(?:\s?bis|\s?ter)?,?\s)?(?:[Rr]ue|[Aa]venue|[Bb]oulevard|[Cc]hemin|[Aa]ll[ée]e|[Ii]mpasse|[Qq]uai|[Cc]alle|[Aa]venida|[Pp]aseo|[Cc]arrer|[Vv]ia|[Vv]iale|[Pp]iazza|[Cc]orso|[Rr]ua|[Tt]ravessa|[Rr]onda|[Pp]la[cç]a|[Ll]argo)\s(?:d[eu]l?\s|de\sla\s|des\s|du\s|della\s|di\s|do\s|da\s|dos\s|das\s|la\s|le\s|les\s|el\s)?[A-ZÀ-Ý][\wÀ-ÿ'’.-]*(?:\s[A-ZÀ-Ý][\wÀ-ÿ'’.-]*){0,3}(?:,?\s(?:n[º°o]?\.?\s?)?\d{1,4}(?![\d.]))?(?:,\s\d{4,5}\s[A-ZÀ-Ý][\wÀ-ÿ-]+)?/g;
const RE_POBOX = new RegExp(`(?<![\\w])P\\.?\\s?O\\.?\\s?Box\\s\\d{1,7}${TAIL}`, "gi");
const RE_UK_POSTCODE = /(?<![\w])(?:GIR 0AA|[A-PR-UWYZ][A-HK-Y]?\d[A-HJKPS-UW\d]?\s\d[ABD-HJLNP-UW-Z]{2})(?![\w])/g;
const RE_CA_POSTCODE = /(?<![\w])[ABCEGHJ-NPRSTVXY]\d[ABCEGHJ-NPRSTV-Z]\s\d[ABCEGHJ-NPRSTV-Z]\d(?![\w])/g;
const RE_US_ZIP = /(?<![\w])(?:AL|AK|AZ|AR|CA|CO|CT|DE|FL|GA|HI|ID|IL|IN|IA|KS|KY|LA|ME|MD|MA|MI|MN|MS|MO|MT|NE|NV|NH|NJ|NM|NY|NC|ND|OH|OK|OR|PA|RI|SC|SD|TN|TX|UT|VT|VA|WA|WV|WI|WY|DC)\s\d{5}(?:-\d{4})?(?![\w-])/g;
const RE_POSTAL_CUE = /(?<![A-Za-z])(?:zip(?:\s?code)?|post(?:al)?\s?code|postcode|pin\s?code|pincode|plz|cep|code\spostal|c[óo]digo\spostal)\s*(?:is|:|=|-)?\s*["'(]?([A-Z0-9][A-Z0-9 -]{2,9}[A-Z0-9])(?![\w])/gi;

function trimEnd(text: string, s: number, e: number): [number, number] {
  while (e > s && " ,.;:".includes(text[e - 1])) e--;
  return [s, e];
}

function each(rx: RegExp, text: string, fn: (m: RegExpExecArray) => void) {
  rx.lastIndex = 0;
  for (let m; (m = rx.exec(text)); ) {
    fn(m);
    if (m[0].length === 0) rx.lastIndex++;
  }
}

/** Offsets of capture group g in match m (JS has no per-group index without the d flag). */
function groupSpan(m: RegExpExecArray, g: number): [number, number] {
  const idx = m[0].lastIndexOf(m[g]);
  const s = m.index + idx;
  return [s, s + m[g].length];
}

export function scanPatterns(text: string): Hit[] {
  const out: Hit[] = [];
  const add = (s: number, e: number, type: string, detector: string, conf: number) => out.push({ start: s, end: e, type, detector, conf });
  if (text.includes("@")) {
    each(RE_EMAIL, text, (m) => {
      // user:password@host inside a connection string is not an email address
      if (/\/\/[^\s/@]*:[^\s@]*$/.test(text.slice(Math.max(0, m.index - 200), m.index))) return;
      add(m.index, m.index + m[0].length, "EMAIL_ADDRESS", "email", 0.97);
    });
    each(RE_UPI, text, (m) => add(m.index, m.index + m[0].length, "IN_UPI_ID", "upi", 0.9));
  }
  each(RE_IBAN_SPACED, text, (m) => { if (V.iban(m[0])) add(m.index, m.index + m[0].length, "IBAN", "mod97", 0.99); });
  each(RE_NINO_SPACED, text, (m) => { if (m[0].includes(" ") && V.ukNino(m[0])) add(m.index, m.index + m[0].length, "UK_NINO", "nino", 0.9); });
  if (text.includes(":") || text.includes("-")) each(RE_MAC, text, (m) => add(m.index, m.index + m[0].length, "MAC_ADDRESS", "mac", 0.9));
  if (text.includes(":")) each(RE_IPV6, text, (m) => {
    if (V.ipv6(m[0]) && m[0] !== "::1" && m[0] !== "::" && /[0-9a-fA-F]{2}/.test(m[0]) && m[0].split(":").length > 3)
      add(m.index, m.index + m[0].length, "IP_ADDRESS", "ipv6", 0.85);
  });
  if (text.includes("0x")) each(RE_ETH, text, (m) => add(m.index, m.index + m[0].length, "CRYPTO_ADDRESS", "eth", 0.95));
  each(RE_BTC, text, (m) => { if (V.btcBase58(m[0])) add(m.index, m.index + m[0].length, "CRYPTO_ADDRESS", "base58check", 0.99); });
  each(RE_BECH32, text, (m) => { if (V.bech32(m[0])) add(m.index, m.index + m[0].length, "CRYPTO_ADDRESS", "bech32", 0.99); });
  if (/swift|bic/i.test(text)) each(RE_BIC_CUE, text, (m) => {
    if (V.bic(m[1]) && m[1] === m[1].toUpperCase()) { const [s, e] = groupSpan(m, 1); add(s, e, "SWIFT_BIC", "bic", 0.92); }
  });
  each(RE_DOC_CUE, text, (m) => {
    const v = m[2];
    if (/\d/.test(v) && (v.toUpperCase() === v)) {
      const [s, e] = groupSpan(m, 2);
      const cue = m[1].toLowerCase();
      add(s, e, cue.startsWith("pas") || cue.startsWith("reise") ? "PASSPORT_NUMBER" : /licen/.test(cue) ? "DRIVER_LICENSE" : "NATIONAL_ID", "doc_cue", 0.88);
    }
  });
  if (/cvv|cvc|csc|security\s?code/i.test(text)) each(RE_CVV, text, (m) => { const [s, e] = groupSpan(m, 1); add(s, e, "CARD_CVV", "cvv_cue", 0.9); });
  if (/exp|valid/i.test(text)) each(RE_EXPIRY, text, (m) => { const [s, e] = groupSpan(m, 1); add(s, e, "CARD_EXPIRY", "expiry_cue", 0.85); });
  each(RE_SPACED_ID, text, (m) => {
    const v = m[0];
    if (!/[A-Z]/.test(v) || (v.match(/\d/g) || []).length < 5) return;
    const cue = cueBefore(text, m.index);
    if (cue && ["mrn", "health_plan", "customer"].includes(cue[1])) add(m.index, m.index + v.length, cue[0], cue[1] + "_cue", 0.85);
  });
  numeric(text, out);
  alnum(text, out);
  for (const rx of [RE_ADDR_EN, RE_ADDR_DE, RE_ADDR_NL, RE_ADDR_ROMANCE, RE_POBOX]) {
    each(rx, text, (m) => {
      const [s, e] = trimEnd(text, m.index, m.index + m[0].length);
      if (e - s > 6 && /\d/.test(text.slice(s, e))) add(s, e, "STREET_ADDRESS", "address", 0.8);
    });
  }
  for (const rx of [RE_UK_POSTCODE, RE_CA_POSTCODE, RE_US_ZIP]) each(rx, text, (m) => add(m.index, m.index + m[0].length, "POSTAL_CODE", "postcode", 0.75));
  each(RE_POSTAL_CUE, text, (m) => { if (/\d/.test(m[1])) { const [s, e] = groupSpan(m, 1); add(s, e, "POSTAL_CODE", "postcode_cue", 0.85); } });
  return out;
}
