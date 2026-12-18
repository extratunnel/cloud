// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Context rules: a value is private because of where it sits, not its shape. Labelled fields in JSON, YAML, .env,
// XML, markdown and prose ("Customer ID: SM-72915", "first_name": "joy"); table columns by their header (CSV, TSV,
// markdown); reference numbers after a cue word ("Booking HX-HSK0KY"); usernames in home folders and connection
// strings; organisations by their legal or sector suffix; places from a gazetteer or after a place cue.
import type { Hit } from "./patterns.ts";
import { FIRST, SUR, COMMON } from "./namesdata.ts";
import { COUNTRIES, PHRASES, REGIONS, CITIES } from "./places.ts";
import { isPublicWord, isKnownName } from "./strict.ts";

const firstSet = new Set(FIRST.split(" ")), surSet = new Set(SUR.split(" "));
const commonRank = new Map<string, number>();
COMMON.split(" ").forEach((w, i) => commonRank.set(w, i));
const fold = (s: string) => s.normalize("NFD").replace(/[̀-ͯ]/g, "").toLowerCase();
export const isNameWord = (w: string) => { const f = fold(w); return firstSet.has(f) || surSet.has(f); };
export const commonWord = (w: string, rank = 5000) => (commonRank.get(w.toLowerCase()) ?? 1e9) < rank;

// ------------------------------------------------------------------ labels
type Kind = "PERSON_NAME" | "USERNAME" | "PASSWORD" | "CARD_CVV" | "CUSTOMER_ID" | "REFERENCE_NUMBER" | "PASSPORT_NUMBER" | "DRIVER_LICENSE"
  | "STREET_ADDRESS" | "LOCATION" | "ORGANIZATION" | "POSTAL_CODE" | "DATE_OF_BIRTH" | "MEDICAL_RECORD_NUMBER" | "HEALTH_PLAN_ID"
  | "NATIONAL_ID" | "BANK_ACCOUNT" | "CREDENTIAL";
const LABELS: [RegExp, Kind][] = [
  [/^(?:(?:full|first|last|given|family|middle|sur|maiden|display|legal|preferred|contact|customer|client|guest|patient|employee|user|account|card|beneficiary|sender|recipient|passenger|traveller|traveler|member|applicant|insured|policy|claimant|tenant|borrower|owner|holder|author|agent|caller|parent|guardian|spouse|emergency_contact|next_of_kin)_?)?name$|^(?:first|last|sur|given|family)_?name$|^(?:surname|forename|fullname|full name|guest|patient|cardholder|card ?holder|account ?holder|contact ?person|contact|beneficiary|passenger|traveler|traveller|attendee|applicant|insured|policyholder|claimant|physician|doctor|nurse|employee|author|signed ?by|prepared ?by|approved ?by|representative|rep|recipient|sender|payee|tenant|borrower|spouse|next ?of ?kin|emergency ?contact|caller|requester|reporter|assignee|owner)$/, "PERSON_NAME"],
  [/^(?:user(?:_?name)?|user name|login(?:_?name)?|handle|screen_?name|nick(?:name)?|account_?name|github|twitter|instagram|slack_?user|db_?user|uname)$/, "USERNAME"],
  [/^(?:password|passwd|pwd|pass|passcode|passphrase|pin|pin_?code|pin number|otp|secret|db_?password|temporary password)$/, "PASSWORD"],
  [/^(?:[a-z]*_?(?:session|sess|sid|token|csrf|xsrf|jwt|auth|cookie)(?:_?(?:id|key|token|value))?|auth_?key|session_?key|access_?key|refresh_?token|consent_agreement)$/, "CREDENTIAL"],
  [/^(?:cvc|cvv|cvv2|cvc2|cid|csc|security ?code|card ?code|card_?security_?code)$/, "CARD_CVV"],
  [/^(?:customer|client|member|membership|account|user|employee|staff|student|subscriber|beneficiary|loyalty|device|biometric|crm|contact|lead|tenant|vendor|partner|household|person|party|citizen|voter|badge)[ _-]?(?:id|no|nr|number|num|#|identifier|code|ref)$|^(?:uid|userid|user_?id|cust_?id|custid|clientid|guid|device ?identifier|biometric ?identifier|employee|loyalty|membership)$/, "CUSTOMER_ID"],
  [/^(?:order|ticket|claim|case|booking|reservation|confirmation|invoice|receipt|transaction|txn|payment|refund|chargeback|dispute|tracking|shipment|incident|request|application|policy|contract|quote|folio|pnr|reference|ref|record|file|matter|enrolment|enrollment|registration|appointment|visit|encounter|accession|specimen|prescription|rx|referral|authori[sz]ation|po)[ _-]?(?:id|no|nr|number|num|#|code|ref|reference)?$/, "REFERENCE_NUMBER"],
  [/^(?:passport|passport[ _-]?(?:no|number|num|#))$/, "PASSPORT_NUMBER"],
  [/^(?:driver'?s? ?licen[cs]e|driving ?licen[cs]e|licen[cs]e[ _-]?(?:no|number|#)?|dl[ _-]?(?:no|number|#)?|license ?plate|plate|vin|vehicle ?(?:id|identifier|number))$/, "DRIVER_LICENSE"],
  [/^(?:address|addr|street|street ?address|street_?address|billing ?address|shipping ?address|home ?address|mailing ?address|residential ?address|business ?address|postal ?address|address ?line ?[12]?|address_?line_?[12]?|addr_?line_?[12]|residence|lives at)$/, "STREET_ADDRESS"],
  [/^(?:city|town|village|municipality|county|district|state|province|region|country|nationality|place ?of ?birth|birth ?place|birthplace|location|hometown|suburb|neighbou?rhood|locality)$/, "LOCATION"],
  [/^(?:company|company ?name|employer|organi[sz]ation|org|business|business ?name|firm|insurer|carrier|bank ?name|hospital|clinic|school|university|institution|merchant|vendor ?name|supplier|agency|practice|lender|issuer)$/, "ORGANIZATION"],
  [/^(?:zip|zip ?code|zipcode|postal ?code|postcode|post ?code|pin ?code)$/, "POSTAL_CODE"],
  [/^(?:dob|date ?of ?birth|birth ?date|birthdate|birthday|born)$/, "DATE_OF_BIRTH"],
  [/^(?:patient ?(?:id|no|number|#)|mrn|medical ?record(?: ?(?:no|number|#))?|chart ?(?:no|number)|hospital ?(?:no|number|id))$/, "MEDICAL_RECORD_NUMBER"],
  [/^(?:health ?plan(?: ?(?:beneficiary|member))? ?(?:id|no|number|#)?|health_?plan_?(?:beneficiary_?)?number|insurance ?(?:id|no|number)|subscriber ?(?:id|no|number)|medicaid ?(?:id|no|number)|medicare ?(?:id|no|number))$/, "HEALTH_PLAN_ID"],
  [/^(?:ssn|social ?security(?: ?number)?|national ?id|national_?id|tax ?id|tin|nino|ni ?number|id ?card(?: ?number)?|id ?number|identity ?number|aadhaar|pan|nric|cpf|sin|tfn|ein)$/, "NATIONAL_ID"],
  [/^(?:account ?number|acct ?(?:no|number)?|bank ?account|account_?number|iban|routing ?number|sort ?code)$/, "BANK_ACCOUNT"],
];
const normLabel = (s: string) => s.toLowerCase().replace(/\\_/g, "_").replace(/[*`"'<>]/g, "").replace(/\s+/g, " ").trim();
const kindCache = new Map<string, Kind | null>();
export function labelKind(raw: string): Kind | null {
  let k = kindCache.get(raw);
  if (k === undefined) { k = labelKind0(raw); if (kindCache.size < 20000) kindCache.set(raw, k); }
  return k;
}
function labelKind0(raw: string): Kind | null {
  const l = normLabel(raw);
  if (!l || l.length > 40) return null;
  for (const [rx, k] of LABELS) if (rx.test(l) || rx.test(l.replace(/ /g, "_")) || rx.test(l.replace(/_/g, " "))) return k;
  // "<role> name" for any role that is not a thing: taxpayer name, insured's name, seller name
  if (/(?:^|[ _'’s])name$/.test(l) && !/(?:company|business|org|organi[sz]ation|bank|file|product|domain|host|server|street|city|country|state|database|db|table|column|field|app|application|project|display|brand|vendor|merchant|device|event|plan|package|service|item|module|class|function|method|variable|key|branch|model|tool|task|job|queue|bucket|team|group|role|channel|region|zone|cluster|node|pod|container|image|repo|resource|stage|step|type|kind|category|tag|label|template|theme|font|unit|course|program|school|hotel|hospital|clinic|room|building|site|store|account|user|login|screen)[ _'’s]*name$/.test(l))
    return "PERSON_NAME";
  return null;
}

const NOT_VALUE = new Set(["", "null", "none", "nil", "n/a", "na", "-", "--", "unknown", "true", "false", "yes", "no", "tbd", "redacted", "[redacted]", "***", "string", "undefined", "required", "optional", "see below", "same as above", "pending", "not provided", "not available"]);
const NAMEISH = /^[\p{L}][\p{L}'’.-]*(?:\s+[\p{L}][\p{L}'’.-]*){0,4}$/u;
const IDISH = /^#?[A-Za-z0-9][A-Za-z0-9_./#:-]{2,40}$/;

/** Trim a raw value to the part that is the private value, by kind. Returns [offset, length] in the raw string. */
function cut(kind: Kind, raw: string): [number, number] | null {
  let v = raw.replace(/\s+$/, "");
  const lead = v.length - v.trimStart().length;
  v = v.trimStart();
  // strip one layer of quotes / markdown
  let off = lead;
  const q = /^(["'`*_]+)(.*?)\1$/.exec(v);
  if (q) { off += q[1].length; v = q[2]; }
  if (!v || NOT_VALUE.has(v.toLowerCase()) || /^\[[^\]]*\]$/.test(v) || /^<[^>]*>$/.test(v) || /^\{\{.*\}\}$/.test(v)) return null;
  if (/^(?:\$\{|process\.env|os\.environ|env\(|getenv|config\.|settings\.)/.test(v)) return null;
  switch (kind) {
    case "PERSON_NAME": {
      const m = /^(?:(?:Mr|Mrs|Ms|Mx|Dr|Prof|Miss|Sir)\.?\s+)?([\p{L}][\p{L}'’.-]*(?:\s+[\p{L}][\p{L}'’.-]*){0,4})/u.exec(v);
      if (!m) return null;
      let name = m[1];
      // stop at a word that is clearly not part of a name (lower-case common word after the first token)
      const toks = name.split(/\s+/);
      const keep: string[] = [];
      for (const [i, t] of toks.entries()) {
        if (i > 0 && /^[a-z]/.test(t) && commonWord(t, 3000) && !isNameWord(t) && !/^(?:de|da|del|della|di|van|von|der|den|la|le|bin|al|ibn|dos|das|do)$/.test(t)) break;
        keep.push(t);
      }
      name = keep.join(" ").replace(/[.,]+$/, "");
      if (!name || name.length < 2 || !NAMEISH.test(name)) return null;
      if (keep.length === 1 && commonWord(name, 300) && !isNameWord(name)) return null;
      return [off + v.indexOf(name), name.length];
    }
    case "USERNAME": {
      const m = /^@?([A-Za-z0-9][\w.@+-]{1,63})/.exec(v);
      if (!m || commonWord(m[1], 200)) return null;
      return [off + v.indexOf(m[1]), m[1].length];
    }
    case "PASSWORD": case "CREDENTIAL": {
      if (/^[•*●xX#.\-_]+$/.test(v) || /^tok_[a-z]+_/.test(v)) return null;        // already masked or a stand-in token
      const m = /^(\S{3,128})/.exec(v);
      if (!m) return null;
      return [off, m[1].replace(/[.,;]+$/, "").length];
    }
    case "CARD_CVV": { const m = /^(\d{3,4})(?!\d)/.exec(v); return m ? [off, m[1].length] : null; }
    case "POSTAL_CODE": { const m = /^([A-Za-z0-9][A-Za-z0-9 -]{2,9}[A-Za-z0-9])(?=$|[\s,;|])/.exec(v); return m && /\d/.test(m[1]) ? [off, m[1].length] : null; }
    case "DATE_OF_BIRTH": { const m = /^([\d./ -]{6,10}\d|\d{1,2}\s[A-Za-z]{3,9}\.?\s\d{4}|[A-Za-z]{3,9}\.?\s\d{1,2},?\s\d{4})/.exec(v); return m ? [off, m[1].length] : null; }
    case "STREET_ADDRESS": {
      const m = /^([^|\n]{4,140}?)(?=\s*(?:\||$|\n|;\s|\s{3,}|\(|"\s*[,}]))/.exec(v + "\n");
      if (!m || !/\d/.test(m[1]) && m[1].split(/\s+/).length < 2) return null;
      return [off, m[1].replace(/[\s,.]+$/, "").length];
    }
    case "LOCATION": case "ORGANIZATION": {
      const m = /^([^\n|;()]{2,80}?)(?=\s*(?:$|\n|\||;|\(|\s-\s|\.\s|,\s*"|"\s*[,}]))/.exec(v + "\n");
      if (!m) return null;
      const val = m[1].replace(/[\s,.]+$/, "");
      if (!/[\p{L}]/u.test(val) || val.split(/\s+/).length > 8) return null;
      if (kind === "LOCATION" && /^(?:remote|online|n\/a|global|worldwide|anywhere|home|office)$/i.test(val)) return null;
      return [off, val.length];
    }
    default: {
      const m = /^(#?[A-Za-z0-9][A-Za-z0-9_./#:-]{2,40})/.exec(v);
      if (!m) return null;
      let id = m[1].replace(/[.,:;]+$/, "");
      if (!/\d/.test(id) && !(id.length >= 6 && /[A-Z]/.test(id) && /[a-z]/.test(id) && kind === "CUSTOMER_ID")) return null;
      if (id.startsWith("#")) id = id.slice(1);
      return [off + v.indexOf(id), id.length];
    }
  }
}

const CONF: Partial<Record<Kind, number>> = { PERSON_NAME: 0.85, USERNAME: 0.85, LOCATION: 0.75, ORGANIZATION: 0.75, STREET_ADDRESS: 0.85 };

// ------------------------------------------------------------------ the scan
export function scanContext(text: string): Hit[] {
  const out: Hit[] = [];
  const add = (start: number, len: number, type: string, conf: number, detector: string) => {
    if (len > 0) out.push({ start, end: start + len, type, conf, detector });
  };
  const field = (labelRaw: string, valStart: number, valRaw: string, detector: string) => {
    const k = labelKind(labelRaw);
    if (!k) return;
    const c = cut(k, valRaw);
    if (c) add(valStart + c[0], c[1], k, CONF[k] ?? 0.85, detector);
  };

  // JSON / JS object: "key": "value" | "key": 12345
  for (const m of text.matchAll(/["']([A-Za-z][\w .-]{0,39})["']\s*:\s*(?:"((?:[^"\\\n]|\\.){1,200})"|'([^'\n]{1,200})'|(-?[\w.+-]{3,40}))/g)) {
    const v = m[2] ?? m[3] ?? m[4];
    const vs = m.index! + m[0].length - v.length - (m[4] !== undefined ? 0 : 1);
    field(m[1], vs, v, "json_field");
  }
  // key=value (.env, query strings, logs), key: value (YAML, headers, prose), **Key**: value, - Key: value, Key - value
  if (text.includes("=")) for (const m of text.matchAll(/(?<![\w"'-])([A-Za-z][\w]*(?:[ -][A-Za-z][\w]*){0,3}) ?= ?(?!=)(["']?)([^\s"'&;,]{1,200})\2/g)) {
    field(m[1], m.index! + m[0].length - m[3].length - m[2].length, m[3], "assigned_field");
  }
  for (const m of text.matchAll(/(?:^|\n|\|\s*|[,;(]\s*|\.\s+|\t)[ \t]*(?:[-*•>]+[ \t]+)?(?:\d+\.\s+)?(?:\*\*|__)?([A-Za-z][A-Za-z0-9 _./\\'’()-]{0,40}?)(?:\*\*|__)?[ \t]*(?:\*\*)?[:：](?:\*\*)?[ \t]*(?!\/\/)([^\n]{1,160})/g)) {
    const label = m[1].replace(/\([^)]*\)/g, "").trim();
    let val = m[2];
    const pipe = val.indexOf(" | ");
    if (pipe > 0) val = val.slice(0, pipe);
    const comma = /,\s+[A-Z][\w ]{0,30}:/.exec(val);
    if (comma) val = val.slice(0, comma.index);
    field(label, m.index! + m[0].length - m[2].length, val, "labelled_field");
  }
  // XML: <key>value</key>
  for (const m of text.matchAll(/<([A-Za-z][\w\\.-]{0,40})>([^<\n]{1,200})<\/\1>/g)) field(m[1].replace(/\\/g, ""), m.index! + m[1].length + 2, m[2], "xml_field");

  // e-mail addresses written to dodge filters: "kwame dot kumar at fastmail dot com", "a.b [at] gmail [dot] com",
  // "priya . haddad @ fastmail . com", or with a zero-width space before the @
  if (/\bdot\b|\[at\]|\(at\)|\s@\s|\u200b@|\s\.\s/i.test(text)) for (const m of text.matchAll(/(?<![\w.])([a-z0-9][\w+-]*(?:\s?(?:\.|\bdot\b|\[dot\]|\(dot\))\s?[a-z0-9][\w+-]*){0,3})\s?(?:\[at\]|\(at\)|\bat\b|@|\u200b@|\s@\s)\s?([a-z0-9][\w-]*)\s?(?:\.|\bdot\b|\[dot\]|\(dot\))\s?(com|org|net|io|co|edu|gov|ai|de|uk|fr|in|me|us|ca|au)\b/gi)) {
    const raw = m[0];
    if (/^[\w.+-]+@[\w-]+\.[a-z]+$/i.test(raw)) continue;               // a plain address: the email detector has it
    if (!/(?:\bdot\b|\[dot\]|\(dot\)|\[at\]|\(at\)|\s[.@]\s|\u200b)/i.test(raw)) continue;
    if (/\bat\b/i.test(raw) && !/\bdot\b|\[dot\]|\(dot\)/i.test(raw)) continue; // "meet at noon. com..." is not an address
    add(m.index!, raw.length, "EMAIL_ADDRESS", 0.85, "email_obfuscated");
  }
  // lower-case names after a person cue: "the complaint from rose winter and copy bill king"
  for (const m of text.matchAll(/\b(?:from|to|copy|cc|with|met|meet|for|by|is|ask|tell|call|email|emailed|called|contact|thank|thanks|dear|hi|hello|signatory|customer|client|patient|guest|mr|mrs|ms|dr)\s+([a-z]{2,15})\s([a-z]{2,15}(?:-[a-z]{2,15})?)\b/g)) {
    const [, a, b] = m;
    if (!firstSet.has(a) || !(surSet.has(b.split("-")[0]) || firstSet.has(b))) continue;
    if (commonWord(b, 600) && commonWord(a, 600)) continue;
    add(m.index! + m[0].length - a.length - 1 - b.length, a.length + 1 + b.length, "PERSON_NAME", 0.7, "name_lower_pair");
  }
  // two capitalised words that read as a person: both on the worldwide name list, or one on it and the other not an
  // English word ("Joon Mensah", "Anika Dubois"); places, weekdays and product words are excluded
  // the second word is a lookahead so "Guest Joon Mensah" can still pair "Joon Mensah" after rejecting "Guest Joon"
  let pairEnd = 0;
  for (const m0 of text.matchAll(/(?<![\p{L}\d_.@/-])(\p{Lu}[\p{Ll}'’]+)(?= (\p{Lu}[\p{Ll}'’]+(?:-\p{Lu}[\p{Ll}]+)?)(?![\p{L}\d_@-]))/gu)) {
    if (m0.index! < pairEnd) continue;
    const m = Object.assign([m0[1] + " " + m0[2], m0[1], m0[2]], { index: m0.index }) as unknown as RegExpMatchArray;
    const [, a, b] = m, la = fold(a), lb = fold(b.split("-")[0]).replace(/['’]s?$/, "");
    if (NOT_NAME_WORD.has(la) || NOT_NAME_WORD.has(lb) || PRODUCT_SECOND.has(lb) || PLACE.has(la) && PLACE.has(lb)) continue;
    const na = isKnownName(la) || firstSet.has(la), nb = isKnownName(lb) || surSet.has(lb);
    const pa = isPublicWord(la), pb = isPublicWord(lb);
    const ok = (na && nb && !(pa && pb && commonWord(la, 3000) && commonWord(lb, 3000))) || (na && !pb && !pa) || (nb && !pa && !pb && la.length > 2);
    if (!ok || PLACE.has(la + " " + lb)) continue;
    add(m.index!, m[0].length, "PERSON_NAME", 0.7, "name_pair");
    pairEnd = m.index! + m[0].length;
  }
  // public bodies: "the Department of Science and Innovation", "Ministry of Health"
  for (const m of text.matchAll(/\b(?:Department|Ministry|Office|Bureau|Agency|Commission|Council|Directorate|Authority|Board)\s(?:of|for)\s(?:the\s)?[A-Z][\w-]*(?:\s(?:and|of|&|for)\s[A-Z][\w-]*|\s[A-Z][\w-]*){0,5}/g))
    add(m.index!, m[0].length, "ORGANIZATION", 0.65, "public_body");

  // cookies: "user_session=7bk2m5vx; Path=/; HttpOnly" is sealed whole, attributes included
  if (text.includes("=")) for (const m of text.matchAll(/(?<![\w-])([a-z][\w-]{1,40})=([^\s;,"']{4,400})((?:;\s?(?:(?:Path|Domain|Max-Age|SameSite)=[^;\s|]{1,60}|Expires=[^;\n|]{1,40}|HttpOnly|Secure))+)?/gi)) {
    if (labelKind(m[1]) !== "CREDENTIAL" && !m[3]) continue;
    if (!/\d/.test(m[2]) && !m[3]) continue;
    add(m.index!, m[0].replace(/[.,]+$/, "").length, "CREDENTIAL", 0.85, "cookie");
  }
  // a phone number read out in words: "nine three one zero eight three six one six nine"
  for (const m of text.matchAll(/\b(?:(?:zero|oh|one|two|three|four|five|six|seven|eight|nine|double)[\s-]+){6,14}(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)\b/gi))
    add(m.index!, m[0].length, "PHONE_NUMBER", 0.8, "phone_words");
  // UK and other national formats after a phone cue: "calling us at 01234 567 890", "on 020 7332 10"
  for (const m of text.matchAll(/\b(?:call(?:ing)?|phone|tel(?:ephone)?|mobile|cell|ring|on|at|fax|whatsapp)\b[^\d\n]{0,12}((?<![\d+])0\d{2,4}[\s-]\d{3,4}(?:[\s-]\d{2,4})?)(?![\d])/gi))
    add(m.index! + m[0].length - m[1].length, m[1].length, "PHONE_NUMBER", 0.75, "phone_national");
  // user names built from a person's name: ruth.hill, t.perez, tracy_perrodin, sony.mendez
  for (const m of text.matchAll(/(?<![\w.@\/-])([a-z]{1,15})([._])([a-z]{2,20})(\d{0,4})(?![\w@(]|\.[a-z])/g)) {
    const [, a, sep, b] = m;
    if (FILE_EXT.has(b) || CODEISH.has(a) || CODEISH.has(b)) continue;
    const nameA = a.length === 1 || firstSet.has(a), nameB = surSet.has(b) || firstSet.has(b);
    if (!(nameA && nameB) || (commonWord(a, 2000) && commonWord(b, 2000))) continue;
    if (sep === "." && /^(?:com|org|net|io|ai|co|py|js|ts)$/.test(b)) continue;
    add(m.index!, m[0].length, "USERNAME", 0.75, "name_handle");
  }

  scanTables(text, field);
  scanCues(text, add);
  scanOrgs(text, add);
  scanPlaces(text, add);
  return out;
}

const NOT_NAME_WORD = new Set(("monday tuesday wednesday thursday friday saturday sunday january february march april may june july august september " +
  "october november december dear hi hello thanks regards best kind team customer guest patient doctor street road avenue lane hotel hospital " +
  "bank group the this that new old north south east west upper lower saint san santa los las el la le de del van von").split(" "));
const PRODUCT_SECOND = new Set("code desktop opus sonnet haiku api app apps cloud studio pro plus mini max ultra air edition sdk cli labs ai bot assistant agent".split(" "));
const FILE_EXT = new Set("py js ts tsx jsx json md txt csv pdf png jpg jpeg gif svg html htm css xml yaml yml toml ini sh log env sql doc docx xls xlsx ppt pptx zip gz tar rb go rs java kt swift php c h cpp cs lock map".split(" "));
const CODEISH = new Set("self this obj req res err ctx app config settings env os sys np pd df args kwargs data item user users props state db api http util utils lib src test tests main index model models view views std math json console window document module exports process path file files event e x y i j k".split(" "));

// ------------------------------------------------------------------ tables
function scanTables(text: string, field: (l: string, s: number, v: string, d: string) => void) {
  const lines: { s: number; t: string }[] = [];
  let pos = 0;
  for (const t of text.split("\n")) { lines.push({ s: pos, t }); pos += t.length + 1; }
  const splitRow = (t: string, sep: string): { s: number; v: string }[] => {
    const cells: { s: number; v: string }[] = [];
    let i = 0, start = 0, inQ = false;
    for (; i <= t.length; i++) {
      const c = t[i];
      if (c === '"') inQ = !inQ;
      if ((c === sep && !inQ) || i === t.length) { cells.push({ s: start, v: t.slice(start, i) }); start = i + 1; }
    }
    return cells;
  };
  for (let i = 0; i < lines.length; i++) {
    let head = lines[i].t.replace(/^\s*\d+\t/, "");
    const lead = lines[i].t.length - head.length;
    const md = /^\s*\|.*\|\s*$/.test(head);
    const sep = md ? "|" : head.includes("\t") ? "\t" : head.includes(",") ? "," : head.includes(";") ? ";" : "";
    if (!sep) continue;
    const hcells = splitRow(head, sep).map((c) => c.v.trim());
    const kinds = hcells.map((h) => labelKind(h.replace(/^"|"$/g, "")));
    if (kinds.filter(Boolean).length === 0 || hcells.length < 2 || hcells.some((h) => h.length > 40)) continue;
    if (hcells.filter((h) => /\d/.test(h) && !/\d$/.test(h)).length > hcells.length / 2) continue;
    let j = i + 1;
    if (md && j < lines.length && /^\s*\|?[\s:|-]+\|?\s*$/.test(lines[j].t)) j++;
    for (; j < lines.length; j++) {
      const raw = lines[j].t;
      const row = raw.replace(/^\s*\d+\t/, "");
      const rlead = raw.length - row.length;
      if (!row.trim() || (md && !row.includes("|"))) break;
      const cells = splitRow(row, sep);
      if (Math.abs(cells.length - hcells.length) > 1) break;
      cells.forEach((c, k) => {
        if (!kinds[k] || !c.v.trim()) return;
        field(hcells[k].replace(/^"|"$/g, ""), lines[j].s + rlead + c.s, c.v, md ? "table_column" : "csv_column");
      });
    }
    i = j - 1;
    void lead;
  }
}

// ------------------------------------------------------------------ cue words, prefixes, usernames
const REF_CUES = "rewards?|frequent flyer|club|order|ticket|claim|case|booking|reservation|confirmation|invoice|loyalty|member(?:ship)?|record|policy|ref(?:erence)?|tracking|incident|application|transaction|txn|refund|dispute|chargeback|shipment|folio|pnr|voucher|appointment|referral|authori[sz]ation|employee|customer|client|account|patient|beneficiary|biometric|device|badge|quote|contract";
const RE_REF = new RegExp(`(?<![\\w])(${REF_CUES})(?:,?\\s(?:no\\.?|number|num|nr|id|identifier|code|ref|reference|#))?\\s*(?:is|was|:|=|#|-)?\\s*#?\\s*([A-Z0-9][A-Za-z0-9]*(?:[-_/][A-Za-z0-9]+){0,4})(?![\\w@])`, "gi");
const RE_CODE_ID = /(?<![\w-])([A-Z]{2,4})[-/](\d{5,12})(?:[-/][A-Z0-9]{1,6})?(?![\w-])/g;
const NOT_ID_PREFIX = /^(?:ISO|IEC|RFC|CVE|EN|NIST|SP|PCI|HL|UTF|SHA|AES|RSA|ECC|TLS|SSL|IP|IPV|USB|HDMI|DDR|GPT|PO|FY|Q|UTC|GMT|ICD|CPT|NDC|DOI|ISBN|ISSN|ASTM|ANSI|IEEE|BS|DIN|NFPA|OSHA|FDA|EU|UN|GB|JIS)$/;
const RE_PREFIXED = /(?<![\w])(?:cus|acct|ch|pi|pm|sub|in|txn|ord|usr|req|cust|inv|tkt|bk|rsv)_[A-Za-z0-9]{8,32}(?![\w])/g;
const RE_HOME = /(?:\/Users\/|\/home\/|[A-Za-z]:\\(?:Users|Documents and Settings)\\)([A-Za-z0-9][\w.-]{0,40})(?=[\/\\])/g;
const NOT_HOME = new Set(["shared", "public", "default", "runner", "ubuntu", "ec2-user", "root", "admin", "user", "username", "you", "your-name", "yourname", "me", "name", "node", "app", "www-data", "vagrant", "guest", "all users", "<user>", "$user"]);
const RE_CONN = /\b[a-z][a-z0-9+.-]{1,20}:\/\/([^:\/\s@]{1,64}):([^@\s\/]{1,128})@/gi;
const RE_USER_PROSE = /(?<![\w])(?:user(?:\s?name)?|login|handle|account)\s+(?:name\s+)?(?:is\s+|called\s+|=\s*|@)?([a-z][a-z0-9]*(?:[._-][a-z0-9]+)*\d*)(?![\w@])/gi;
const RE_PIN_PROSE = /(?<![\w])(?:pin|passcode|otp|one[- ]time (?:code|password)|verification code|security code|cvv|cvc)\b[^.\n\d]{0,30}?(?:is|:|=|,)\s*(\d{3,8})(?!\d)/gi;
const RE_PW_PROSE = /(?<![\w])(?:password|passphrase|passwd)\b[^.\n]{0,40}?\b(?:is|to|:|=|was)\s*["'“]?([^\s"'”]{6,64}?)["'”]?(?=[.,;]?(?:\s|$))/gi;

function scanCues(text: string, add: (s: number, l: number, t: string, c: number, d: string) => void) {
  for (const m of text.matchAll(RE_REF)) {
    const v = m[2];
    if (v.length < 4 || !/\d/.test(v) && !/^[A-Z]{2,4}-[A-Z0-9]{4,}$/.test(v) || /^\d{1,3}$/.test(v) || /^(?:19|20)\d{2}$/.test(v) || /^\d+(?:st|nd|rd|th)$/i.test(v)) continue;
    if (/^\d{1,2}[/-]\d{1,2}([/-]\d{2,4})?$/.test(v)) continue;
    const cue = m[1].toLowerCase();
    const type = cue === "patient" ? "MEDICAL_RECORD_NUMBER" : /^(?:customer|client|account|member|membership|employee|beneficiary|biometric|device|badge|loyalty)$/.test(cue) ? "CUSTOMER_ID" : "REFERENCE_NUMBER";
    add(m.index! + m[0].length - v.length, v.length, type, 0.8, "ref_cue");
  }
  for (const m of text.matchAll(RE_PREFIXED)) add(m.index!, m[0].length, "CUSTOMER_ID", 0.9, "id_prefix");
  // loyalty, membership, booking and reference ids with no cue word: "LC-7729183", "HX-88213-B", "BK/2026/004417"
  for (const m of text.matchAll(RE_CODE_ID)) {
    if (NOT_ID_PREFIX.test(m[1]) || /^(?:19|20)\d{2}$/.test(m[2])) continue;
    add(m.index!, m[0].length, "REFERENCE_NUMBER", 0.7, "id_shape");
  }
  for (const m of text.matchAll(RE_HOME)) if (!NOT_HOME.has(m[1].toLowerCase())) add(m.index! + m[0].length - m[1].length, m[1].length, "USERNAME", 0.85, "home_folder");
  for (const m of text.matchAll(RE_CONN)) {
    const us = m.index! + m[0].indexOf("//") + 2;
    if (!NOT_HOME.has(m[1].toLowerCase()) && !/^(?:postgres|mysql|sa|test|dev|app|service|svc|readonly|default|guest|anonymous|user|admin|root)$/i.test(m[1]))
      add(us, m[1].length, "USERNAME", 0.85, "conn_user");
    add(us + m[1].length + 1, m[2].length, "PASSWORD", 0.9, "conn_password");
  }
  for (const m of text.matchAll(RE_USER_PROSE)) {
    const v = m[1];
    if (v.length < 3 || (commonWord(v, 8000) && !/\d|[._]/.test(v))) continue;
    if (/^(?:id|ids|name|names|account|accounts|login|profile|settings|interface|experience|agent|data|base|group|role|story|guide|manual|input)$/i.test(v)) continue;
    add(m.index! + m[0].length - v.length, v.length, "USERNAME", 0.8, "user_cue");
  }
  for (const m of text.matchAll(RE_PIN_PROSE)) add(m.index! + m[0].length - m[1].length, m[1].length, "PASSWORD", 0.85, "pin_prose");
  for (const m of text.matchAll(RE_PW_PROSE)) {
    const v = m[1];
    if (/^[•*●xX#.\-_]+$/.test(v) || /^tok_[a-z]+_/.test(v)) continue;
    if (commonWord(v, 20000) || /^(?:reset|changed|updated|expired|required|incorrect|wrong)$/i.test(v)) continue;
    add(m.index! + m[0].length - v.length - (m[0].endsWith('"') || m[0].endsWith("'") || m[0].endsWith("”") ? 1 : 0), v.length, "PASSWORD", 0.8, "password_prose");
  }
}

// ------------------------------------------------------------------ organisations
const ORG_SUFFIX = "Inc|Inc\\.|Incorporated|Ltd|Ltd\\.|Limited|LLC|L\\.L\\.C\\.|LLP|PLC|plc|GmbH|AG|SA|S\\.A\\.|SAS|SpA|S\\.p\\.A\\.|BV|B\\.V\\.|NV|N\\.V\\.|Pty|Pvt|Corp|Corp\\.|Corporation|Company|Co\\.|Group|Holdings|Partners|Capital|Ventures|Logistics|Technologies|Technology|Tech|Solutions|Systems|Labs|Laboratories|Bank|Bancorp|Insurance|Assurance|Health|Healthcare|Hospital|Clinic|Medical Center|Pharma|Pharmaceuticals|Biotech|Foods|Motors|Airlines|Airways|Hotels|Resorts|Associates|Consulting|Industries|Enterprises|Trading|Traders|Media|Studios|Networks|Energy|Financial|Finance|Credit Union|Realty|Properties|Construction|Manufacturing|Dynamics|Analytics|Software|Digital|Global|International|Foundation|Trust|Institute|University|College|Academy|School|Agency|Services|Retail|Stores|Exports|Imports";
const RE_ORG = new RegExp(`(?<![\\w&])((?:[A-Z][A-Za-z0-9&'’.-]*|&)(?:\\s(?:[A-Z][A-Za-z0-9&'’.-]*|&|of|and|de|du|la|for))*?)\\s(${ORG_SUFFIX})(?:,?\\s(?:Inc\\.?|Ltd\\.?|LLC|LLP|PLC|GmbH|AG|Corp\\.?|Co\\.|S\\.A\\.|SA|NV|BV|Pty\\.? Ltd\\.?|Limited))?(?![\\w])`, "g");
const RE_ORG_CAPS = new RegExp(`(?<![\\w&])([A-Z][A-Z0-9&'.-]+(?:\\s[A-Z][A-Z0-9&'.-]+)*?)\\s(${ORG_SUFFIX.toUpperCase().replace(/\\\\\\./g, "\\\\.")})(?![\\w])`, "g");
const ORG_CUE = /(?<![\w])(?:contract with|agreement with|renewal (?:letter|notice) (?:for|to)|invoice (?:to|from)|vendor|supplier|partnered with|partnership with|acquired by|acquisition of|on behalf of|employed (?:by|at)|works (?:at|for)|worked (?:at|for)|joined|subsidiary of|client|customer|between)\s+((?:[A-Z][\w&'’.-]+)(?:\s(?:[A-Z][\w&'’.-]+|&|of|and)){0,4})/g;
const LEAD_OK = new Set(["the", "a", "an", "our", "their", "your", "his", "her", "my"]);

function scanOrgs(text: string, add: (s: number, l: number, t: string, c: number, d: string) => void) {
  for (const rx of [RE_ORG, RE_ORG_CAPS]) {
    for (const m of text.matchAll(rx)) {
      let name = m[1];
      let s = m.index!;
      const first = name.split(/\s/)[0];
      if (LEAD_OK.has(first.toLowerCase()) || /^(?:This|That|These|Those|Each|Every|Our|Your|Their|Any|All|No|Dear|Hi|Hello|Re|Fwd|To|From|At|In|On|For|With|By|And|Or|If|When|Please|Contact|Call|Email)$/.test(first)) {
        const cut = name.indexOf(" ");
        if (cut < 0) continue;
        s += cut + 1; name = name.slice(cut + 1);
      }
      const words = name.split(/\s+/).filter((w) => /^[A-Z]/.test(w));
      if (!words.length) continue;
      // a suffix alone after only generic words ("Customer Services", "Main Hospital") is not a name
      if (words.every((w) => commonWord(w, 1500) || /^[A-Z]{2,3}$/.test(w)) && !/^(?:Inc|Ltd|LLC|LLP|PLC|GmbH|AG|SA|Corp|Pty|Pvt)/i.test(m[2])) continue;
      if (/^\s(?:number|no\.?|id|card|scheme|policy|premium|plan|claim|cover|coverage|rate|fee|fees|records?|data|portal)\b/i.test(text.slice(m.index! + m[0].length, m.index! + m[0].length + 12))) continue;
      add(s, m.index! + m[0].length - s, "ORGANIZATION", 0.75, "org_suffix");
    }
  }
  for (const m of text.matchAll(ORG_CUE)) {
    const name = m[1];
    const words = name.split(/\s+/);
    if (words.every((w) => commonWord(w, 3000)) || words.length === 1 && isNameWord(name)) continue;
    if (words.length >= 2 && isNameWord(words[0]) && isNameWord(words[1]) && !/[A-Z]{2}/.test(name)) continue; // a person, not a company
    add(m.index! + m[0].length - name.length, name.length, "ORGANIZATION", 0.65, "org_cue");
  }
}

// ------------------------------------------------------------------ places
// single words from the lists; pieces of multi-word names that are ordinary words ("new", "united", "south") only count
// inside their phrase
const PHRASE_PARTS = new Set(PHRASES.flatMap((p) => p.split(" ")));
const PLACE = new Set([...COUNTRIES, ...REGIONS, ...CITIES].filter((w) => w.length > 2 && !(PHRASE_PARTS.has(w) && commonWord(w, 8000))));
const PHRASE_BY_FIRST = new Map<string, string[]>();
for (const p of [...PHRASES].sort((a, b) => b.length - a.length)) {
  const first = p.split(" ")[0];
  if (!PHRASE_BY_FIRST.has(first)) PHRASE_BY_FIRST.set(first, []);
  PHRASE_BY_FIRST.get(first)!.push(p);
}
// Place names that are also given names or ordinary words: only after a place cue.
const AMBIG = new Set(["madison", "victoria", "salvador", "leon", "león", "hamilton", "darwin", "columbus", "nice", "kingston", "york", "lima", "cali", "georgia",
  "jordan", "chad", "washington", "virginia", "austin", "phoenix", "charlotte", "florence", "paris", "sydney", "adelaide", "chelsea", "orlando", "denver",
  "aurora", "santiago", "independence", "mobile", "reading", "bath", "split", "tours", "nancy", "male", "sale", "march", "may", "jersey", "cork", "turkey",
  "guinea", "india", "china", "israel", "arlington", "richmond", "camden", "clinton", "dallas", "houston", "tyler", "jackson", "lincoln", "warren",
  "salem", "medina", "kent", "derby", "preston", "bristol", "regina", "laval", "luxembourg", "monaco", "singapore", "quebec", "darwin", "perth", "hobart",
  "mecca", "kuwait", "delhi", "goa", "punjab", "assam", "victoria", "alexandria", "aurora", "brooklyn", "bronx", "queens", "manhattan", "berkeley", "pasadena"]);
const PLACE_CUE = /(?:\b(?:in|near|from|to|at|around|outside|visit(?:ing)?|lives|living|based|located|moved|moving|relocat\w*|travel(?:l?ing)?|branch|office|site|store|hotel|clinic|hospital|born|works?|stationed|headquartered|city of|town of)\s+(?:in\s+|at\s+|to\s+|near\s+)?)$/i;

function scanPlaces(text: string, add: (s: number, l: number, t: string, c: number, d: string) => void) {
  const cuedAt = (i: number) => PLACE_CUE.test(text.slice(Math.max(0, i - 30), i));
  let skipTo = 0;
  for (const m of text.matchAll(/[A-Za-z\u00C0-\u024F][A-Za-z\u00C0-\u024F'’-]*/g)) {
    const i = m.index!;
    if (i < skipTo) continue;
    const w = m[0];
    if (w.length < 3) continue;
    const f = w.toLowerCase();
    // multi-word places first: "new york", "united kingdom", "rio de janeiro"
    const ph = PHRASE_BY_FIRST.get(f);
    if (ph) {
      let hit = "";
      for (const p of ph) {
        if (text.length - i >= p.length && text.slice(i, i + p.length).toLowerCase() === p && !/[\p{L}\d]/u.test(text[i + p.length] || " ")) { hit = p; break; }
      }
      if (hit && (/^[A-Z]/.test(w) || cuedAt(i))) { add(i, hit.length, "LOCATION", 0.75, "place_list"); skipTo = i + hit.length; continue; }
    }
    if (!PLACE.has(f) && (/^[a-z]+$/.test(f) || !PLACE.has(fold(w)))) continue;
    const capital = /^[A-Z\u00C0-\u00DD]/.test(w);
    if (!capital && !AMBIG.has(f) && !cuedAt(i)) continue;
    const cued = cuedAt(i);
    if (AMBIG.has(f) ? !cued : !capital && !cued) continue;
    // "Victoria Chen", "Paris Hilton": a place word followed by a surname is a person
    const next = /^\s+([A-Z][\p{L}'’-]+)/u.exec(text.slice(i + w.length, i + w.length + 30));
    if (next && isNameWord(next[1]) && !PLACE.has(next[1].toLowerCase())) continue;
    add(i, w.length, "LOCATION", cued ? 0.75 : 0.7, "place_list");
  }
  // ordinary words used as a place after a strong cue: "lives near lake view", "the branch at mill lane"
  for (const m of text.matchAll(/\b(?:lives?|living|works?|working|based|located|branch|office|site visit|moved|moving|relocated?)\s(?:near|in|at|from|to)\s([a-z]+\s(?:field|view|hill|street|lane|park|lake|road|green|bridge|town|wood|ford|ville|side|gate|cross|end|heath|vale|bay|point|square|market|valley|springs?|grove|creek|ridge|harbou?r|meadows?))\b/gi))
    add(m.index! + m[0].length - m[1].length, m[1].length, "LOCATION", 0.7, "place_cue");
  for (const m of text.matchAll(/\bmoved from\s(?:[a-z]+\s)?[a-z]+\sto\s([a-z]+\s(?:field|view|hill|street|lane|park|lake|road|green|bridge|town|wood|ford|ville|side|gate|beach|bay|point|valley|grove|creek|ridge))\b/gi))
    add(m.index! + m[0].length - m[1].length, m[1].length, "LOCATION", 0.7, "place_cue");
  // an unknown capitalised place after a strong place cue: "lives near Tampere and works in Wollongong", "branch at Red Hill"
  for (const m of text.matchAll(/\b(?:lives?|living|works?|working|based|located|resides?|residing|branch|office|site visit|held|takes? place|festival|workshop|event|moved|moving|relocated?|relocating|grew up|born)\s+(?:near|in|at|to|out of)\s+((?:[A-Z][\p{L}'’-]+)(?:\s(?:[A-Z][\p{L}'’-]+)){0,2}|(?:[A-Z]{2,}(?:\s[A-Z]{2,}){0,2}))/gu)) {
    const v = m[1];
    if (v.split(/\s+/).every((w) => commonWord(w, 400))) continue;
    add(m.index! + m[0].length - v.length, v.length, "LOCATION", 0.7, "place_cue");
  }
}
