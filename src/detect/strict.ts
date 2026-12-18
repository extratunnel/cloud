// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Strict mode: fail closed on words. Only public English vocabulary leaves in the clear; every other word in prose (a name
// the lists have never seen, a place, a company, a word in another language) is sealed. Ported from the app engine's strict
// mode (app/extratunnel/engine/sealer.py, _decide_words). Costs readability: about one harmless word in seven in English
// business text, most words in other languages. Code lines, identifiers and paths are left to the other detectors.
import type { Hit } from "./patterns.ts";
import { PUBLIC_FC, NAMES } from "./lexicon-data.ts";
import { COMMON } from "./namesdata.ts";

let PUB: Set<string> | null = null, NAMESET: Set<string> | null = null;
const RANK = new Map<string, number>();
function load() {
  if (PUB) return;
  PUB = new Set();
  let prev = "", i = 0;
  const s = PUBLIC_FC;
  while (i < s.length) {
    const k = s.charCodeAt(i) - 48;
    let j = i + 1;
    while (j < s.length && s.charCodeAt(j) >= 97) j++;
    prev = prev.slice(0, k) + s.slice(i + 1, j);
    PUB.add(prev);
    i = j;
  }
  NAMESET = new Set(NAMES.split(" "));
  COMMON.split(" ").forEach((w, n) => RANK.set(w, n));
}
const rank = (w: string) => RANK.get(w) ?? 1e9;
/** Is this lower-case word ordinary public English (spell-check dictionary, not mainly a name)? */
export function isPublicWord(lw: string): boolean { load(); return PUB!.has(lw); }
/** Is this lower-case word a personal name on the worldwide list? */
export function isKnownName(lw: string): boolean { load(); return NAMESET!.has(lw); }

const PUBLIC_PROPER = new Set(`I Monday Tuesday Wednesday Thursday Friday Saturday Sunday Mon Tue Tues Wed Thu Thur Thurs Fri Sat Sun
January February March April May June July August September October November December Jan Feb Mar Apr Jun Jul Aug Sep Sept Oct Nov Dec
Mr Mrs Ms Miss Dr Prof Sir Madam Mx English American European British US USA UK EU GDPR HIPAA PCI DSS CCPA LGPD PIPEDA PDPA KYC AML
ATM IBAN SWIFT ACH SME FY ROI APR CEO CFO COO CTO HR IT AI PDF CSV JSON XML SQL API URL FAQ ID IDs OK TBD ASAP FYI PS NB AM PM UTC GMT
USD EUR GBP INR Ltd Pvt Inc LLP LLC Corp Co Q1 Q2 Q3 Q4 H1 H2 Subject Re Dear Regards Sincerely Thanks Thank Hi Hello Note Attention
Date Ref Reference Branch Manager Director Officer Executive Head Team Department Customer Client Account Loan Payment Reminder Invoice
Receipt Statement Policy Agreement Schedule Clause Section Appendix Party Parties Bank Company Board Committee Government Court Act Rule
Rules Regulation Regulations Terms Conditions Total Amount Balance Due Interest Principal Fee Fees Tax Name Address Phone Email Mobile
Number No Yes Signature Signed SSN DOB EIN NHS VAT TIN BIC CVC CVV IP MAC ZIP VP SVP EVP MD GM PO PR QA UI UX OTP PIN MRN ICD NPI
None True False Null NULL NaN SELECT FROM WHERE AND OR NOT IN IS AS ON JOIN GROUP BY ORDER LIMIT INSERT INTO VALUES UPDATE SET DELETE
CREATE TABLE GET POST PUT PATCH HTTP HTTPS DNS TLS SSL SSH UUID README TODO FIXME INFO DEBUG WARN ERROR OpenAI Anthropic Claude
ExtraTunnel Google Microsoft Apple Amazon AWS Azure GitHub Slack Stripe`.split(/\s+/));
const PUBLIC_HOSTS = /(?:^|\.)(?:google|gmail|github|githubusercontent|gitlab|microsoft|apple|amazon|amazonaws|cloudflare|wikipedia|openai|anthropic|claude|extratunnel|stripe|npmjs|pypi|python|mozilla|w3|ietf|example|youtube|linkedin|twitter|x|facebook|slack|notion|atlassian|stackoverflow|docker|kubernetes|readthedocs|nist|europa|gov|who)\.[a-z.]+$/;
const CAMEL_PUBLIC = new Set(`JavaScript TypeScript GitHub GitLab PowerPoint YouTube LinkedIn PayPal WordPress OpenAI DeepMind PostgreSQL MySQL MongoDB
NoSQL GraphQL OAuth WhatsApp WeChat FedEx SharePoint OneDrive iCloud DevOps SecOps FinOps MacBook AirPods PlayStation QuickBooks HubSpot
FaceTime TikTok DynamoDB BigQuery CloudFlare Cloudflare DataDog Datadog ChatGPT McDonald McKinsey MasterCard Mastercard DocuSign SalesForce
ServiceNow JetBrains IntelliJ NumPy SciPy PyTorch TensorFlow FastAPI NextJS NodeJS ReactJS VueJS AngularJS DigitalOcean GoDaddy BitBucket Bitbucket
SendGrid MailChimp ZoomInfo PagerDuty CircleCI TravisCI SonarQube StackOverflow WebSocket WebSockets JSONPath ExtraTunnel`.split(/\s+/));
const HONORIFIC = new Set(["mr", "mrs", "ms", "miss", "dr", "prof", "sir", "madam", "mx"]);
const ORG_CUE = new Set("Ltd Limited Pvt Private Inc Incorporated LLP LLC Corp Corporation Co Company Bank Industries Enterprises Traders Associates Group Holdings Solutions Technologies Services Foods Finance Capital Ventures Partners Trust Foundation University College School Hospital Hotel Stores".split(" "));
const PARTICLE = new Set("de du da di del della der den van von la le el al bin ibn dos das do y e".split(" "));
const FUNCTION = new Set("of and the for de du la le van von der da di del & at in on".split(" "));

// A line that reads like code: leave it to the code-aware detectors.
const CODEY = /[{};]\s*$|^\s*(?:import|export|from|def|class|function|const|let|var|return|if|for|while|#include|package|public|private|SELECT|INSERT|UPDATE|CREATE)\b|=>|::|\(\)|<\/?[a-z][\w-]*[\s>]|^\s*[\w.-]+\s*[:=]\s*[\[{]|^\s*[$>#] /;

interface W { s: number; e: number; t: string; seal?: "NAME" | "TERM"; cap: boolean; start: boolean }

function sentenceStart(text: string, pos: number) {
  let i = pos - 1;
  while (i >= 0 && (text[i] === " " || text[i] === "\t" || text[i] === '"' || text[i] === "'" || text[i] === "(" || text[i] === "*" || text[i] === "“")) i--;
  if (i < 0) return true;
  const c = text[i];
  return c === "\n" || c === "." || c === "!" || c === "?" || c === ":" || c === "-" || c === "•" || c === ">" || c === "|" || c === "#" || c === "\r" || /\d/.test(c);
}

export function scanStrict(text: string, taken: Hit[]): Hit[] {
  load();
  const pub = PUB!, names = NAMESET!;
  // characters already claimed by a detector (so a word inside an email or URL is not judged again)
  const claimed = new Uint8Array(text.length);
  for (const h of taken) if (h.conf >= 0.6) claimed.fill(1, h.start, Math.min(h.end, text.length));
  const byDetector = claimed.slice();
  for (const m of text.matchAll(/\b(?:https?|ftp|s3|gs|file):\/\/\S+|\b[\w.+-]+@[\w-]+\.[\w.-]+|(?:^|\s)(?:[~.]?\/|[A-Za-z]:\\)\S+|`[^`\n]*`/g)) claimed.fill(1, m.index!, m.index! + m[0].length);

  const words: W[] = [];
  const brands: Hit[] = [];
  let pos = 0;
  for (const line of text.split("\n")) {
    if (!CODEY.test(line)) {
      for (const m of line.matchAll(/[\p{L}][\p{L}\p{M}]*(?:-[\p{L}][\p{L}\p{M}]*)*(?:['’][\p{L}]+)?/gu)) {
        const s = pos + m.index!, e = s + m[0].length;
        if (claimed[s] || claimed[e - 1]) continue;
        const before = text[s - 1] || " ", after = text[e] || " ";
        // pieces of identifiers: snake_case, dotted.names, paths, digits glued on, camelCase
        if (/[\w./\\@$-]/.test(before) && !/[\s"'(\[*-]/.test(before) || /[\w/\\@$]/.test(after) || (after === "." && /\w/.test(text[e + 1] || ""))) continue;
        const t = m[0].replace(/['’].*$/, "");
        if (/[a-z][A-Z]/.test(t)) {
          // a brand-style name in prose ("AstraBioPharma", "NexConnect") is sealed unless it is a known public product
          if (/^[A-Z][a-z]+(?:[A-Z][a-z]+)+$/.test(t) && !CAMEL_PUBLIC.has(t)) brands.push({ start: s, end: s + t.length, type: "ORGANIZATION", conf: 0.62, detector: "strict_brand" });
          continue;
        }
        words.push({ s, e: s + t.length, t, cap: /^\p{Lu}/u.test(t), start: false });
      }
    }
    pos += line.length + 1;
  }

  const adjacent = (a: W, b: W) => { const g = text.slice(a.e, b.s); return g === " " || g === "-" || g === " & " || g === ". "; };
  for (let i = 0; i < words.length; i++) {
    const w = words[i], t = w.t, lw = t.toLowerCase();
    // two-letter words stay readable on their own: their stand-ins would be too short to restore safely
    if (PUBLIC_PROPER.has(t) || t.length <= 2 || PARTICLE.has(lw)) continue;
    if (!/^[\x00-\x7f]*$/.test(t)) { w.seal = w.cap ? "NAME" : "TERM"; continue; }
    const prev = i ? words[i - 1] : null;
    const afterHon = !!(prev && HONORIFIC.has(prev.t.toLowerCase()) && adjacent(prev, w));
    const isPublic = lw.includes("-") ? lw.split("-").every((p) => p.length < 2 || pub.has(p)) : pub.has(lw);
    if (!isPublic) { w.seal = w.cap ? "NAME" : "TERM"; continue; }
    if (afterHon) { w.seal = "NAME"; continue; }
    if (!w.cap || ORG_CUE.has(t)) continue;
    const isName = lw.split("-").some((p) => names.has(p)), common = rank(lw) <= 300;
    if (t === t.toUpperCase() && t.length > 1) { if (isName && !common) w.seal = "NAME"; continue; }
    w.start = sentenceStart(text, w.s);
    if (w.start) {
      const nxt = words[i + 1];
      const nextProper = !!(nxt && adjacent(w, nxt) && /^\p{Lu}/u.test(nxt.t) && !PUBLIC_PROPER.has(nxt.t) && !ORG_CUE.has(nxt.t));
      if (nextProper && ((isName && !common) || rank(lw) > 3000)) w.seal = "NAME";
    } else w.seal = "NAME";       // a capitalised dictionary word mid-sentence: "lives near Reading", "Rose said"
  }
  // a capitalised word touching a sealed name joins it (one hop)
  const before = words.map((w) => w.seal === "NAME");
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w.seal || !w.cap || w.t.length === 1 || PUBLIC_PROPER.has(w.t) || w.start || ORG_CUE.has(w.t) || FUNCTION.has(w.t.toLowerCase())) continue;
    if ((i && before[i - 1] && adjacent(words[i - 1], w)) || (i + 1 < words.length && before[i + 1] && adjacent(w, words[i + 1]))) w.seal = "NAME";
  }
  // identifiers: any token with digits that is not a small number, a year, a time, an amount or a version
  const out0: Hit[] = [];
  const claimedNow = (a: number, b: number) => { for (let k = a; k < b; k++) if (claimed[k]) return true; return false; };
  for (const m of text.matchAll(/(?<![\p{L}\p{N}_])[\p{L}\p{N}](?:[\p{L}\p{N}!#$%&*+=?@^~]|[-_./:](?=[\p{L}\p{N}]))*/gu)) {
    const v = m[0];
    if (!/\p{N}/u.test(v)) {
      if (/^[A-Za-z]{3,}[!#$%^&*+=?~][A-Za-z0-9!#$%^&*+=?~]{3,}$/.test(v) && /[A-Z].*[a-z]|[a-z].*[A-Z]/.test(v) && !claimedNow(m.index!, m.index! + v.length))
        out0.push({ start: m.index!, end: m.index! + v.length, type: "PASSWORD", conf: 0.7, detector: "strict_password_shape" });
      continue;
    }
    if (claimedNow(m.index!, m.index! + v.length)) continue;
    const digits = (v.match(/\p{N}/gu) || []).length;
    if (/^\d{1,3}$/.test(v) || /^(?:19|20)\d{2}$/.test(v) || /^\d{1,2}:\d{2}(?::\d{2})?$/.test(v) || /^v?\d+(?:\.\d+){1,3}$/.test(v) && digits < 6) continue;
    if (/^\d{1,3}(?:[.,]\d{3})*(?:[.,]\d{1,2})?$/.test(v) && /[$€£¥₹]\s*$|^\S*$/.test(text.slice(Math.max(0, m.index! - 2), m.index!)) && digits <= 6 && /[$€£¥₹]/.test(text.slice(Math.max(0, m.index! - 2), m.index!))) continue;
    if (/^\d{4}-\d{2}-\d{2}$|^\d{1,2}[/.-]\d{1,2}[/.-]\d{2,4}$/.test(v)) continue; // dates are handled by the date detector
    if (/^\d+(?:st|nd|rd|th|s|am|pm|k|m|kg|g|mg|ml|cm|mm|km|gb|mb|tb|kb|ms|px|x|h|d|y)$/i.test(v)) continue;
    if (/^[A-Za-z]+\d{1,2}$/.test(v) && digits <= 2 && v.length <= 6) continue; // Q3, H1, A4, mp3
    if (digits < 4 && !/[A-Za-z]/.test(v)) continue;
    if (digits < 2 && v.length < 6) continue;
    out0.push({ start: m.index!, end: m.index! + v.length, type: "PRIVATE_ID", conf: 0.62, detector: "strict_ids" });
  }
  // a web address or host that is not on the public list is sealed whole
  for (const m of text.matchAll(/\b(?:(?:https?|ftp|wss?):\/\/)?((?:[a-z0-9-]+\.)+[a-z]{2,24})(?::\d{2,5})?(?:\/[^\s"'<>)\]|]*)?/gi)) {
    const host = m[1].toLowerCase();
    if (!/[a-z]{2}/.test(host) || /\.(?:py|js|ts|json|md|txt|csv|pdf|png|jpg|html|xml|yaml|yml|sh|log|env|sql|docx?|xlsx?)$/.test(host) && !m[0].includes("://")) continue;
    if (PUBLIC_HOSTS.test(host) || byDetector[m.index!] || byDetector[m.index! + m[0].length - 1]) continue;
    if (!m[0].includes("://") && !/\.(?:com|net|org|io|ai|co|dev|app|internal|local|corp|lan|[a-z]{2})$/.test(host)) continue;
    out0.push({ start: m.index!, end: m.index! + m[0].replace(/[.,;:]+$/, "").length, type: "WEB_ADDRESS", conf: 0.62, detector: "strict_hosts" });
  }
  // merge runs of sealed names into one span so "Shola Kenzi Zimeri" gets one stand-in
  const out: Hit[] = [];
  const idSpan = (a: number) => out0.some((h) => a >= h.start && a < h.end);
  // initials and honorifics inside a sealed name ("Sterre H. Hehl", "Dr. Sarah Johnson") and company-form words after a
  // sealed name ("Luxe Holdings Inc.") are sealed with it
  for (let i = 0; i < words.length; i++) {
    const w = words[i];
    if (w.seal) continue;
    const prev = words[i - 1], next = words[i + 1];
    const nextSealed = next && next.seal === "NAME" && /^\.? $/.test(text.slice(w.e, next.s));
    const prevSealed = prev && prev.seal === "NAME" && /^ $/.test(text.slice(prev.e, w.s));
    if (/^\p{Lu}$/u.test(w.t) && nextSealed && prevSealed) w.seal = "NAME";
    else if (HONORIFIC.has(w.t.toLowerCase()) && nextSealed) w.seal = "NAME";
    else if (ORG_CUE.has(w.t) && prevSealed) w.seal = "NAME";
  }
  for (const w of words) {
    if (idSpan(w.s)) continue;
    if (!w.seal) continue;
    const type = w.seal === "NAME" ? "PERSON_NAME" : "PRIVATE_WORD";
    const last = out[out.length - 1];
    if (last && last.type === type && type === "PERSON_NAME" && /^(?:[ -]|\. | (?:de|du|da|di|del|della|der|den|van|von|la|le|el|al|bin|ibn|dos|das|do|y)(?: (?:la|le|der|den|los|las))? )$/.test(text.slice(last.end, w.s))) { last.end = w.e; continue; }
    out.push({ start: w.s, end: w.e, type, conf: 0.62, detector: "strict_words" });
  }
  return [...out, ...out0, ...brands];
}
