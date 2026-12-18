// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Person names from dictionaries plus context. The desktop engine uses an on-device model; the cloud
// uses word lists (5,600 given names, 22,000 surnames) and cues, so it stays fast and deterministic.
//   1. A title or label: "Dr. Okafor", "Patient: Maria Gonzalez", "Dear Sam", "my name is priya raman".
//   2. Two or three capitalised words where the first is a known given name and the last is a known
//      surname or an uncommon word: "Priya Raman", "John Q. Public".
//   3. A single known given name that is not also a common English word: "Priya called".
import { FIRST, SUR, COMMON, TECH } from "./namesdata.ts";
import type { Hit } from "./patterns.ts";

const firstSet = new Set(FIRST.split(" "));
const surSet = new Set(SUR.split(" "));
const commonRank = new Map<string, number>();
COMMON.split(" ").forEach((w, i) => commonRank.set(w, i));
const techSet = new Set(TECH.split(" "));

const NEVER = new Set(("monday tuesday wednesday thursday friday saturday sunday january february march april may june july august " +
  "september october november december jan feb mar apr jun jul aug sep sept oct nov dec dear hi hello thanks regards sincerely best " +
  "patient name customer client the a an and or of in on at to for from by with mr mrs ms dr prof sir madam miss team inc ltd llc corp " +
  "bank hospital clinic street road avenue lane drive city state county university college school please note subject re fwd attn " +
  "account card number phone email address date birth total amount balance diagnosis discharge admission summary report invoice " +
  "order support service services company group department dept manager director office policy claim member staff user admin " +
  "north south east west new old san santa united kingdom states america india europe london paris berlin delhi mumbai tokyo " +
  "visa mastercard amex paypal google apple amazon microsoft openai anthropic stripe slack github aws azure linkedin chase " +
  "chatgpt gemini copilot cursor codex windsurf sonnet opus haiku llama mistral grok perplexity deepseek qwen ollama").split(" "));
// "Claude" is a real first name, but before these words it is the product (Claude Code, Claude Opus 5.5).
const PRODUCT_AFTER = /^\s+(?:Code|Desktop|AI|App|Opus|Sonnet|Haiku|Fable|Pro|Max|Team|Enterprise|API|for\s|\d)/;
const PRODUCT_FIRST = new Set(["claude"]);

const isCommon = (w: string, rank = 12000) => (commonRank.get(w) ?? 1e9) < rank;
const isFirst = (w: string) => firstSet.has(w) && !NEVER.has(w) && !techSet.has(w);
const isSur = (w: string) => surSet.has(w) && !NEVER.has(w) && !techSet.has(w);

const TITLE = "(?:Mr|Mrs|Ms|Mx|Miss|Dr|Prof|Sir|Dame|Shri|Smt|Herr|Frau|Mme|Mlle|Sr|Sra|Señor|Señora|Rev|Capt)\\.?";
const CAP = "[A-Z](?:['’][A-Z])?[a-zà-ÿ]+(?:['’-][A-Za-zà-ÿ]+)?";
const CAPSEQ = `${CAP}(?:\\s(?:[A-Z]\\.\\s)?${CAP}){0,2}`;
const RE_TITLE = new RegExp(`(?<![A-Za-z])${TITLE}\\s(${CAPSEQ})`, "g");
const LABELS = "name|full\\s?name|patient(?:\\sname)?|customer(?:\\sname)?|client(?:\\sname)?|employee(?:\\sname)?|applicant|cardholder|" +
  "card\\sholder|account\\sholder|beneficiary|insured|guardian|next\\sof\\skin|emergency\\scontact|attn|attention|contact(?:\\sperson)?|" +
  "physician|attending|referring\\sphysician|nurse|signed|signature|prepared\\sby|approved\\sby|candidate|tenant|borrower|payee|recipient|employee";
const RE_LABEL = new RegExp(`(?<![A-Za-z])(?:${LABELS})\\s*[:\\-–]\\s*(${CAPSEQ})`, "gi");
const RE_HEADER = new RegExp(`^(?:From|To|Cc|Bcc|Reply-To)\\s*:\\s*"?(${CAPSEQ})"?`, "gm");
const RE_GREETING = new RegExp(`(?<![A-Za-z])(?:Dear|Hi|Hello|Hey|Thanks|Thank you|Regards|Sincerely|Cheers|Best|Best regards|Kind regards|Warm regards),?[ \\t]+(${CAPSEQ})`, "g");
const RE_SIGNOFF = new RegExp(`(?:Signed|Regards|Sincerely|Cheers|Thanks|Best|Yours truly|Yours sincerely|Kind regards|Best regards|Warm regards),?\\s*\\n\\s*(${CAPSEQ})`, "g");
const RE_SELF = /(?<![A-Za-z])(?:my name is|i am|i'm|this is|name's|called)\s+([A-Za-zà-ÿ'’-]+(?:\s[A-Za-zà-ÿ'’-]+){0,2})/gi;
const RE_CAPS = new RegExp(`(?<![A-Za-z])${CAP}(?:\\s(?:[A-Z]\\.\\s)?${CAP}){0,3}(?![A-Za-z])`, "g");

/** Trim a captured sequence to the tokens that can be part of a name. */
function nameTokens(seq: string, strict: boolean): string[] {
  const toks = seq.split(/\s+/);
  const out: string[] = [];
  for (const t of toks) {
    const w = t.replace(/['’]s$/, "").toLowerCase().replace(/\.$/, "");
    if (NEVER.has(w)) break;
    if (strict && out.length && !isSur(w) && !isFirst(w) && isCommon(w, 3000) && !/^[a-z]$/.test(w)) break;
    out.push(t);
  }
  return out;
}

export function scanNames(text: string): Hit[] {
  const out: Hit[] = [];
  const push = (start: number, toks: string[], conf: number, detector: string) => {
    if (!toks.length) return;
    let s = toks.join(" ");
    s = s.replace(/['’]s$/, "");
    if (s.length < 2) return;
    if (toks.length === 1 && PRODUCT_FIRST.has(s.toLowerCase()) && PRODUCT_AFTER.test(text.slice(start + s.length, start + s.length + 14))) return;
    if (toks.length > 1 && PRODUCT_FIRST.has(toks[0].toLowerCase()) && /^(?:Code|Desktop|Opus|Sonnet|Haiku|Fable)$/.test(toks[1])) return;
    out.push({ start, end: start + s.length, type: "PERSON_NAME", conf, detector });
  };
  const fromGroup = (rx: RegExp, conf: number, detector: string, strict = true) => {
    rx.lastIndex = 0;
    for (let m; (m = rx.exec(text)); ) {
      const g = m[1];
      const start = m.index + m[0].length - g.length - (m[0].endsWith('"') ? 1 : 0);
      const at = text.indexOf(g, m.index);
      push(at >= 0 ? at : start, nameTokens(g, strict), conf, detector);
    }
  };
  fromGroup(RE_TITLE, 0.92, "title", false);
  fromGroup(RE_LABEL, 0.88, "label");
  fromGroup(RE_HEADER, 0.85, "email_header");
  fromGroup(RE_GREETING, 0.8, "greeting");
  fromGroup(RE_SIGNOFF, 0.8, "signoff");

  RE_SELF.lastIndex = 0;
  for (let m; (m = RE_SELF.exec(text)); ) {
    const toks = m[1].split(/\s+/);
    const keep: string[] = [];
    for (const t of toks) {
      const w = t.toLowerCase().replace(/['’]s$/, "");
      if ((isFirst(w) || isSur(w)) && !(isCommon(w, 2000) && !/^[A-Z]/.test(t))) keep.push(t); else break;
    }
    if (keep.length) push(m.index + m[0].length - m[1].length, keep, 0.85, "self_intro");
  }

  // dictionary over capitalised word runs
  RE_CAPS.lastIndex = 0;
  for (let m; (m = RE_CAPS.exec(text)); ) {
    const toks = m[0].split(/\s+/);
    let i = 0, pos = m.index;
    const offsets: number[] = [];
    let p = m.index;
    for (const t of toks) { const at = text.indexOf(t, p); offsets.push(at); p = at + t.length; }
    while (i < toks.length) {
      const w = toks[i].toLowerCase().replace(/['’]s$/, "");
      if (!isFirst(w)) { i++; continue; }
      // collect following tokens: optional middle initial, then 1-2 surname-like tokens
      let j = i + 1;
      const run = [toks[i]];
      while (j < toks.length && run.length < 4) {
        const t = toks[j], lw = t.toLowerCase().replace(/['’]s$/, "").replace(/\.$/, "");
        if (/^[A-Z]\.$/.test(t) || isSur(lw) || isFirst(lw) || (!isCommon(lw, 12000) && !NEVER.has(lw) && !techSet.has(lw))) { run.push(t); j++; }
        else break;
      }
      const lastW = run[run.length - 1].toLowerCase().replace(/['’]s$/, "");
      if (run.length >= 2 && (isSur(lastW) || !isCommon(lastW, 12000))) {
        const firstCommon = isCommon(w, 4000);
        if (!firstCommon || isSur(lastW)) push(offsets[i], run, firstCommon ? 0.7 : 0.82, "dictionary");
        i = j;
        continue;
      }
      // a lone given name, unless it reads like a place or a thing ("the Austin office", "in Florence")
      const prev = text.slice(Math.max(0, offsets[i] - 7), offsets[i]).toLowerCase();
      if (run.length === 1 && !isCommon(w, 12000) && w.length >= 3 && !/\b(the|in|at|to|from|of|near|san|santa|santo|são|st\.?|saint|fort|port|lake|mount|mt\.?)\s+$/.test(prev)) push(offsets[i], run, 0.62, "given_name");
      i = j;
    }
    void pos;
  }
  return out;
}
