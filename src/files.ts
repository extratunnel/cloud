// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// File redaction: .txt, .md, .csv, .json, .eml, and simple .pdf (text only). CSV and JSON columns or keys
// named like personal data ("email", "dob", "full_name") are sealed whole; other cells are scanned.
// Stand-ins are deterministic per workspace, so the same value gets the same stand-in in every row.
import type { Entity } from "./detect/index.ts";
import { ENTITY_TYPES } from "./detect/index.ts";
import { medicalContext } from "./detect/medical.ts";
import type { Sealer, RuleFor, RedactedItem } from "./redact/redact.ts";
import { HttpError } from "./util.ts";

export const FILE_KINDS = ["txt", "md", "csv", "tsv", "json", "eml", "pdf"];

const COLUMNS: [string, RegExp][] = [
  ["EMAIL_ADDRESS", /e-?mail/i],
  ["PHONE_NUMBER", /phone|mobile|\btel\b|telephone|fax|whatsapp/i],
  ["PASSWORD", /pass(word|code|phrase)?$|^pin$|cvv|otp/i],
  ["CREDENTIAL", /secret|token|api_?key/i],
  ["CREDIT_CARD", /card_?(no|num|number)?$|^pan$|credit_?card/i],
  ["US_SSN", /ssn|social_?sec/i],
  ["IBAN", /iban/i],
  ["BANK_ACCOUNT", /account_?(no|num|number)|acct|bank_?account/i],
  ["PASSPORT_NUMBER", /passport/i],
  ["DRIVER_LICENSE", /licen[cs]e/i],
  ["NATIONAL_ID", /national_?id|aadhaa?r|nino|tax_?id|\btin\b/i],
  ["MEDICAL_RECORD_NUMBER", /\bmrn\b|medical_?record|patient_?id/i],
  ["DATE_OF_BIRTH", /dob|birth/i],
  ["STREET_ADDRESS", /address|street/i],
  ["POSTAL_CODE", /zip|postal|postcode/i],
  ["IP_ADDRESS", /^ip(_?addr(ess)?)?$/i],
  ["PERSON_NAME", /^(full_?|first_?|last_?|given_?|family_?|sur|middle_?)?name$|customer(_?name)?$|patient(_?name)?$|employee(_?name)?$|contact(_?name)?$|client(_?name)?$|cardholder|beneficiary|guardian|owner(_?name)?$/i],
];

export function columnKind(header: string): string | null {
  const h = header.trim().replace(/[\s.-]+/g, "_");
  if (/product|company|file|org|item|brand|plan|host|domain|user_?name|display/i.test(h)) return null;
  for (const [t, rx] of COLUMNS) if (rx.test(h)) return t;
  return null;
}

// ------------------------------------------------------------------ CSV
export function parseCsv(text: string, delim = ","): string[][] {
  const rows: string[][] = [];
  let row: string[] = [], cell = "", q = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (q) {
      if (c === '"') { if (text[i + 1] === '"') { cell += '"'; i++; } else q = false; }
      else cell += c;
    } else if (c === '"' && cell === "") q = true;
    else if (c === delim) { row.push(cell); cell = ""; }
    else if (c === "\n" || c === "\r") {
      if (c === "\r" && text[i + 1] === "\n") i++;
      row.push(cell); rows.push(row); row = []; cell = "";
    } else cell += c;
  }
  if (cell !== "" || row.length) { row.push(cell); rows.push(row); }
  return rows;
}

const csvOut = (cell: string, delim: string) => (cell.includes(delim) || /["\n\r]/.test(cell) ? '"' + cell.replace(/"/g, '""') + '"' : cell);

// ------------------------------------------------------------------ helpers
export interface FileContext { sealer: Sealer; rule: RuleFor; minConfidence: number; detection?: "smart" | "strict"; items: RedactedItem[]; blocked: Set<string> }

async function sealText(fc: FileContext, text: string, medical?: boolean): Promise<string> {
  if (!text || text.length < 2) return text;
  const r = await fc.sealer.seal(text, fc.rule, { minConfidence: fc.minConfidence, mode: fc.detection, medical });
  fc.items.push(...r.items);
  r.blocked.forEach((b) => fc.blocked.add(b));
  return r.text;
}

/** Seal a whole value as one entity of a known type (column or key says what it is). */
async function sealAs(fc: FileContext, type: string, value: string, medical: boolean): Promise<string> {
  if (!value.trim()) return value;
  const info = ENTITY_TYPES[type];
  const cats = [...info.categories];
  if (medical && !cats.includes("PHI") && cats.includes("PII")) cats.push("PHI");
  const e: Entity = { type, start: 0, end: value.length, text: value, confidence: 0.9, categories: cats, detector: "column" };
  const rule = fc.rule(e);
  const item: RedactedItem = { type, start: 0, end: value.length, categories: cats, confidence: 0.9, action: rule.action };
  if (rule.action === "allow") { fc.items.push(item); return value; }
  if (rule.action === "block") fc.blocked.add(type);
  const mode = rule.action === "block" ? "label" : rule.mode;
  const rep = await fc.sealer.replacement(type, value, mode);
  fc.items.push({ ...item, mode, replacement: rep });
  return rep;
}

async function redactCsv(fc: FileContext, text: string, delim: string): Promise<string> {
  const rows = parseCsv(text, delim);
  if (!rows.length) return text;
  const header = rows[0];
  const kinds = header.map(columnKind);
  const headerLooksLikeHeader = header.every((h) => !/\d{3,}/.test(h));
  const medical = medicalContext(text.slice(0, 20000));
  const out: string[] = [];
  for (let r = 0; r < rows.length; r++) {
    const row = rows[r];
    if (r === 0 && headerLooksLikeHeader) { out.push(row.map((c) => csvOut(c, delim)).join(delim)); continue; }
    const cells: string[] = [];
    for (let c = 0; c < row.length; c++) {
      const kind = headerLooksLikeHeader ? kinds[c] : null;
      cells.push(csvOut(kind ? await sealAs(fc, kind, row[c], medical) : await sealText(fc, row[c], medical), delim));
    }
    out.push(cells.join(delim));
  }
  return out.join("\n") + (text.endsWith("\n") ? "\n" : "");
}

async function redactJson(fc: FileContext, text: string): Promise<string> {
  let data: unknown;
  try { data = JSON.parse(text); } catch { throw new HttpError(400, "bad_file", "The .json file is not valid JSON."); }
  const medical = medicalContext(text.slice(0, 20000));
  const walk = async (v: unknown, key: string | null): Promise<unknown> => {
    if (typeof v === "string") { const k = key ? columnKind(key) : null; return k ? sealAs(fc, k, v, medical) : sealText(fc, v, medical); }
    if (typeof v === "number" && key && columnKind(key)) { const s = await sealAs(fc, columnKind(key)!, String(v), medical); return /^\d+$/.test(s) ? Number(s) : s; }
    if (Array.isArray(v)) { const o = []; for (const x of v) o.push(await walk(x, key)); return o; }
    if (v && typeof v === "object") {
      const o: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v)) o[k] = await walk(x, k);
      return o;
    }
    return v;
  };
  const pretty = /^\s*[[{]\s*\n/.test(text);
  return JSON.stringify(await walk(data, null), null, pretty ? 2 : 0) + (text.endsWith("\n") ? "\n" : "");
}

// ------------------------------------------------------------------ email
function decodeQP(s: string): string {
  const bytes: number[] = [];
  const t = s.replace(/=\r?\n/g, "");
  for (let i = 0; i < t.length; i++) {
    if (t[i] === "=" && /^[0-9A-F]{2}$/i.test(t.slice(i + 1, i + 3))) { bytes.push(parseInt(t.slice(i + 1, i + 3), 16)); i += 2; }
    else bytes.push(...new TextEncoder().encode(t[i]));
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}
const decodeB64 = (s: string) => new TextDecoder().decode(Uint8Array.from(atob(s.replace(/\s+/g, "")), (c) => c.charCodeAt(0)));
const encodeB64 = (s: string) => { const b = new TextEncoder().encode(s); let bin = ""; for (const x of b) bin += String.fromCharCode(x); return btoa(bin).replace(/(.{76})/g, "$1\r\n"); };

async function redactMimePart(fc: FileContext, part: string, depth = 0): Promise<string> {
  const split = part.search(/\r?\n\r?\n/);
  if (split < 0) return sealText(fc, part);
  const nl = /\r\n/.test(part.slice(0, split + 4)) ? "\r\n" : "\n";
  let head = part.slice(0, split);
  let body = part.slice(split).replace(/^\r?\n\r?\n/, "");
  // headers: unfold, then seal addresses and subjects
  const unfolded = head.replace(/\r?\n[ \t]+/g, " ");
  const lines = [];
  for (const line of unfolded.split(/\r?\n/)) {
    const m = /^(From|To|Cc|Bcc|Reply-To|Subject|Sender|Return-Path|Delivered-To|X-Original-To)\s*:\s*(.*)$/i.exec(line);
    lines.push(m ? `${m[1]}: ${await sealText(fc, m[2])}` : line);
  }
  head = lines.join(nl);
  const ctype = /content-type:\s*([^;\r\n]+)/i.exec(unfolded)?.[1]?.trim().toLowerCase() || "text/plain";
  const enc = /content-transfer-encoding:\s*([^\s;]+)/i.exec(unfolded)?.[1]?.toLowerCase() || "7bit";
  const boundary = /boundary="?([^";\r\n]+)"?/i.exec(unfolded)?.[1];
  if (ctype.startsWith("multipart/") && boundary && depth < 5) {
    const pieces = body.split("--" + boundary);
    const out = [pieces[0]];
    for (const piece of pieces.slice(1)) {
      if (piece.startsWith("--")) { out.push(piece); continue; }
      const lead = /^\r?\n/.exec(piece)?.[0] || "";
      out.push(lead + (await redactMimePart(fc, piece.slice(lead.length), depth + 1)));
    }
    return head + nl + nl + out.join("--" + boundary);
  }
  if (!ctype.startsWith("text/")) return head + nl + nl + body; // attachments pass through untouched (planned: attachment scanning)
  let text = enc === "base64" ? decodeB64(body) : enc === "quoted-printable" ? decodeQP(body) : body;
  text = await sealText(fc, text);
  if (enc === "base64") body = encodeB64(text) + nl;
  else if (enc === "quoted-printable") { body = text; head = head.replace(/content-transfer-encoding:\s*quoted-printable/i, "Content-Transfer-Encoding: 8bit"); }
  else body = text;
  return head + nl + nl + body;
}

// ------------------------------------------------------------------ PDF (text only)
// Reads chunk by chunk and keeps what was inflated even if the stream ends with junk (common: a trailing EOL).
async function inflate(bytes: Uint8Array): Promise<Uint8Array | null> {
  let end = bytes.length;
  while (end > 0 && (bytes[end - 1] === 10 || bytes[end - 1] === 13)) end--;
  const chunks: Uint8Array[] = [];
  try {
    const reader = new Blob([bytes.subarray(0, end)]).stream().pipeThrough(new DecompressionStream("deflate")).getReader();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      chunks.push(value);
    }
  } catch { /* keep what we have */ }
  if (!chunks.length) return null;
  const out = new Uint8Array(chunks.reduce((n, c) => n + c.length, 0));
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

function pdfStrings(content: string): string {
  const out: string[] = [];
  const lit = (s: string) => s.replace(/\\([nrtbf()\\]|[0-7]{1,3})/g, (_m, e: string) =>
    ({ n: "\n", r: "\r", t: "\t", b: "\b", f: "\f", "(": "(", ")": ")", "\\": "\\" } as Record<string, string>)[e] ?? String.fromCharCode(parseInt(e, 8)));
  const rx = /\[((?:[^\]\\]|\\.)*)\]\s*TJ|\(((?:[^()\\]|\\.|\((?:[^()\\]|\\.)*\))*)\)\s*(?:Tj|'|")|(T\*|Td|TD|ET)/g;
  for (let m; (m = rx.exec(content)); ) {
    if (m[3]) { out.push(m[3] === "Td" || m[3] === "TD" || m[3] === "T*" ? " " : "\n"); continue; }
    if (m[2] !== undefined) { out.push(lit(m[2])); continue; }
    const arr = m[1];
    const parts = [...arr.matchAll(/\(((?:[^()\\]|\\.)*)\)|(-?\d+(?:\.\d+)?)/g)];
    for (const p of parts) {
      if (p[1] !== undefined) out.push(lit(p[1]));
      else if (+p[2] < -200) out.push(" ");
    }
  }
  return out.join("").replace(/[ \t]+\n/g, "\n").replace(/\n{3,}/g, "\n\n").replace(/ {2,}/g, " ").trim();
}

export async function pdfText(bytes: Uint8Array): Promise<string> {
  const latin = new TextDecoder("latin1").decode(bytes);
  const texts: string[] = [];
  const rx = /<<((?:(?!>>)[\s\S]){0,2000}?)>>\s*stream\r?\n/g;
  for (let m; (m = rx.exec(latin)); ) {
    const start = m.index + m[0].length;
    const end = latin.indexOf("endstream", start);
    if (end < 0) break;
    let data: Uint8Array | null = bytes.subarray(start, end);
    if (/\/FlateDecode/.test(m[1])) data = await inflate(data);
    else if (/\/Filter/.test(m[1])) data = null; // other filters (DCT images, LZW...) are skipped
    if (!data) continue;
    const s = new TextDecoder("latin1").decode(data);
    if (/\bBT\b/.test(s)) texts.push(pdfStrings(s));
    rx.lastIndex = end;
  }
  return texts.filter(Boolean).join("\n\n");
}

// ------------------------------------------------------------------ entry point
export async function redactFile(fc: FileContext, filename: string, bytes: Uint8Array): Promise<{ filename: string; content_type: string; content: string; note?: string }> {
  const ext = (filename.split(".").pop() || "").toLowerCase();
  if (!FILE_KINDS.includes(ext)) throw new HttpError(415, "unsupported_file", `Supported files: ${FILE_KINDS.map((k) => "." + k).join(", ")}. Word, Excel and images are planned.`);
  const stem = filename.replace(/\.[^.]+$/, "");
  if (ext === "pdf") {
    const text = await pdfText(bytes);
    if (!text.trim()) throw new HttpError(422, "pdf_no_text", "No text found in this PDF. Scanned PDFs need OCR, which is planned.");
    return { filename: `${stem}.redacted.txt`, content_type: "text/plain; charset=utf-8", content: await sealText(fc, text),
      note: "PDF support extracts the text layer of simple PDFs and returns redacted text, not a new PDF." };
  }
  const text = new TextDecoder().decode(bytes);
  const name = `${stem}.redacted.${ext}`;
  if (ext === "csv" || ext === "tsv") return { filename: name, content_type: "text/csv; charset=utf-8", content: await redactCsv(fc, text, ext === "tsv" ? "\t" : text.slice(0, 2000).split("\n")[0].includes(";") && !text.slice(0, 2000).split("\n")[0].includes(",") ? ";" : ",") };
  if (ext === "json") return { filename: name, content_type: "application/json", content: await redactJson(fc, text) };
  if (ext === "eml") return { filename: name, content_type: "message/rfc822", content: await redactMimePart(fc, text) };
  return { filename: name, content_type: ext === "md" ? "text/markdown; charset=utf-8" : "text/plain; charset=utf-8", content: await sealText(fc, text) };
}

