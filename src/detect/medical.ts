// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Dates (and dates of birth), ICD-10 diagnosis codes in medical context, and the medical-context test
// that turns personal data in clinical text into PHI.
import type { Hit } from "./patterns.ts";

const MONTHS = "jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?|aug(?:ust)?|sep(?:t(?:ember)?)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?";
const RE_DATE = new RegExp(
  "(?<![\\w/.-])(?:" +
    "(?:19|20)\\d{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12]\\d|3[01])" + // 2024-03-12
    "|(?:0?[1-9]|[12]\\d|3[01])[/.-](?:0?[1-9]|1[0-2])[/.-](?:19|20)\\d{2}" + // 12/03/2024 (dmy)
    "|(?:0?[1-9]|1[0-2])[/.-](?:0?[1-9]|[12]\\d|3[01])[/.-](?:19|20)\\d{2}" + // 03/12/2024 (mdy)
    `|(?:0?[1-9]|[12]\\d|3[01])(?:st|nd|rd|th)?\\s(?:${MONTHS})\\.?,?\\s(?:19|20)\\d{2}` + // 12 March 2024
    `|(?:${MONTHS})\\.?\\s(?:0?[1-9]|[12]\\d|3[01])(?:st|nd|rd|th)?,?\\s(?:19|20)\\d{2}` + // March 12, 2024
    `|(?:0?[1-9]|[12]\\d|3[01])-(?:${MONTHS})-(?:19|20)?\\d{2}` + // 12-Mar-1984
  ")(?![\\w/-])", "gi");
const DOB_CUE = /(?:\bdob|d\.o\.b\.?|date\s+of\s+birth|birth\s?date|birthday|born(?:\s+on)?|geburtsdatum|fecha\s+de\s+nacimiento|date\s+de\s+naissance)\s*[:\-–]?\s*$/i;

const MEDICAL_WORDS = /\b(?:patient|diagnos(?:is|ed|es)|dx|icd|admitted|admission|discharge[ds]?|hospital|clinic|physician|prescri(?:bed|ption)|medication|mg\b|dosage|symptoms?|treatment|therapy|surgery|allerg(?:y|ies)|blood\s+pressure|bp\b|mrn|medical|chart|ward|ER\b|emergency\s+department|radiology|lab\s+results|hba1c|insulin|oncology|cardiology|follow-up|history\s+of|chief\s+complaint|vitals|nurse|hx|pt|sob|copd|chf|htn|dm2?|rx|prn|bid|tid|qd|bpm|labs?|icu|ed\s+visit|presented\s+with|pmh|meds)\b/gi;

export function medicalContext(text: string): boolean {
  const m = text.slice(0, 20000).match(MEDICAL_WORDS);
  return !!m && new Set(m.map((x) => x.toLowerCase())).size >= 2;
}

const RE_ICD = /(?<![\w.-])([A-TV-Z]\d{2}(?:\.[0-9A-Z]{1,4})?)(?![\w-])/g;
const ICD_CUE = /(?:icd(?:-?10)?(?:-cm)?|diagnos(?:is|es)|dx|code[sd]?|condition|history\s+of|primary|secondary)[^\n]{0,40}$/i;

const DOB_HEADER = /^(?:dob|d\.o\.b\.?|date[\s_-]?of[\s_-]?birth|birth[\s_-]?date|birthdate|birthday|born)$/i;

/** Column numbers whose header reads like a birth date, when the text looks like a CSV or TSV table. */
function dobColumns(text: string): { sep: string; cols: Set<number>; headerEnd: number } | null {
  const headerEnd = text.indexOf("\n");
  if (headerEnd < 0) return null;
  const header = text.slice(0, headerEnd).replace(/\r$/, "");
  const sep = header.includes("\t") ? "\t" : header.includes(",") ? "," : header.includes(";") ? ";" : "";
  if (!sep) return null;
  const cols = new Set<number>();
  header.split(sep).forEach((h, i) => { if (DOB_HEADER.test(h.trim().replace(/^["']|["']$/g, ""))) cols.add(i); });
  return cols.size ? { sep, cols, headerEnd } : null;
}

export function scanMedical(text: string, medical: boolean): Hit[] {
  const out: Hit[] = [];
  const table = dobColumns(text);
  RE_DATE.lastIndex = 0;
  for (let m; (m = RE_DATE.exec(text)); ) {
    const before = text.slice(Math.max(0, m.index - 28), m.index);
    const line = before.slice(before.lastIndexOf("\n") + 1);
    let dob = DOB_CUE.test(line);
    if (!dob && table && m.index > table.headerEnd) {
      const rowStart = text.lastIndexOf("\n", m.index - 1) + 1;
      dob = table.cols.has(text.slice(rowStart, m.index).split(table.sep).length - 1);
    }
    out.push({ start: m.index, end: m.index + m[0].length, type: dob ? "DATE_OF_BIRTH" : "DATE", conf: dob ? 0.95 : 0.7, detector: dob ? "dob_cue" : "date" });
  }
  if (medical || /icd/i.test(text)) {
    RE_ICD.lastIndex = 0;
    for (let m; (m = RE_ICD.exec(text)); ) {
      const code = m[1];
      const before = text.slice(Math.max(0, m.index - 60), m.index);
      const cue = ICD_CUE.test(before.slice(before.lastIndexOf("\n") + 1)) || /\(\s*$/.test(before) && medical;
      if (code.includes(".") ? (medical || cue) : cue) out.push({ start: m.index, end: m.index + code.length, type: "ICD10_CODE", conf: code.includes(".") ? 0.85 : 0.7, detector: "icd10" });
    }
  }
  return out;
}
