// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Small shared helpers: ids, encodings, JSON responses, errors, constant-time compare.

export class HttpError extends Error {
  status: number;
  code: string;
  extra?: Record<string, unknown>;
  constructor(status: number, code: string, message: string, extra?: Record<string, unknown>) {
    super(message);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

export const now = (): number => Math.floor(Date.now() / 1000);

const B32 = "abcdefghijkmnpqrstuvwxyz23456789"; // no l, o, 0, 1

export function randomString(n: number, alphabet = B32): string {
  const bytes = crypto.getRandomValues(new Uint8Array(n));
  let s = "";
  for (let i = 0; i < n; i++) s += alphabet[bytes[i] % alphabet.length];
  return s;
}

export const newId = (prefix: string, n = 16): string => prefix + "_" + randomString(n);

export function b64(bytes: Uint8Array | ArrayBuffer): string {
  const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode(...u.subarray(i, i + 0x8000));
  return btoa(s);
}

export function unb64(s: string): Uint8Array {
  const bin = atob(s);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export const b64url = (bytes: Uint8Array | ArrayBuffer): string =>
  b64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

export function hex(bytes: Uint8Array | ArrayBuffer): string {
  const u = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (const b of u) s += b.toString(16).padStart(2, "0");
  return s;
}

export function unhex(s: string): Uint8Array {
  const out = new Uint8Array(s.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(s.slice(i * 2, i * 2 + 2), 16);
  return out;
}

export const utf8 = (s: string): Uint8Array => new TextEncoder().encode(s);
export const fromUtf8 = (b: ArrayBuffer | Uint8Array): string => new TextDecoder().decode(b);

/** Compare two strings in time that depends only on their length. */
export function safeEqual(a: string, b: string): boolean {
  const x = utf8(a), y = utf8(b);
  let diff = x.length ^ y.length;
  const n = Math.max(x.length, y.length);
  for (let i = 0; i < n; i++) diff |= (x[i] ?? 0) ^ (y[i] ?? 0);
  return diff === 0;
}

export function json(data: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers },
  });
}

export function errorResponse(err: HttpError): Response {
  return json({ error: { code: err.code, message: err.message, ...(err.extra || {}) } }, err.status);
}

export const MAX_BODY = 1_000_000; // 1 MB JSON bodies
export const MAX_FILE = 10_000_000; // 10 MB uploads (plan limits apply on top)

export async function readJson<T = any>(req: Request, max = MAX_BODY): Promise<T> {
  const len = Number(req.headers.get("content-length") || 0);
  if (len > max) throw new HttpError(413, "too_large", `Body is larger than ${max} bytes.`);
  const text = await req.text();
  if (text.length > max) throw new HttpError(413, "too_large", `Body is larger than ${max} bytes.`);
  if (!text) return {} as T;
  try {
    return JSON.parse(text) as T;
  } catch {
    throw new HttpError(400, "bad_json", "Body is not valid JSON.");
  }
}

export function str(v: unknown, name: string, { max = 200_000, optional = false } = {}): string {
  if (v === undefined || v === null || v === "") {
    if (optional) return "";
    throw new HttpError(400, "missing_field", `\`${name}\` is required.`);
  }
  if (typeof v !== "string") throw new HttpError(400, "bad_field", `\`${name}\` must be a string.`);
  if (v.length > max) throw new HttpError(413, "too_large", `\`${name}\` is longer than ${max} characters.`);
  return v;
}

export const month = (t = Date.now()): string => new Date(t).toISOString().slice(0, 7);

export function csvCell(v: unknown): string {
  const s = v === null || v === undefined ? "" : String(v);
  const safe = /^[=+\-@\t\r]/.test(s) ? "'" + s : s; // keep spreadsheet formulas from running
  return /[",\n\r]/.test(safe) ? '"' + safe.replace(/"/g, '""') + '"' : safe;
}

export function escapeHtml(s: unknown): string {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

export function globMatch(pattern: string, value: string): boolean {
  const rx = new RegExp("^" + pattern.split("*").map((p) => p.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "i");
  return rx.test(value);
}
