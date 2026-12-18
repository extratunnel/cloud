// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// One-time codes: generation, salted + peppered hashing, constant-time checks, and masking for logs.
import type { Env } from "./env.ts";
import { hex, randomString, safeEqual } from "./util.ts";
import { hmac, otpKey } from "./crypto.ts";

/** A uniform random 6-digit code (rejection sampling, so no modulo bias). */
export function randomCode(): string {
  const buf = new Uint32Array(1);
  for (;;) {
    crypto.getRandomValues(buf);
    if (buf[0] < 4_294_000_000) return String(buf[0] % 1_000_000).padStart(6, "0");
  }
}

export const newSalt = () => randomString(22);

export async function hashCode(env: Env, salt: string, challengeId: string, code: string): Promise<string> {
  return hex(await hmac(await otpKey(env.MASTER_KEY), salt + "|" + challengeId + "|" + code));
}

export async function codeMatches(env: Env, salt: string, challengeId: string, code: string, stored: string): Promise<boolean> {
  return safeEqual(await hashCode(env, salt, challengeId, code), stored);
}

export const isSixDigits = (v: unknown): v is string => typeof v === "string" && /^\d{6}$/.test(v);

/** +14155550123 -> +14••••••123. Never log a phone number in full. */
export function maskPhone(phone: string): string {
  if (!phone) return "";
  const cc = phone.slice(0, Math.min(3, phone.length - 3));
  return cc + "•".repeat(Math.max(0, phone.length - cc.length - 3)) + phone.slice(-3);
}

/** ana@example.com -> a••@e••••••.com. Never log an email in full. */
export function maskEmail(email: string): string {
  const [u, d = ""] = email.split("@");
  const dot = d.lastIndexOf(".");
  const host = dot > 0 ? d.slice(0, dot) : d, tld = dot > 0 ? d.slice(dot) : "";
  return (u[0] || "") + "••" + "@" + (host[0] || "") + "•".repeat(Math.max(1, host.length - 1)) + tld;
}

/** Normalise to E.164 (+ then 7 to 15 digits). Spaces, dashes, dots and brackets are dropped; 00 becomes +. */
export function normalizePhone(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  let s = raw.trim().replace(/[\s\-().]/g, "");
  if (s.startsWith("00")) s = "+" + s.slice(2);
  return /^\+[1-9]\d{6,14}$/.test(s) ? s : null;
}
