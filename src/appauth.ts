// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Sign-in for the ExtraTunnel security apps (Android first, desktop too): phone number + SMS code, then an
// optional name + email confirmed by an emailed code. A phone account owns a personal workspace, so it fits
// the same accounts, workspaces and members as console users. Contract: AUTH.md.
//
// Tokens are opaque (ets_ + 48 random characters), stored as SHA-256, valid 90 days and extended on use.
// Opaque tokens (not JWTs) so sign-out and account deletion take effect at once.
import type { Ctx, Env, Principal } from "./env.ts";
import { HttpError, newId, now, randomString, str } from "./util.ts";
import { sha256hex } from "./crypto.ts";
import { all, one, run, rateLimit, ipKey, parseWorkspace } from "./db.ts";
import { createWorkspace, normalizeEmail } from "./auth.ts";
import { mailConfigured, sendMail, emailCodeMail } from "./mail.ts";
import { smsProvider, testNumbers } from "./sms.ts";
import { codeMatches, hashCode, isSixDigits, maskEmail, maskPhone, newSalt, normalizePhone, randomCode } from "./otp.ts";
import { storeFor } from "./vault.ts";

export const TOKEN_PREFIX = "ets_";
export const TOKEN_DAYS = 90;
const TOKEN_REFRESH_AFTER = 86400;       // extend expiry at most once a day
export const PHONE_CODE_TTL = 300;       // 5 minutes
export const EMAIL_CODE_TTL = 600;       // 10 minutes
export const MAX_TRIES = 5;
export const RESEND_AFTER = 30;          // seconds between codes to one number
const LOCKS_BEFORE_PHONE_LOCK = 3;       // locked challenges in an hour before the number itself is locked for an hour

const log = (event: string, fields: Record<string, unknown>) => console.log(JSON.stringify({ event, ...fields }));

// ------------------------------------------------------------------ phone: start
export async function phoneStart(ctx: Ctx, body: any) {
  const phone = normalizePhone(body.phone);
  if (!phone) throw new HttpError(400, "bad_phone", "Send `phone` in international format, like +14155550123.");
  const phoneKey = (await sha256hex("phone|" + phone)).slice(0, 24);

  const last = await one<{ created_at: number }>(ctx.env, "SELECT created_at FROM phone_challenges WHERE phone = ? ORDER BY created_at DESC LIMIT 1", phone);
  if (last && now() - last.created_at < RESEND_AFTER) {
    const wait = RESEND_AFTER - (now() - last.created_at);
    throw new HttpError(429, "too_soon", `Wait ${wait} seconds before asking for another code.`, { retry_after: wait });
  }
  const locks = (await one<{ n: number }>(ctx.env, "SELECT COUNT(*) AS n FROM phone_challenges WHERE phone = ? AND locked_at > ?", phone, now() - 3600))!.n;
  if (locks >= LOCKS_BEFORE_PHONE_LOCK) throw new HttpError(429, "phone_locked", "Too many wrong codes for this number. Try again in an hour.", { retry_after: 3600 });

  const ip = await ipKey(ctx.ip);
  await rateLimit(ctx.env, "phone-ip:" + ip, 10, 600);
  await rateLimit(ctx.env, "phone-ip-day:" + ip, 30, 86400);
  await rateLimit(ctx.env, "phone:" + phoneKey, 5, 3600);
  await rateLimit(ctx.env, "phone-day:" + phoneKey, 10, 86400);

  const isTest = testNumbers(ctx.env).has(phone);
  const provider = isTest ? null : smsProvider(ctx.env);
  if (!isTest && !provider) {
    throw new HttpError(503, "sms_unavailable", "Phone sign-in by SMS is not switched on yet. Only test numbers work for now.", { delivery: "unavailable" });
  }
  const id = newId("pc", 20);
  const salt = newSalt();
  const code = isTest ? (isSixDigits(ctx.env.TEST_CODE) ? ctx.env.TEST_CODE : randomCode()) : randomCode();
  const managed = !!provider?.managed;
  // only one open code per number: a new request closes the earlier ones
  await run(ctx.env, "UPDATE phone_challenges SET used_at = ? WHERE phone = ? AND used_at IS NULL", now(), phone);
  await run(ctx.env, "INSERT INTO phone_challenges(id, phone, code_hash, salt, delivery, provider, max_attempts, ip_hash, created_at, expires_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
    id, phone, managed ? null : await hashCode(ctx.env, salt, id, code), salt, isTest ? "test" : "sms", provider?.id || null, MAX_TRIES, ip, now(), now() + PHONE_CODE_TTL);
  if (provider) {
    try {
      await provider.send(phone, code);
    } catch (e) {
      await run(ctx.env, "DELETE FROM phone_challenges WHERE id = ?", id);
      log("phone.send_failed", { phone: maskPhone(phone), provider: provider.id, error: String((e as Error)?.message || e).slice(0, 120) });
      throw new HttpError(502, "sms_failed", "We could not send the text message just now. Try again in a minute.");
    }
  }
  log("phone.start", { phone: maskPhone(phone), delivery: isTest ? "test" : "sms", provider: provider?.id || null });
  // The code goes back in the answer only in local development (DEV=1). In production a test number signs in
  // with the TEST_CODE secret, which the person already knows; it is never echoed.
  const echo = isTest && ctx.env.DEV === "1";
  return { challenge_id: id, delivery: isTest ? "test" : "sms", ...(echo ? { dev_code: code } : {}), retry_after: RESEND_AFTER, expires_in: PHONE_CODE_TTL };
}

// ------------------------------------------------------------------ shared: count one try
interface ChallengeRow { id: string; code_hash: string | null; salt: string; attempts: number; max_attempts: number; expires_at: number; used_at: number | null; locked_at: number | null }

/** Count a try before checking (so parallel guesses cannot exceed the limit). Returns the try number. */
async function countTry(env: Env, table: "phone_challenges" | "email_challenges", row: ChallengeRow): Promise<number> {
  if (row.used_at || row.locked_at || row.expires_at < now()) {
    if (row.locked_at) throw new HttpError(429, "too_many_attempts", "Too many wrong codes. Ask for a new code.");
    throw new HttpError(400, "code_expired", "This code has expired or was already used. Ask for a new one.");
  }
  const r = await one<{ attempts: number }>(env,
    `UPDATE ${table} SET attempts = attempts + 1 WHERE id = ? AND attempts < max_attempts AND used_at IS NULL AND locked_at IS NULL RETURNING attempts`, row.id);
  if (!r) {
    await run(env, `UPDATE ${table} SET locked_at = COALESCE(locked_at, ?) WHERE id = ?`, now(), row.id);
    throw new HttpError(429, "too_many_attempts", "Too many wrong codes. Ask for a new code.");
  }
  return r.attempts;
}

async function wrongCode(env: Env, table: "phone_challenges" | "email_challenges", row: ChallengeRow, tries: number): Promise<never> {
  const left = row.max_attempts - tries;
  if (left <= 0) {
    await run(env, `UPDATE ${table} SET locked_at = ? WHERE id = ?`, now(), row.id);
    throw new HttpError(429, "too_many_attempts", "Too many wrong codes. Ask for a new code.", { attempts_left: 0 });
  }
  throw new HttpError(400, "wrong_code", `That code is not right. ${left} ${left === 1 ? "try" : "tries"} left.`, { attempts_left: left });
}

async function markUsed(env: Env, table: "phone_challenges" | "email_challenges", id: string) {
  const n = await run(env, `UPDATE ${table} SET used_at = ? WHERE id = ? AND used_at IS NULL`, now(), id);
  if (!n) throw new HttpError(400, "code_expired", "This code was already used. Ask for a new one.");
}

// ------------------------------------------------------------------ phone: verify
export async function phoneVerify(ctx: Ctx, body: any) {
  const id = str(body.challenge_id, "challenge_id", { max: 64 });
  const code = typeof body.code === "number" ? String(body.code).padStart(6, "0") : body.code;
  if (!isSixDigits(code)) throw new HttpError(400, "bad_code", "`code` must be the 6 digits from the text message.");
  await rateLimit(ctx.env, "phone-verify-ip:" + (await ipKey(ctx.ip)), 30, 600);
  const row = await one<ChallengeRow & { phone: string; provider: string | null }>(ctx.env, "SELECT * FROM phone_challenges WHERE id = ?", id);
  if (!row) throw new HttpError(400, "code_expired", "This code has expired or was already used. Ask for a new one.");
  const tries = await countTry(ctx.env, "phone_challenges", row);
  let good: boolean;
  if (row.code_hash) good = await codeMatches(ctx.env, row.salt, row.id, code, row.code_hash);
  else {
    const provider = smsProvider(ctx.env);
    if (!provider?.check || provider.id !== row.provider) throw new HttpError(400, "code_expired", "This code can no longer be checked. Ask for a new one.");
    try { good = await provider.check(row.phone, code); } catch { throw new HttpError(502, "sms_failed", "We could not check the code just now. Try again."); }
  }
  if (!good) {
    log("phone.wrong_code", { phone: maskPhone(row.phone), tries });
    return wrongCode(ctx.env, "phone_challenges", row, tries);
  }
  await markUsed(ctx.env, "phone_challenges", row.id);

  let user = await one<any>(ctx.env, "SELECT * FROM users WHERE phone = ?", row.phone);
  if (!user) {
    const uid = newId("usr");
    await run(ctx.env, "INSERT INTO users(id, email, phone, phone_verified_at, created_at, last_login_at) VALUES(?,?,?,?,?,?)", uid, null, row.phone, now(), now(), now());
    await createWorkspace(ctx.env, uid, "Personal", "us");
    user = await one<any>(ctx.env, "SELECT * FROM users WHERE id = ?", uid);
  } else {
    await run(ctx.env, "UPDATE users SET last_login_at = ?, phone_verified_at = COALESCE(phone_verified_at, ?) WHERE id = ?", now(), now(), user.id);
    const ws = await one(ctx.env, "SELECT 1 FROM members WHERE user_id = ? LIMIT 1", user.id);
    if (!ws) await createWorkspace(ctx.env, user.id, "Personal", "us");
  }
  const token = await newAppSession(ctx.env, user.id);
  log("phone.verified", { phone: maskPhone(row.phone), user: user.id });
  const u = publicUser(user);
  return { token, token_type: "Bearer", expires_in: TOKEN_DAYS * 86400, user: u, needs_profile: needsProfile(u) };
}

export function publicUser(u: any) {
  return { id: u.id, phone: u.phone ?? null, name: u.name ?? null, email: u.email ?? null, email_verified: !!(u.email && u.email_verified_at) };
}
const needsProfile = (u: ReturnType<typeof publicUser>) => !u.name || !u.email_verified;

// ------------------------------------------------------------------ app sessions
async function newAppSession(env: Env, userId: string): Promise<string> {
  const token = TOKEN_PREFIX + randomString(48, "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789");
  await run(env, "INSERT INTO app_sessions(id_hash, user_id, created_at, last_used_at, expires_at) VALUES(?,?,?,?,?)",
    await sha256hex(token), userId, now(), now(), now() + TOKEN_DAYS * 86400);
  return token;
}

export function appToken(req: Request): string | null {
  const m = /^Bearer\s+(ets_[A-Za-z0-9]{48})$/i.exec(req.headers.get("authorization") || "");
  return m ? m[1] : null;
}

export async function principalFromAppToken(ctx: Ctx, token: string): Promise<Principal> {
  const hash = await sha256hex(token);
  const s = await one<any>(ctx.env, "SELECT s.*, u.email, u.email_verified_at, u.phone FROM app_sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ?", hash);
  if (!s || s.expires_at < now()) throw new HttpError(401, "invalid_token", "Your session has ended. Sign in again.");
  if (now() - s.last_used_at > TOKEN_REFRESH_AFTER) {
    ctx.exec.waitUntil(run(ctx.env, "UPDATE app_sessions SET last_used_at = ?, expires_at = ? WHERE id_hash = ?", now(), now() + TOKEN_DAYS * 86400, hash));
  }
  const m = await one<any>(ctx.env, "SELECT m.role, w.* FROM members m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = ? ORDER BY m.created_at LIMIT 1", s.user_id);
  if (!m) throw new HttpError(401, "invalid_token", "Your account has no workspace. Sign in again.");
  const label = s.email && s.email_verified_at ? s.email : maskPhone(s.phone || "");
  return { kind: "user", id: s.user_id, userId: s.user_id, label, role: m.role, ws: parseWorkspace(m), appSessionHash: hash };
}

/** Any signed-in person (app token or console cookie). API keys are not people. */
export function requireUser(ctx: Ctx): Principal & { userId: string } {
  const p = ctx.principal;
  if (!p || p.kind !== "user" || !p.userId) throw new HttpError(401, "unauthorized", "Sign in first (Authorization: Bearer ets_…).");
  return p as Principal & { userId: string };
}

export async function logout(ctx: Ctx) {
  const p = requireUser(ctx);
  if (p.appSessionHash) await run(ctx.env, "DELETE FROM app_sessions WHERE id_hash = ?", p.appSessionHash);
  else if (p.sessionHash) await run(ctx.env, "DELETE FROM sessions WHERE id_hash = ?", p.sessionHash);
  return { signed_out: true };
}

export async function me(ctx: Ctx) {
  const p = requireUser(ctx);
  const u = await one<any>(ctx.env, "SELECT * FROM users WHERE id = ?", p.userId);
  if (!u) throw new HttpError(401, "invalid_token", "Your session has ended. Sign in again.");
  const pending = await one<{ email: string }>(ctx.env, "SELECT email FROM email_challenges WHERE user_id = ? AND used_at IS NULL AND expires_at > ? ORDER BY created_at DESC LIMIT 1", p.userId, now());
  const user = publicUser(u);
  return { user, needs_profile: needsProfile(user), pending_email: pending?.email ?? null };
}

// ------------------------------------------------------------------ profile and email code
export async function profile(ctx: Ctx, body: any) {
  const p = requireUser(ctx);
  const name = str(body.name, "name", { max: 80 }).trim().replace(/\s+/g, " ");
  if (!name) throw new HttpError(400, "missing_field", "`name` is required.");
  const email = normalizeEmail(body.email);
  const u = await one<any>(ctx.env, "SELECT * FROM users WHERE id = ?", p.userId);
  await run(ctx.env, "UPDATE users SET name = ? WHERE id = ?", name, p.userId);
  if (u.email === email && u.email_verified_at) return { sent: false, email, email_verified: true };
  const other = await one<any>(ctx.env, "SELECT id, phone FROM users WHERE email = ? AND id != ?", email, p.userId);
  if (other?.phone && other.phone !== u.phone) {
    throw new HttpError(409, "email_in_use", "That email already belongs to another ExtraTunnel account with a different phone number.");
  }
  return sendEmailCode(ctx, p.userId, email, name);
}

export async function resendEmail(ctx: Ctx) {
  const p = requireUser(ctx);
  const last = await one<any>(ctx.env, "SELECT email FROM email_challenges WHERE user_id = ? AND used_at IS NULL ORDER BY created_at DESC LIMIT 1", p.userId);
  if (!last) throw new HttpError(400, "no_pending_email", "There is no email waiting to be confirmed. Send your name and email to /v1/auth/profile first.");
  const u = await one<any>(ctx.env, "SELECT name FROM users WHERE id = ?", p.userId);
  return sendEmailCode(ctx, p.userId, last.email, u?.name);
}

async function sendEmailCode(ctx: Ctx, userId: string, email: string, name?: string | null) {
  const last = await one<{ created_at: number }>(ctx.env, "SELECT created_at FROM email_challenges WHERE user_id = ? ORDER BY created_at DESC LIMIT 1", userId);
  if (last && now() - last.created_at < RESEND_AFTER) {
    const wait = RESEND_AFTER - (now() - last.created_at);
    throw new HttpError(429, "too_soon", `Wait ${wait} seconds before asking for another email.`, { retry_after: wait });
  }
  await rateLimit(ctx.env, "email-code:" + userId, 3, 600);
  await rateLimit(ctx.env, "email-code-day:" + userId, 8, 86400);
  await rateLimit(ctx.env, "email-code-to:" + (await sha256hex("email|" + email)).slice(0, 24), 5, 86400);
  const live = mailConfigured(ctx.env);
  if (!live && ctx.env.DEV !== "1") throw new HttpError(503, "mail_not_configured", "Email is not switched on for this deployment yet.");
  const id = newId("ec", 20), salt = newSalt(), code = randomCode();
  await run(ctx.env, "UPDATE email_challenges SET used_at = ? WHERE user_id = ? AND used_at IS NULL", now(), userId);
  await run(ctx.env, "INSERT INTO email_challenges(id, user_id, email, code_hash, salt, max_attempts, created_at, expires_at) VALUES(?,?,?,?,?,?,?,?)",
    id, userId, email, await hashCode(ctx.env, salt, id, code), salt, MAX_TRIES, now(), now() + EMAIL_CODE_TTL);
  if (!live) return { sent: false, email, dev_code: code, note: "SMTP_PASS is not set; local development shows the code here." };
  const m = emailCodeMail(code, name);
  try {
    await sendMail(ctx.env, email, m.subject, m.text, m.html, "ExtraTunnel");
  } catch (e) {
    await run(ctx.env, "DELETE FROM email_challenges WHERE id = ?", id);
    log("email.send_failed", { to: maskEmail(email), error: String((e as Error)?.message || e).slice(0, 80) });
    throw new HttpError(502, "mail_failed", "We could not send the email just now. Try again in a minute.");
  }
  log("email.code_sent", { to: maskEmail(email), user: userId });
  return { sent: true, email, expires_in: EMAIL_CODE_TTL, retry_after: RESEND_AFTER };
}

export async function emailVerify(ctx: Ctx, body: any) {
  const p = requireUser(ctx);
  const code = typeof body.code === "number" ? String(body.code).padStart(6, "0") : body.code;
  if (!isSixDigits(code)) throw new HttpError(400, "bad_code", "`code` must be the 6 digits from the email.");
  const row = await one<ChallengeRow & { email: string }>(ctx.env, "SELECT * FROM email_challenges WHERE user_id = ? ORDER BY created_at DESC LIMIT 1", p.userId);
  if (!row) throw new HttpError(400, "no_pending_email", "There is no email waiting to be confirmed.");
  const tries = await countTry(ctx.env, "email_challenges", row);
  if (!(await codeMatches(ctx.env, row.salt, row.id, code, row.code_hash!))) return wrongCode(ctx.env, "email_challenges", row, tries);
  await markUsed(ctx.env, "email_challenges", row.id);

  const other = await one<any>(ctx.env, "SELECT * FROM users WHERE email = ? AND id != ?", row.email, p.userId);
  if (!other) {
    await run(ctx.env, "UPDATE users SET email = ?, email_verified_at = ? WHERE id = ?", row.email, now(), p.userId);
    const u = publicUser(await one(ctx.env, "SELECT * FROM users WHERE id = ?", p.userId));
    return { email_verified: true, linked: false, user: u };
  }
  // The email already has an account (for example a console sign-in). Proving the email is what the console asks
  // for too, so fold this phone account into it: one person, one account.
  const meRow = await one<any>(ctx.env, "SELECT * FROM users WHERE id = ?", p.userId);
  if (other.phone && other.phone !== meRow.phone) throw new HttpError(409, "email_in_use", "That email already belongs to another ExtraTunnel account with a different phone number.");
  await mergeInto(ctx.env, meRow, other);
  const u = publicUser(await one(ctx.env, "SELECT * FROM users WHERE id = ?", other.id));
  log("email.linked", { user: other.id });
  return { email_verified: true, linked: true, user: u, note: "This email already had an ExtraTunnel account. Your phone is now part of it; your token keeps working." };
}

async function mergeInto(env: Env, from: any, to: any) {
  const toWs = await one<{ workspace_id: string }>(env, "SELECT workspace_id FROM members WHERE user_id = ? ORDER BY created_at LIMIT 1", to.id);
  const solo = await soleWorkspaces(env, from.id);
  const db = env.DB;
  await db.batch([
    db.prepare("DELETE FROM users WHERE id = ?").bind(from.id),
    db.prepare("UPDATE users SET phone = ?, phone_verified_at = ?, name = COALESCE(name, ?), email_verified_at = COALESCE(email_verified_at, ?), last_login_at = ? WHERE id = ?")
      .bind(from.phone, from.phone_verified_at || now(), from.name, now(), now(), to.id),
    db.prepare("UPDATE app_sessions SET user_id = ? WHERE user_id = ?").bind(to.id, from.id),
    db.prepare("UPDATE devices SET user_id = ?, workspace_id = ? WHERE user_id = ?").bind(to.id, toWs?.workspace_id ?? null, from.id),
    db.prepare("UPDATE OR IGNORE number_reports SET user_id = ? WHERE user_id = ?").bind(to.id, from.id),
    db.prepare("DELETE FROM number_reports WHERE user_id = ?").bind(from.id),
    db.prepare("DELETE FROM email_challenges WHERE user_id = ?").bind(from.id),
    db.prepare("DELETE FROM members WHERE user_id = ?").bind(from.id),
  ]);
  for (const ws of solo) await deleteWorkspaceData(env, ws);
}

// ------------------------------------------------------------------ account deletion (Play Store requirement)
const WS_TABLES = ["invites", "api_keys", "policies", "provider_keys", "vaults", "receipts", "audit", "usage", "clients_seen", "subject_requests", "agreements", "members"];

/** Workspaces where this user is the only member. */
async function soleWorkspaces(env: Env, userId: string): Promise<string[]> {
  const rows = await all<{ workspace_id: string; n: number }>(env,
    "SELECT m.workspace_id, (SELECT COUNT(*) FROM members x WHERE x.workspace_id = m.workspace_id) AS n FROM members m WHERE m.user_id = ?", userId);
  return rows.filter((r) => r.n === 1).map((r) => r.workspace_id);
}

async function deleteWorkspaceData(env: Env, wsId: string) {
  const vaults = await all<{ id: string; region: string }>(env, "SELECT id, region FROM vaults WHERE workspace_id = ? AND deleted_at IS NULL", wsId);
  for (const v of vaults) await storeFor(env, v.region, "vault:" + v.id)({ op: "wipe" });
  const db = env.DB;
  await db.batch([
    ...WS_TABLES.map((t) => db.prepare(`DELETE FROM ${t} WHERE workspace_id = ?`).bind(wsId)),
    db.prepare("UPDATE devices SET workspace_id = NULL WHERE workspace_id = ?").bind(wsId),
    db.prepare("DELETE FROM sessions WHERE workspace_id = ?").bind(wsId),
    db.prepare("DELETE FROM workspaces WHERE id = ?").bind(wsId),
  ]);
}

export async function deleteAccount(ctx: Ctx) {
  const p = requireUser(ctx);
  const rows = await all<{ workspace_id: string; role: string; name: string; n: number; owners: number }>(ctx.env,
    `SELECT m.workspace_id, m.role, w.name,
       (SELECT COUNT(*) FROM members x WHERE x.workspace_id = m.workspace_id) AS n,
       (SELECT COUNT(*) FROM members x WHERE x.workspace_id = m.workspace_id AND x.role = 'owner') AS owners
     FROM members m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = ?`, p.userId);
  const blocking = rows.filter((r) => r.n > 1 && r.role === "owner" && r.owners === 1);
  if (blocking.length) {
    throw new HttpError(409, "last_owner", `You are the only owner of ${blocking.map((b) => b.name).join(", ")}. Make someone else an owner in the console first, then delete your account.`,
      { workspaces: blocking.map((b) => b.workspace_id) });
  }
  const u = await one<any>(ctx.env, "SELECT email FROM users WHERE id = ?", p.userId);
  for (const r of rows.filter((r) => r.n === 1)) await deleteWorkspaceData(ctx.env, r.workspace_id);
  const devices = await all<{ id: string }>(ctx.env, "SELECT id FROM devices WHERE user_id = ?", p.userId);
  const db = ctx.env.DB;
  const breachKeys = u?.email ? await Promise.all(["hibp", "xposedornot"].map((pr) => sha256hex("breach|" + pr + "|" + u.email))) : [];
  await db.batch([
    ...devices.map((d) => db.prepare("DELETE FROM device_posture WHERE device_id = ?").bind(d.id)),
    db.prepare("DELETE FROM devices WHERE user_id = ?").bind(p.userId),
    db.prepare("DELETE FROM number_reports WHERE user_id = ?").bind(p.userId),
    db.prepare("DELETE FROM email_challenges WHERE user_id = ?").bind(p.userId),
    db.prepare("DELETE FROM phone_challenges WHERE phone = (SELECT phone FROM users WHERE id = ?)").bind(p.userId),
    ...breachKeys.map((k) => db.prepare("DELETE FROM breach_cache WHERE key_hash = ?").bind(k)),
    db.prepare("DELETE FROM app_sessions WHERE user_id = ?").bind(p.userId),
    db.prepare("DELETE FROM sessions WHERE user_id = ?").bind(p.userId),
    db.prepare("DELETE FROM members WHERE user_id = ?").bind(p.userId),
    db.prepare("DELETE FROM users WHERE id = ?").bind(p.userId),
  ]);
  log("account.deleted", { user: p.userId });
  return { deleted: true, note: "Your account, sessions, devices, reports and personal workspace were deleted." };
}
