// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Accounts: magic-link sign-in (work emails only), console sessions, API keys, workspaces, members, invites.
import { parseRetention } from "./privacy.ts";
import type { Ctx, Env, Principal, Role, Permission, Workspace } from "./env.ts";
import { ROLE_PERMS, ROLES } from "./env.ts";
import { HttpError, newId, now, randomString, safeEqual, str } from "./util.ts";
import { sha256hex } from "./crypto.ts";
import { one, all, run, parseWorkspace, rateLimit, ipKey, checkLimit, planOf } from "./db.ts";
import { mailConfigured, sendMail, signInMail } from "./mail.ts";
import { defaultPolicyBody } from "./policy.ts";

const FREE_MAIL = new Set(("gmail.com googlemail.com yahoo.com yahoo.co.uk yahoo.co.in yahoo.fr yahoo.de ymail.com rocketmail.com " +
  "outlook.com hotmail.com hotmail.co.uk hotmail.fr live.com live.co.uk msn.com icloud.com me.com mac.com aol.com proton.me " +
  "protonmail.com pm.me gmx.com gmx.de gmx.net mail.com yandex.com yandex.ru zoho.com zohomail.com rediffmail.com qq.com 163.com " +
  "126.com sina.com tutanota.com tuta.io hey.com fastmail.com mail.ru web.de inbox.com hushmail.com yopmail.com mailinator.com " +
  "guerrillamail.com tempmail.com 10minutemail.com sharklasers.com duck.com att.net comcast.net verizon.net btinternet.com " +
  "orange.fr free.fr laposte.net libero.it t-online.de seznam.cz naver.com daum.net hanmail.net").split(" "));

export function normalizeEmail(raw: unknown): string {
  const email = str(raw, "email", { max: 254 }).trim().toLowerCase();
  if (!/^[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,24}$/.test(email)) throw new HttpError(400, "bad_email", "That does not look like an email address.");
  return email;
}

export function isWorkEmail(email: string): boolean {
  const domain = email.split("@")[1] || "";
  if (FREE_MAIL.has(domain)) return false;
  return !/^(yahoo|hotmail|outlook|live|gmx|yandex|aol)\./.test(domain);
}

const SESSION_DAYS = 14;
const COOKIE = "et_session";

// ------------------------------------------------------------------ magic links
export async function startSignIn(ctx: Ctx, body: any): Promise<Record<string, unknown>> {
  const email = normalizeEmail(body.email);
  await rateLimit(ctx.env, "auth-ip:" + (await ipKey(ctx.ip)), 10, 600);
  await rateLimit(ctx.env, "auth-email:" + (await sha256hex(email)).slice(0, 24), 4, 600);
  if (!isWorkEmail(email)) throw new HttpError(400, "work_email_required", "Please use your work email. Personal inboxes (Gmail, Outlook, Yahoo and similar) are not accepted.");
  return issueLink(ctx, email, null);
}

async function issueLink(ctx: Ctx, email: string, inviteId: string | null, workspaceName?: string): Promise<Record<string, unknown>> {
  const token = randomString(40);
  await run(ctx.env, "INSERT INTO login_tokens(token_hash, email, invite_id, created_at, expires_at) VALUES(?,?,?,?,?)",
    await sha256hex(token), email, inviteId, now(), now() + 15 * 60);
  const origin = consoleOrigin(ctx);
  const link = `${origin}/signin#token=${token}`;
  if (mailConfigured(ctx.env)) {
    const m = signInMail(link, workspaceName);
    try {
      await sendMail(ctx.env, email, m.subject, m.text, m.html);
    } catch {
      throw new HttpError(502, "mail_failed", "We could not send the email just now. Try again in a minute.");
    }
    return { sent: true, email };
  }
  if (ctx.env.DEV === "1") return { sent: false, email, dev_link: link, note: "SMTP_PASS is not set; local development shows the link here." };
  throw new HttpError(503, "mail_not_configured", "Email sign-in is not switched on for this deployment yet (SMTP_PASS is missing).");
}

export function consoleOrigin(ctx: Ctx): string {
  if (ctx.env.DEV === "1" && ctx.env.DEV_ORIGIN) return ctx.env.DEV_ORIGIN;
  if (ctx.env.DEV === "1" || ctx.url.hostname.endsWith("workers.dev") || ctx.url.hostname === "localhost" || ctx.url.hostname === "127.0.0.1") return ctx.url.origin;
  return ctx.env.CONSOLE_ORIGIN || ctx.url.origin;
}

export async function verifySignIn(ctx: Ctx, body: any): Promise<{ user: any; workspace: Workspace; cookie: string }> {
  const token = str(body.token, "token", { max: 100 });
  await rateLimit(ctx.env, "verify-ip:" + (await ipKey(ctx.ip)), 20, 600);
  const hash = await sha256hex(token);
  const row = await one<any>(ctx.env, "SELECT * FROM login_tokens WHERE token_hash = ?", hash);
  if (!row || !safeEqual(row.token_hash, hash) || row.used_at || row.expires_at < now()) {
    throw new HttpError(400, "link_expired", "This sign-in link has expired or was already used. Ask for a new one.");
  }
  const used = await run(ctx.env, "UPDATE login_tokens SET used_at = ? WHERE token_hash = ? AND used_at IS NULL", now(), hash);
  if (!used) throw new HttpError(400, "link_expired", "This sign-in link was already used.");

  let user = await one<any>(ctx.env, "SELECT * FROM users WHERE email = ?", row.email);
  if (!user) {
    user = { id: newId("usr"), email: row.email, name: null, created_at: now() };
    await run(ctx.env, "INSERT INTO users(id, email, email_verified_at, created_at, last_login_at) VALUES(?,?,?,?,?)", user.id, user.email, now(), now(), now());
  } else {
    // an emailed link proves the address
    await run(ctx.env, "UPDATE users SET last_login_at = ?, email_verified_at = COALESCE(email_verified_at, ?) WHERE id = ?", now(), now(), user.id);
  }

  let wsId: string | null = null;
  if (row.invite_id) {
    const inv = await one<any>(ctx.env, "SELECT * FROM invites WHERE id = ? AND accepted_at IS NULL AND expires_at > ?", row.invite_id, now());
    if (inv && inv.email === row.email) {
      await run(ctx.env, "INSERT OR IGNORE INTO members(workspace_id, user_id, role, created_at) VALUES(?,?,?,?)", inv.workspace_id, user.id, inv.role, now());
      await run(ctx.env, "UPDATE invites SET accepted_at = ? WHERE id = ?", now(), inv.id);
      wsId = inv.workspace_id;
    }
  }
  if (!wsId) {
    const m = await one<any>(ctx.env, "SELECT workspace_id FROM members WHERE user_id = ? ORDER BY created_at LIMIT 1", user.id);
    wsId = m?.workspace_id ?? null;
  }
  if (!wsId) wsId = (await createWorkspace(ctx.env, user.id, defaultWorkspaceName(row.email), "us")).id;

  const sid = randomString(40);
  await run(ctx.env, "INSERT INTO sessions(id_hash, user_id, workspace_id, created_at, expires_at) VALUES(?,?,?,?,?)",
    await sha256hex(sid), user.id, wsId, now(), now() + SESSION_DAYS * 86400);
  const ws = parseWorkspace(await one(ctx.env, "SELECT * FROM workspaces WHERE id = ?", wsId));
  const secure = ctx.url.protocol === "https:" ? "; Secure" : "";
  const cookie = `${COOKIE}=${sid}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${SESSION_DAYS * 86400}${secure}`;
  return { user: { id: user.id, email: user.email }, workspace: ws, cookie };
}

function defaultWorkspaceName(email: string): string {
  const d = email.split("@")[1].split(".")[0];
  return d.charAt(0).toUpperCase() + d.slice(1);
}

export async function createWorkspace(env: Env, userId: string, name: string, region: string): Promise<Workspace> {
  const id = newId("ws", 12);
  const settings = { onboarding: {}, allowed_origins: [] as string[] };
  await env.DB.batch([
    env.DB.prepare("INSERT INTO workspaces(id, name, plan, region, settings, created_by, created_at) VALUES(?,?,?,?,?,?,?)")
      .bind(id, name.slice(0, 80), "free", region, JSON.stringify(settings), userId, now()),
    env.DB.prepare("INSERT INTO members(workspace_id, user_id, role, created_at) VALUES(?,?,?,?)").bind(id, userId, "owner", now()),
    env.DB.prepare("INSERT INTO policies(id, workspace_id, name, preset, body, is_default, created_at, updated_at) VALUES(?,?,?,?,?,1,?,?)")
      .bind(newId("pol", 12), id, "Default", null, JSON.stringify(defaultPolicyBody()), now(), now()),
  ]);
  return { id, name, plan: "free", region, settings, created_at: now() };
}

export function sessionCookie(req: Request): string | null {
  const c = req.headers.get("cookie") || "";
  const m = new RegExp(`(?:^|;\\s*)${COOKIE}=([A-Za-z0-9]+)`).exec(c);
  return m ? m[1] : null;
}

export const clearCookie = `${COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0`;

export async function principalFromSession(ctx: Ctx): Promise<Principal | null> {
  const sid = sessionCookie(ctx.req);
  if (!sid) return null;
  const hash = await sha256hex(sid);
  const s = await one<any>(ctx.env, "SELECT s.*, u.email FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.id_hash = ? AND s.expires_at > ?", hash, now());
  if (!s) return null;
  const want = ctx.req.headers.get("x-workspace") || s.workspace_id;
  let m = await one<any>(ctx.env, "SELECT m.role, w.* FROM members m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = ? AND m.workspace_id = ?", s.user_id, want);
  if (!m) m = await one<any>(ctx.env, "SELECT m.role, w.* FROM members m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = ? ORDER BY m.created_at LIMIT 1", s.user_id);
  if (!m) return null;
  return { kind: "user", id: s.user_id, userId: s.user_id, label: s.email, role: m.role, ws: parseWorkspace(m), sessionHash: hash };
}

// ------------------------------------------------------------------ API keys
export function bearer(req: Request): string | null {
  const h = req.headers.get("authorization") || "";
  const m = /^Bearer\s+(\S+)$/i.exec(h);
  if (m && m[1].startsWith("et_")) return m[1];
  // x-et-key lets tools that already send a provider key in x-api-key or Authorization add ours
  // (Claude Code: ANTHROPIC_CUSTOM_HEADERS="x-et-key: et_live_…").
  for (const h of ["x-et-key", "x-api-key", "x-extratunnel-key"]) {
    const x = (req.headers.get(h) || "").trim();
    if (x.startsWith("et_")) return x;
  }
  return null;
}

export async function principalFromKey(ctx: Ctx, key: string): Promise<Principal> {
  if (!/^et_(live|test)_[A-Za-z0-9]{24,64}$/.test(key)) throw new HttpError(401, "invalid_key", "API key is not valid.");
  const hash = await sha256hex(key);
  const k = await one<any>(ctx.env, "SELECT k.*, w.id AS wid, w.name AS wname, w.plan, w.region, w.settings, w.created_at AS wcreated FROM api_keys k JOIN workspaces w ON w.id = k.workspace_id WHERE k.hash = ?", hash);
  if (!k || !safeEqual(k.hash, hash)) throw new HttpError(401, "invalid_key", "API key is not valid.");
  if (k.revoked_at) throw new HttpError(401, "key_revoked", "This API key was revoked.");
  if (!k.last_used_at || now() - k.last_used_at > 60) ctx.exec.waitUntil(run(ctx.env, "UPDATE api_keys SET last_used_at = ? WHERE id = ?", now(), k.id));
  const ws = parseWorkspace({ id: k.wid, name: k.wname, plan: k.plan, region: k.region, settings: k.settings, created_at: k.wcreated });
  return { kind: "key", id: k.id, label: k.name, role: k.role as Role, ws };
}

export function require(p: Principal | undefined, perm: Permission): Principal {
  if (!p) throw new HttpError(401, "unauthorized", "Sign in or send an API key (Authorization: Bearer et_live_…).");
  if (!ROLE_PERMS[p.role]?.has(perm)) throw new HttpError(403, "forbidden", `Your role (${p.role}) cannot do this (${perm}).`);
  return p;
}

export async function createKey(ctx: Ctx, body: any) {
  const p = require(ctx.principal, "keys.manage");
  const name = str(body.name || "API key", "name", { max: 60 });
  const role: Role = body.role && ["admin", "developer", "auditor"].includes(body.role) ? body.role : "developer";
  const active = (await one<{ n: number }>(ctx.env, "SELECT COUNT(*) AS n FROM api_keys WHERE workspace_id = ? AND revoked_at IS NULL", p.ws.id))!.n;
  checkLimit(p.ws, "api_keys", active);
  const key = "et_live_" + randomString(32, "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789");
  const id = newId("key", 12);
  await run(ctx.env, "INSERT INTO api_keys(id, workspace_id, name, prefix, hash, role, created_by, created_at) VALUES(?,?,?,?,?,?,?,?)",
    id, p.ws.id, name, key.slice(0, 12), await sha256hex(key), role, p.label, now());
  ctx.auditTarget = id;
  return { id, name, role, prefix: key.slice(0, 12), key, created_at: now(), note: "Copy this key now. It is shown only once." };
}

export async function listKeys(ctx: Ctx) {
  const p = require(ctx.principal, "keys.manage");
  const rows = await all(ctx.env, "SELECT id, name, prefix, role, created_by, created_at, last_used_at, revoked_at FROM api_keys WHERE workspace_id = ? ORDER BY created_at DESC", p.ws.id);
  return { data: rows };
}

export async function revokeKey(ctx: Ctx, id: string) {
  const p = require(ctx.principal, "keys.manage");
  const n = await run(ctx.env, "UPDATE api_keys SET revoked_at = ? WHERE id = ? AND workspace_id = ? AND revoked_at IS NULL", now(), id, p.ws.id);
  if (!n) throw new HttpError(404, "not_found", "No active key with that id.");
  ctx.auditTarget = id;
  return { id, revoked: true };
}

// ------------------------------------------------------------------ workspaces and members
export async function myWorkspaces(ctx: Ctx) {
  const p = ctx.principal!;
  if (p.kind !== "user") return { data: [{ id: p.ws.id, name: p.ws.name, role: p.role, plan: p.ws.plan, region: p.ws.region }] };
  const rows = await all(ctx.env, "SELECT w.id, w.name, w.plan, w.region, m.role FROM members m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = ? ORDER BY w.created_at", p.userId);
  return { data: rows };
}

export async function newWorkspace(ctx: Ctx, body: any) {
  const p = ctx.principal!;
  if (p.kind !== "user") throw new HttpError(403, "forbidden", "Workspaces are created from the console.");
  const owned = (await one<{ n: number }>(ctx.env, "SELECT COUNT(*) AS n FROM members WHERE user_id = ? AND role = 'owner'", p.userId))!.n;
  if (owned >= 5) throw new HttpError(402, "plan_limit", "You can own up to 5 workspaces.");
  const region = REGION_IDS.includes(body.region) ? body.region : "us";
  const ws = await createWorkspace(ctx.env, p.userId!, str(body.name, "name", { max: 80 }), region);
  await run(ctx.env, "UPDATE sessions SET workspace_id = ? WHERE id_hash = ?", ws.id, p.sessionHash);
  return ws;
}

export async function switchWorkspace(ctx: Ctx, body: any) {
  const p = ctx.principal!;
  const m = await one(ctx.env, "SELECT 1 FROM members WHERE user_id = ? AND workspace_id = ?", p.userId, body.workspace_id);
  if (!m) throw new HttpError(404, "not_found", "You are not a member of that workspace.");
  await run(ctx.env, "UPDATE sessions SET workspace_id = ? WHERE id_hash = ?", body.workspace_id, p.sessionHash);
  return { workspace_id: body.workspace_id };
}

export const REGION_IDS = ["us", "eu", "uk", "in", "sg", "au", "jp", "ca", "br", "ae"];

export async function updateWorkspace(ctx: Ctx, body: any) {
  const p = require(ctx.principal, "settings.write");
  const ws = p.ws;
  const name = body.name !== undefined ? str(body.name, "name", { max: 80 }) : ws.name;
  const region = body.region !== undefined ? (REGION_IDS.includes(body.region) ? body.region : ws.region) : ws.region;
  const settings = { ...ws.settings };
  if (Array.isArray(body.allowed_origins)) settings.allowed_origins = body.allowed_origins.filter((o: unknown) => typeof o === "string" && /^https:\/\/[a-z0-9.-]+(:\d+)?$/i.test(o)).slice(0, 20);
  if (body.onboarding && typeof body.onboarding === "object") settings.onboarding = { ...(settings.onboarding || {}), ...body.onboarding };
  if (body.retention !== undefined) settings.retention = parseRetention(body.retention);
  if (body.region_pinned !== undefined) settings.region_pinned = body.region_pinned === true;
  if (body.session_ttl_hours !== undefined) settings.session_ttl_hours = Math.max(1, Math.min(24 * planOf(ws).limits.session_days, +body.session_ttl_hours || 24));
  await run(ctx.env, "UPDATE workspaces SET name = ?, region = ?, settings = ? WHERE id = ?", name, region, JSON.stringify(settings), ws.id);
  return { id: ws.id, name, region, settings, plan: ws.plan };
}

export async function listMembers(ctx: Ctx) {
  const p = ctx.principal!;
  const members = await all(ctx.env, "SELECT u.id, u.email, m.role, m.created_at, u.last_login_at FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = ? ORDER BY m.created_at", p.ws.id);
  const invites = ROLE_PERMS[p.role].has("team.manage")
    ? await all(ctx.env, "SELECT id, email, role, created_at, expires_at FROM invites WHERE workspace_id = ? AND accepted_at IS NULL AND expires_at > ? ORDER BY created_at DESC", p.ws.id, now())
    : [];
  return { data: members, invites };
}

export async function invite(ctx: Ctx, body: any) {
  const p = require(ctx.principal, "team.manage");
  const email = normalizeEmail(body.email);
  const role: Role = ROLES.includes(body.role) && body.role !== "owner" ? body.role : "developer";
  const count = (await one<{ n: number }>(ctx.env, "SELECT (SELECT COUNT(*) FROM members WHERE workspace_id = ?) + (SELECT COUNT(*) FROM invites WHERE workspace_id = ? AND accepted_at IS NULL AND expires_at > ?) AS n", p.ws.id, p.ws.id, now()))!.n;
  checkLimit(p.ws, "members", count);
  const existing = await one(ctx.env, "SELECT 1 FROM members m JOIN users u ON u.id = m.user_id WHERE m.workspace_id = ? AND u.email = ?", p.ws.id, email);
  if (existing) throw new HttpError(409, "already_member", "That person is already in this workspace.");
  await rateLimit(ctx.env, "invite:" + p.ws.id, 30, 3600);
  const id = newId("inv", 12);
  await run(ctx.env, "INSERT INTO invites(id, workspace_id, email, role, token_hash, invited_by, created_at, expires_at) VALUES(?,?,?,?,?,?,?,?)",
    id, p.ws.id, email, role, await sha256hex(randomString(40)), p.label, now(), now() + 7 * 86400);
  ctx.auditTarget = email;
  let delivery: Record<string, unknown> = {};
  try {
    delivery = await issueLink(ctx, email, id, p.ws.name);
  } catch (e) {
    if (!(e instanceof HttpError) || e.code !== "mail_not_configured") throw e;
    delivery = { sent: false, note: "Email is not switched on yet; the person can sign in at the console with this address and accept from there once email is set up." };
  }
  return { id, email, role, ...delivery };
}

export async function setRole(ctx: Ctx, userId: string, body: any) {
  const p = require(ctx.principal, "team.manage");
  const role = body.role as Role;
  if (!ROLES.includes(role)) throw new HttpError(400, "bad_role", "Role must be owner, admin, developer or auditor.");
  if (role === "owner" && p.role !== "owner") throw new HttpError(403, "forbidden", "Only an owner can make someone an owner.");
  const target = await one<any>(ctx.env, "SELECT role FROM members WHERE workspace_id = ? AND user_id = ?", p.ws.id, userId);
  if (!target) throw new HttpError(404, "not_found", "No such member.");
  if (target.role === "owner" && p.role !== "owner") throw new HttpError(403, "forbidden", "Only an owner can change an owner.");
  if (target.role === "owner" && role !== "owner") await mustKeepOwner(ctx.env, p.ws.id);
  await run(ctx.env, "UPDATE members SET role = ? WHERE workspace_id = ? AND user_id = ?", role, p.ws.id, userId);
  ctx.auditTarget = userId;
  return { user_id: userId, role };
}

async function mustKeepOwner(env: Env, wsId: string) {
  const owners = (await one<{ n: number }>(env, "SELECT COUNT(*) AS n FROM members WHERE workspace_id = ? AND role = 'owner'", wsId))!.n;
  if (owners <= 1) throw new HttpError(409, "last_owner", "A workspace needs at least one owner.");
}

export async function removeMember(ctx: Ctx, userId: string) {
  const p = require(ctx.principal, "team.manage");
  const target = await one<any>(ctx.env, "SELECT role FROM members WHERE workspace_id = ? AND user_id = ?", p.ws.id, userId);
  if (!target) throw new HttpError(404, "not_found", "No such member.");
  if (target.role === "owner") { if (p.role !== "owner") throw new HttpError(403, "forbidden", "Only an owner can remove an owner."); await mustKeepOwner(ctx.env, p.ws.id); }
  await run(ctx.env, "DELETE FROM members WHERE workspace_id = ? AND user_id = ?", p.ws.id, userId);
  await run(ctx.env, "DELETE FROM sessions WHERE user_id = ? AND workspace_id = ?", userId, p.ws.id);
  ctx.auditTarget = userId;
  return { user_id: userId, removed: true };
}

export async function cancelInvite(ctx: Ctx, id: string) {
  const p = require(ctx.principal, "team.manage");
  const n = await run(ctx.env, "DELETE FROM invites WHERE id = ? AND workspace_id = ? AND accepted_at IS NULL", id, p.ws.id);
  if (!n) throw new HttpError(404, "not_found", "No open invite with that id.");
  return { id, cancelled: true };
}

export async function signOut(ctx: Ctx) {
  const sid = sessionCookie(ctx.req);
  if (sid) await run(ctx.env, "DELETE FROM sessions WHERE id_hash = ?", await sha256hex(sid));
  return { signed_out: true };
}
