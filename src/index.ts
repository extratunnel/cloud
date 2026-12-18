// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// ExtraTunnel Cloud: one Worker. api.extratunnel.ai serves the API and MCP; console.extratunnel.ai serves the
// console (static files) plus the same API with cookie sessions. Other hosts (workers.dev, localhost) serve both.
import type { Ctx, Env, Exec } from "./env.ts";
import { HttpError, json, errorResponse, readJson } from "./util.ts";
import { audit, run } from "./db.ts";
import * as A from "./auth.ts";
import * as V from "./vault.ts";
import * as G from "./gateway.ts";
import * as P from "./policies.ts";
import * as API from "./api.ts";
import { mcpHandler } from "./mcp.ts";
import * as PR from "./protection.ts";
import * as PV from "./privacy.ts";
import { complianceOverview, complianceReport } from "./compliance.ts";
import { verifyReceipt, listReceipts } from "./receipts.ts";
import { receiptKeys } from "./crypto.ts";
import { mailConfigured } from "./mail.ts";
import { ROLE_PERMS } from "./env.ts";
import { PRESETS } from "./policy.ts";
import { now } from "./util.ts";
import * as AA from "./appauth.ts";
import * as D from "./devices.ts";
import * as I from "./intel.ts";
import { breachEmail } from "./breach.ts";

export { VaultStore } from "./vault.ts";

type Handler = (ctx: Ctx) => Promise<unknown>;
interface Route { method: string; rx: RegExp; keys: string[]; handler: Handler; auth: boolean; action?: string; gateway?: G.Provider }

const routes: Route[] = [];
function route(method: string, path: string, handler: Handler, opts: { auth?: boolean; action?: string; gateway?: G.Provider } = {}) {
  const keys: string[] = [];
  const rx = new RegExp("^" + path.replace(/:(\w+)/g, (_m, k) => { keys.push(k); return "([^/]+)"; }) + "/?$");
  routes.push({ method, rx, keys, handler, auth: opts.auth !== false, action: opts.action, gateway: opts.gateway });
}

const body = (ctx: Ctx) => readJson<any>(ctx.req);

// ------------------------------------------------------------------ public
route("GET", "/healthz", async () => ({ ok: true }), { auth: false });
route("GET", "/v1", async () => ({ name: "ExtraTunnel Cloud API", docs: "https://extratunnel.ai/docs", version: "2026-12-14" }), { auth: false });
route("GET", "/v1/entity-types", async () => API.entityTypes(), { auth: false });
route("GET", "/v1/policies/presets", async () => ({ data: PRESETS.map((p) => ({ id: p.id, name: p.name, region: p.region, summary: p.summary })) }), { auth: false });
route("GET", "/v1/receipts/public-key", async (ctx) => { const k = await receiptKeys(ctx.env.RECEIPT_SIGNING_KEY); return { key_id: k.keyId, algorithm: "Ed25519", public_key: k.pubB64 }; }, { auth: false });
route("POST", "/v1/demo/redact", API.demoRedact, { auth: false });
route("POST", "/auth/start", async (ctx) => A.startSignIn(ctx, await body(ctx)), { auth: false });
route("POST", "/auth/signout", A.signOut, { auth: false });

// ------------------------------------------------------------------ app sign-in (AUTH.md)
route("POST", "/v1/auth/phone/start", async (ctx) => AA.phoneStart(ctx, await body(ctx)), { auth: false });
route("POST", "/v1/auth/phone/verify", async (ctx) => AA.phoneVerify(ctx, await body(ctx)), { auth: false });
route("POST", "/v1/auth/profile", async (ctx) => AA.profile(ctx, await body(ctx)), { action: "auth.profile" });
route("POST", "/v1/auth/email/verify", async (ctx) => AA.emailVerify(ctx, await body(ctx)), { action: "auth.email_verify" });
route("POST", "/v1/auth/email/resend", AA.resendEmail);
route("POST", "/v1/auth/logout", AA.logout);
route("DELETE", "/v1/me", AA.deleteAccount);

// ------------------------------------------------------------------ threat intel (INTEL_SOURCES.md)
route("GET", "/v1/intel/domains", I.domainsList, { auth: false });
route("GET", "/v1/intel/sources", I.intelSources, { auth: false });
route("GET", "/v1/intel/domain/:name", (ctx) => I.domainVerdict(ctx, ctx.params.name), { auth: false });
route("GET", "/v1/intel/number/:e164", (ctx) => I.numberLookup(ctx, ctx.params.e164), { auth: false });
route("POST", "/v1/intel/number/report", async (ctx) => I.numberReport(ctx, await body(ctx)));
route("POST", "/v1/breach/email", async (ctx) => breachEmail(ctx, await body(ctx)));

// ------------------------------------------------------------------ account
route("GET", "/v1/me", async (ctx) => {
  const p = ctx.principal!;
  const out: Record<string, unknown> = { kind: p.kind, id: p.id, label: p.label, role: p.role, permissions: [...ROLE_PERMS[p.role]], workspace: p.ws,
    workspaces: (await A.myWorkspaces(ctx)).data, email_enabled: mailConfigured(ctx.env) };
  if (p.kind === "user" && p.userId) Object.assign(out, await AA.me(ctx));
  return out;
});
route("POST", "/v1/workspaces", async (ctx) => A.newWorkspace(ctx, await body(ctx)), { action: "workspace.create" });
route("POST", "/v1/workspaces/switch", async (ctx) => A.switchWorkspace(ctx, await body(ctx)), { action: "workspace.switch" });
route("PATCH", "/v1/workspace", async (ctx) => A.updateWorkspace(ctx, await body(ctx)), { action: "settings.update" });
route("GET", "/v1/keys", A.listKeys);
route("POST", "/v1/keys", async (ctx) => A.createKey(ctx, await body(ctx)), { action: "key.create" });
route("DELETE", "/v1/keys/:id", (ctx) => A.revokeKey(ctx, ctx.params.id), { action: "key.revoke" });
route("GET", "/v1/members", A.listMembers);
route("POST", "/v1/members/invite", async (ctx) => A.invite(ctx, await body(ctx)), { action: "member.invite" });
route("PATCH", "/v1/members/:id", async (ctx) => A.setRole(ctx, ctx.params.id, await body(ctx)), { action: "member.role" });
route("DELETE", "/v1/members/:id", (ctx) => A.removeMember(ctx, ctx.params.id), { action: "member.remove" });
route("DELETE", "/v1/invites/:id", (ctx) => A.cancelInvite(ctx, ctx.params.id), { action: "member.invite_cancel" });

// ------------------------------------------------------------------ the switch
route("GET", "/v1/protection", (ctx) => PR.getProtection(ctx));
route("PUT", "/v1/protection", async (ctx) => PR.setProtection(ctx, await body(ctx)), { action: "protection.update" });

// ------------------------------------------------------------------ data protection
route("POST", "/v1/detect", API.detectHandler, { action: "detect" });
route("POST", "/v1/redact", API.redactHandler, { action: "redact" });
route("POST", "/v1/reidentify", API.reidentifyHandler, { action: "reidentify" });
route("POST", "/v1/guard/tool-call", (ctx) => API.guardHandler(ctx), { action: "guard.tool_call" });
route("POST", "/v1/files/redact", API.fileHandler, { action: "files.redact" });

route("GET", "/v1/vaults", V.listVaults);
route("POST", "/v1/vaults", async (ctx) => {
  const ws = ctx.principal!.ws;
  const allowed = (await P.loadPolicy(ctx)).body.regions_allowed;
  return V.createVault(ctx, await body(ctx), ws.settings.region_pinned ? allowed.filter((r) => r === ws.region) : allowed);
}, { action: "vault.create" });
route("GET", "/v1/vaults/:id", (ctx) => V.getVault(ctx, ctx.params.id));
route("DELETE", "/v1/vaults/:id", (ctx) => V.deleteVault(ctx, ctx.params.id), { action: "vault.delete" });
route("POST", "/v1/vaults/:id/records", async (ctx) => V.insertRecords(ctx, ctx.params.id, await body(ctx)), { action: "vault.insert" });
route("GET", "/v1/vaults/:id/records/:rid", (ctx) => V.getRecord(ctx, ctx.params.id, ctx.params.rid), { action: "vault.read" });
route("DELETE", "/v1/vaults/:id/records/:rid", (ctx) => V.deleteRecord(ctx, ctx.params.id, ctx.params.rid), { action: "vault.record_delete" });
route("POST", "/v1/vaults/:id/tokenize", async (ctx) => V.tokenize(ctx, ctx.params.id, await body(ctx)), { action: "vault.tokenize" });
route("POST", "/v1/vaults/:id/detokenize", async (ctx) => V.detokenize(ctx, ctx.params.id, await body(ctx)), { action: "vault.detokenize" });

// ------------------------------------------------------------------ gateway
route("POST", "/v1/gateway/openai/chat/completions", (ctx) => G.gatewayCall(ctx, "openai", "chat"), { action: "gateway.openai.chat", gateway: "openai" });
route("POST", "/v1/gateway/openai/responses", (ctx) => G.gatewayCall(ctx, "openai", "responses"), { action: "gateway.openai.responses", gateway: "openai" });
route("POST", "/v1/gateway/anthropic/messages", (ctx) => G.gatewayCall(ctx, "anthropic", "messages"), { action: "gateway.anthropic.messages", gateway: "anthropic" });
route("POST", "/v1/gateway/anthropic/v1/messages", (ctx) => G.gatewayCall(ctx, "anthropic", "messages"), { action: "gateway.anthropic.messages", gateway: "anthropic" });
route("POST", "/v1/gateway/anthropic/messages/count_tokens", (ctx) => G.gatewayCall(ctx, "anthropic", "count_tokens"), { action: "gateway.anthropic.count_tokens", gateway: "anthropic" });
route("POST", "/v1/gateway/anthropic/v1/messages/count_tokens", (ctx) => G.gatewayCall(ctx, "anthropic", "count_tokens"), { action: "gateway.anthropic.count_tokens", gateway: "anthropic" });
route("GET", "/v1/gateway/models", (ctx) => G.gatewayModels(ctx, (ctx.url.searchParams.get("provider") as G.Provider) || undefined), { action: "gateway.models" });
route("GET", "/v1/gateway/openai/models", (ctx) => G.gatewayModels(ctx, "openai"), { action: "gateway.models", gateway: "openai" });
route("GET", "/v1/gateway/anthropic/v1/models", (ctx) => G.gatewayModels(ctx, "anthropic"), { action: "gateway.models", gateway: "anthropic" });
route("GET", "/v1/gateway/anthropic/models", (ctx) => G.gatewayModels(ctx, "anthropic"), { action: "gateway.models", gateway: "anthropic" });
route("GET", "/v1/provider-keys", G.listProviderKeys);
route("PUT", "/v1/provider-keys/:provider", async (ctx) => G.setProviderKey(ctx, ctx.params.provider, await body(ctx)), { action: "provider_key.set" });
route("DELETE", "/v1/provider-keys/:provider", (ctx) => G.deleteProviderKey(ctx, ctx.params.provider), { action: "provider_key.delete" });

// ------------------------------------------------------------------ governance
route("GET", "/v1/policies", P.listPolicies);
route("POST", "/v1/policies", async (ctx) => P.savePolicy(ctx, null, await body(ctx)), { action: "policy.create" });
route("PUT", "/v1/policies/:id", async (ctx) => P.savePolicy(ctx, ctx.params.id, await body(ctx)), { action: "policy.update" });
route("DELETE", "/v1/policies/:id", (ctx) => P.deletePolicy(ctx, ctx.params.id), { action: "policy.delete" });
route("GET", "/v1/compliance", complianceOverview);
route("GET", "/v1/compliance/:id/report", (ctx) => complianceReport(ctx, ctx.params.id), { action: "compliance.report" });
route("GET", "/v1/audit", API.auditList);
route("GET", "/v1/privacy/requests", PV.listSubjectRequests);
route("POST", "/v1/privacy/requests", async (ctx) => PV.subjectRequest(ctx, await body(ctx)), { action: "privacy.subject_request" });
route("POST", "/v1/privacy/retention/run", PV.runRetention, { action: "privacy.retention_run" });
route("GET", "/v1/agreements", PV.listAgreements);
route("POST", "/v1/agreements/:kind", async (ctx) => PV.agreement(ctx, ctx.params.kind, await body(ctx)), { action: "agreement.create" });
route("GET", "/v1/audit/export", API.auditCsv, { action: "audit.export" });
route("GET", "/v1/receipts", listReceipts);
route("GET", "/v1/receipts/:id/verify", (ctx) => verifyReceipt(ctx.env, ctx.principal!.ws.id, ctx.params.id), { action: "receipt.verify" });
route("GET", "/v1/usage", API.usageHandler);
route("GET", "/v1/stats", API.statsHandler);
route("GET", "/v1/devices", async (ctx) => {
  const p = ctx.principal!;
  const out: Record<string, unknown> = p.kind === "user" && p.userId ? { data: await D.listMyDevices(ctx) } : { data: [] };
  if (ROLE_PERMS[p.role]?.has("usage.read")) Object.assign(out, await API.devicesHandler(ctx), { devices: await D.workspaceDevices(ctx, p.ws.id) });
  return out;
});
route("POST", "/v1/devices", async (ctx) => D.registerDevice(ctx, await body(ctx)), { action: "device.register" });
route("POST", "/v1/devices/:id/posture", async (ctx) => D.reportPosture(ctx, ctx.params.id, await body(ctx)));
route("DELETE", "/v1/devices/:id", (ctx) => D.deleteDevice(ctx, ctx.params.id), { action: "device.delete" });
route("POST", "/v1/devices/enrollment-token", API.newEnrollToken, { action: "device.enrollment_token" });
route("POST", "/v1/devices/enroll", async () => { throw new HttpError(501, "planned", "Device enrolment is planned. The desktop and phone apps do not connect to ExtraTunnel Cloud yet."); }, { auth: false });

// ------------------------------------------------------------------ CORS and headers
const STATIC_ORIGINS = ["https://console.extratunnel.ai", "https://extratunnel.ai", "https://www.extratunnel.ai"];
const staticOrigin = (origin: string) => STATIC_ORIGINS.includes(origin) || /^http:\/\/(localhost|127\.0\.0\.1)(:\d+)?$/.test(origin);
function allowedOrigin(ctx: Ctx, origin: string | null): boolean {
  if (!origin) return false;
  if (staticOrigin(origin)) return true;
  const list: string[] = ctx.principal?.ws.settings.allowed_origins || [];
  return list.includes(origin);
}

function withCors(ctx: Ctx, res: Response): Response {
  const origin = ctx.req.headers.get("origin");
  if (!origin || !allowedOrigin(ctx, origin)) return res;
  const h = new Headers(res.headers);
  h.set("access-control-allow-origin", origin);
  h.set("access-control-expose-headers", "x-extratunnel-receipt, x-extratunnel-sealed, x-request-id");
  h.append("vary", "origin");
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

const SECURITY_HEADERS: Record<string, string> = {
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
  "x-frame-options": "DENY",
  "strict-transport-security": "max-age=31536000; includeSubDomains",
  "permissions-policy": "camera=(), microphone=(), geolocation=()",
};
const CSP = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

function secure(res: Response, html = false): Response {
  const h = new Headers(res.headers);
  for (const [k, v] of Object.entries(SECURITY_HEADERS)) if (!h.has(k)) h.set(k, v);
  if (html) h.set("content-security-policy", CSP);
  return new Response(res.body, { status: res.status, statusText: res.statusText, headers: h });
}

// ------------------------------------------------------------------ dispatch
function hostKind(url: URL): "api" | "console" | "both" {
  if (url.hostname.startsWith("api.")) return "api";
  if (url.hostname.startsWith("console.")) return "console";
  return "both";
}

async function authenticate(ctx: Ctx, kind: "api" | "console" | "both"): Promise<void> {
  const appToken = AA.appToken(ctx.req);
  if (appToken) { ctx.principal = await AA.principalFromAppToken(ctx, appToken); return; }
  const key = A.bearer(ctx.req);
  if (key) { ctx.principal = await A.principalFromKey(ctx, key); return; }
  if (kind === "api") return; // cookies are not accepted on the API host
  const p = await A.principalFromSession(ctx);
  if (!p) return;
  if (!["GET", "HEAD", "OPTIONS"].includes(ctx.req.method) && ctx.req.headers.get("x-et-csrf") !== "1") {
    throw new HttpError(403, "csrf", "Missing x-et-csrf header.");
  }
  ctx.principal = p;
}

export async function handle(req: Request, env: Env, exec: Exec): Promise<Response> {
  const url = new URL(req.url);
  // wrangler dev rewrites the URL to the first route's host, so local development serves both the API and the console
  const kind = env.DEV === "1" && env.DEV_ORIGIN ? "both" : hostKind(url);
  const ctx: Ctx = { env, req, url, exec, ip: req.headers.get("cf-connecting-ip") || "0.0.0.0", host: kind === "api" ? "api" : "console", params: {}, started: Date.now() };
  const path = url.pathname;
  const isApi = path === "/v1" || path.startsWith("/v1/") || path.startsWith("/auth/") || path === "/mcp" || path === "/healthz";

  if (req.method === "OPTIONS" && isApi) {
    const origin = req.headers.get("origin");
    // the app endpoints (phone sign-in, devices, intel, breach) are for the native apps: browsers only from our own origins
    const appPath = /^\/v1\/(auth|intel|breach|devices)(\/|$)/.test(path) || (path === "/v1/me" && req.headers.get("access-control-request-method") === "DELETE");
    const okOrigin = !!origin && (appPath ? staticOrigin(origin) : /^https?:\/\//.test(origin));
    return new Response(null, { status: 204, headers: okOrigin ? {
      "access-control-allow-origin": origin, "access-control-allow-methods": "GET, POST, PUT, PATCH, DELETE, OPTIONS",
      "access-control-allow-headers": req.headers.get("access-control-request-headers") || "authorization, content-type",
      "access-control-max-age": "600", vary: "origin" } : {} });
  }

  if (!isApi) {
    if (kind === "api") return secure(json({ name: "ExtraTunnel Cloud API", docs: "https://extratunnel.ai/docs", console: "https://console.extratunnel.ai" }));
    if (!env.ASSETS) return json({ error: { code: "not_found", message: "Not found" } }, 404);
    const res = await env.ASSETS.fetch(req);
    return secure(res, (res.headers.get("content-type") || "").includes("text/html"));
  }

  let matched: Route | undefined;
  try {
    // sign-in verification sets a cookie, so it lives outside the route table
    if (path === "/auth/verify" && req.method === "POST") {
      if (kind === "api") throw new HttpError(404, "not_found", "Sign in at the console.");
      const out = await A.verifySignIn(ctx, await readJson(req));
      ctx.principal = { kind: "user", id: out.user.id, userId: out.user.id, label: out.user.email, role: "owner", ws: out.workspace };
      exec.waitUntil(audit(ctx, { action: "auth.sign_in", status: 200 }, out.workspace.id).catch(() => undefined));
      return secure(json({ user: out.user, workspace: out.workspace }, 200, { "set-cookie": out.cookie }));
    }
    if (path === "/auth/signout" && req.method === "POST") {
      const out = await A.signOut(ctx);
      return secure(json(out, 200, { "set-cookie": A.clearCookie }));
    }
    await authenticate(ctx, kind);
    if (path === "/mcp") {
      ctx.auditAction = "mcp";
      const res = await mcpHandler(ctx);
      if (ctx.principal && req.method === "POST") exec.waitUntil(audit(ctx, { action: "mcp." + (ctx.auditTarget ? "tool_call" : "request"), target: ctx.auditTarget, status: res.status }).catch(() => undefined));
      return withCors(ctx, secure(res));
    }
    for (const r of routes) {
      if (r.method !== req.method) continue;
      const m = r.rx.exec(path);
      if (!m) continue;
      matched = r;
      r.keys.forEach((k, i) => (ctx.params[k] = decodeURIComponent(m[i + 1])));
      if (r.auth && !ctx.principal) throw new HttpError(401, "unauthorized", "Sign in or send an API key (Authorization: Bearer et_live_…).");
      const out = await r.handler(ctx);
      const res = out instanceof Response ? out : json(out, req.method === "POST" && /\/(keys|vaults|policies|workspaces|devices)$/.test(path) ? 201 : 200);
      if (r.action && ctx.principal) exec.waitUntil(audit(ctx, { action: r.action, target: ctx.auditTarget, status: res.status, meta: ctx.auditMeta }).catch(() => undefined));
      return withCors(ctx, secure(res));
    }
    throw new HttpError(404, "not_found", `No route for ${req.method} ${path}.`);
  } catch (e) {
    const err = e instanceof HttpError ? e : new HttpError(500, "internal", "Something went wrong on our side. Please retry.");
    if (!(e instanceof HttpError)) console.error("unhandled", (e as Error)?.name, (e as Error)?.message?.slice(0, 200));
    if (matched?.action && ctx.principal) exec.waitUntil(audit(ctx, { action: matched.action, target: ctx.auditTarget, status: err.status, meta: { error: err.code } }).catch(() => undefined));
    const res = matched?.gateway ? G.providerError(matched.gateway, err.status, err.code, err.message) : errorResponse(err);
    return withCors(ctx, secure(res));
  }
}

/** Must match the second cron in wrangler.toml. */
const INTEL_CRON = "23 */6 * * *";

export default {
  fetch(req: Request, env: Env, exec: Exec): Promise<Response> {
    return handle(req, env, exec);
  },
  async scheduled(ev: { cron?: string }, env: Env): Promise<void> {
    if (ev?.cron === INTEL_CRON) {
      if (env.INTEL) await I.refreshIntel(env);
      return;
    }
    await run(env, "DELETE FROM login_tokens WHERE expires_at < ?", now() - 86400);
    await run(env, "DELETE FROM phone_challenges WHERE expires_at < ?", now() - 86400);
    await run(env, "DELETE FROM email_challenges WHERE expires_at < ?", now() - 86400);
    await run(env, "DELETE FROM app_sessions WHERE expires_at < ?", now());
    await run(env, "DELETE FROM breach_cache WHERE fetched_at < ?", now() - 2 * 86400);
    await run(env, "DELETE FROM sessions WHERE expires_at < ?", now());
    await PV.retentionSweep(env);
  },
};
