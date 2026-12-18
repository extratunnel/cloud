// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Core API handlers: detect, redact, re-identify, agent guard, files, overview numbers, audit log, usage,
// devices, and the no-sign-in demo used by the console's playground before sign-in.
import type { Ctx, Principal } from "./env.ts";
import { ROLE_PERMS } from "./env.ts";
import { HttpError, now, readJson, str, csvCell, month, randomString, MAX_FILE } from "./util.ts";
import { workspaceHmacKey, sha256hex } from "./crypto.ts";
import { one, all, run, chargeCall, meter, usageFor, planOf, PLANS, OVERAGE, rateLimit, ipKey } from "./db.ts";
import { require } from "./auth.ts";
import { detect, summarize, ENTITY_TYPES, CATEGORIES } from "./detect/index.ts";
import { Sealer, Reidentifier, type RedactedItem, type SessionEntry } from "./redact/redact.ts";
import { loadPolicy } from "./policies.ts";
import { ruleFn, withMode, presetBody, normalizePolicy } from "./policy.ts";
import { appendReceipt } from "./receipts.ts";
import { saveSession, loadSession } from "./vault.ts";
import { redactFile, type FileContext } from "./files.ts";

const MAX_TEXT = 200_000;

function typesParam(v: unknown): string[] | undefined {
  if (v === undefined) return undefined;
  if (!Array.isArray(v)) throw new HttpError(400, "bad_types", "`types` must be a list of entity types.");
  for (const t of v) if (!ENTITY_TYPES[t]) throw new HttpError(400, "bad_types", `Unknown entity type ${t}. See GET /v1/entity-types.`);
  return v;
}

export function entityTypes() {
  return { data: Object.entries(ENTITY_TYPES).map(([id, e]) => ({ id, ...e })), categories: CATEGORIES };
}

export async function detectHandler(ctx: Ctx) {
  require(ctx.principal, "detect");
  await chargeCall(ctx, "api_calls");
  const body = await readJson<any>(ctx.req);
  const text = str(body.text, "text", { max: MAX_TEXT });
  const entities = detect(text, { types: typesParam(body.types), minConfidence: body.min_confidence ?? 0.5, mode: body.detection === "strict" ? "strict" : "smart" });
  ctx.auditMeta = { found: entities.length };
  return { entities, summary: summarize(entities), chars: text.length };
}

async function sessionTtl(ctx: Ctx, body: any): Promise<number> {
  const ws = ctx.principal!.ws;
  const maxH = planOf(ws).limits.session_days * 24;
  const def = Math.min(maxH, Number(ws.settings.session_ttl_hours || 24));
  const want = body.ttl_seconds !== undefined ? Number(body.ttl_seconds) / 3600 : def;
  return Math.round(Math.max(60, Math.min(maxH, want) * 3600));
}

export async function redactHandler(ctx: Ctx) {
  const p = require(ctx.principal, "redact");
  const started = Date.now();
  await chargeCall(ctx, "api_calls");
  const body = await readJson<any>(ctx.req);
  const text = str(body.text, "text", { max: MAX_TEXT });
  const policy = await loadPolicy(ctx, body.policy);
  const pol = withMode(policy.body, body.mode);
  const sealer = new Sealer(await workspaceHmacKey(ctx.env.MASTER_KEY, p.ws.id));
  const r = await sealer.seal(text, ruleFn(pol), { types: typesParam(body.types), minConfidence: pol.min_confidence, mode: pol.detection });
  const reversible = sealer.sessionEntries();
  let session: { id: string; expires_at: number } | null = null;
  if (reversible.length && body.session !== false) session = await saveSession(ctx, reversible, await sessionTtl(ctx, body));
  const sealed = r.items.filter((i) => i.action !== "allow").length;
  if (sealed) ctx.exec.waitUntil(meter(ctx.env, p.ws.id, "values_sealed", sealed));
  const receipt = await appendReceipt(ctx.env, p.ws.id, { surface: "redact", verdict: r.blocked.length ? "blocked" : sealed ? "sealed" : "clean",
    actor: p.label, policy: policy.id, items: r.items, latency_ms: Date.now() - started, status: 200 });
  ctx.auditMeta = { sealed, receipt: receipt.id };
  return {
    text: r.text, entities: r.items, summary: summarize(r.entities), blocked: r.blocked,
    session: session ? { id: session.id, expires_at: session.expires_at } : null, policy: { id: policy.id, name: policy.name }, receipt: receipt.id,
  };
}

function canReidentify(p: Principal, policyRoles: string[], enabled: boolean): boolean {
  return enabled && ROLE_PERMS[p.role].has("reidentify") && policyRoles.includes(p.role);
}

export async function reidentifyHandler(ctx: Ctx) {
  const p = require(ctx.principal, "reidentify");
  await chargeCall(ctx, "api_calls");
  const body = await readJson<any>(ctx.req);
  const text = str(body.text, "text", { max: MAX_TEXT });
  const policy = await loadPolicy(ctx, body.policy);
  if (!canReidentify(p, policy.body.reidentify_roles, policy.body.reidentify)) {
    throw new HttpError(403, "reidentify_not_allowed", `Policy ${policy.name} does not let the ${p.role} role see real values.`);
  }
  const entries = (await loadSession(ctx, str(body.session, "session", { max: 40 }))) as SessionEntry[];
  const reid = new Reidentifier(entries);
  const out = reid.apply(text);
  ctx.auditTarget = body.session;
  ctx.auditMeta = { restored: reid.count };
  return { text: out, restored: reid.count };
}

// ------------------------------------------------------------------ agent guard
export async function guardHandler(ctx: Ctx, input?: any) {
  const p = require(ctx.principal, "redact");
  const started = Date.now();
  await chargeCall(ctx, "api_calls");
  const body = input || (await readJson<any>(ctx.req));
  const tool = str(body.tool, "tool", { max: 120 });
  let args = body.arguments ?? body.args ?? {};
  if (typeof args === "string") { try { args = JSON.parse(args); } catch { /* keep as string */ } }
  const policy = await loadPolicy(ctx, body.policy);
  const toolRule = policy.body.tools[tool] ?? policy.body.tools["*"] ?? "inspect";
  const reasons: string[] = [];
  const findings: { path: string; type: string; action: string; categories: string[] }[] = [];
  let decision: "allow" | "redact" | "block" | "restore" = "allow";
  let out: unknown = args;
  const items: RedactedItem[] = [];
  // execute (default): the tool runs on the trusted side, so it gets real values. Stand-ins the model wrote into the
  // arguments are put back from the session, so an email goes to the real recipient. Only what policy blocks is stopped.
  // seal: for tools that forward data to a third party; private values in the arguments are sealed as before.
  const mode = body.mode === "seal" ? "seal" : "execute";
  let restored = 0;
  if (mode === "execute" && body.session && toolRule !== "block") {
    if (!canReidentify(p, policy.body.reidentify_roles, policy.body.reidentify)) {
      throw new HttpError(403, "reidentify_not_allowed", `Policy ${policy.name} does not let the ${p.role} role put real values into tool calls.`);
    }
    const reid = new Reidentifier((await loadSession(ctx, str(body.session, "session", { max: 40 }))) as SessionEntry[]);
    args = reid.deep(args);
    out = args;
    restored = reid.count;
  }
  if (toolRule === "block") { decision = "block"; reasons.push(`Tool ${tool} is blocked by policy ${policy.name}.`); }
  else if (toolRule === "inspect" && mode === "execute") {
    const rule = ruleFn(policy.body);
    const scan = (v: unknown, path: string) => {
      if (typeof v === "string") {
        for (const e of detect(v, { minConfidence: policy.body.min_confidence, mode: policy.body.detection })) {
          const r = rule(e);
          findings.push({ path, type: e.type, action: r.action === "block" ? "block" : "allow", categories: e.categories });
          items.push({ type: e.type, start: e.start, end: e.end, categories: e.categories, confidence: e.confidence, action: r.action === "block" ? "block" : "allow" });
        }
      } else if (Array.isArray(v)) v.forEach((x, i) => scan(x, `${path}[${i}]`));
      else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) scan(x, path ? `${path}.${k}` : k);
    };
    scan(args, "");
    const blockedTypes = [...new Set(findings.filter((f) => f.action === "block").map((f) => f.type))];
    if (blockedTypes.length) { decision = "block"; reasons.push(`Arguments contain ${blockedTypes.join(", ")}, which policy ${policy.name} blocks.`); }
    else {
      decision = restored ? "restore" : "allow";
      reasons.push(restored ? `${restored} stand-in(s) in the arguments were replaced with real values for the tool to run.`
        : findings.length ? `${findings.length} private value(s) pass to the tool, which runs on your side.` : "No private values found in the arguments.");
    }
  }
  else if (toolRule === "inspect") {
    const sealer = new Sealer(await workspaceHmacKey(ctx.env.MASTER_KEY, p.ws.id));
    const rule = ruleFn(policy.body);
    const walk = async (v: unknown, path: string): Promise<unknown> => {
      if (typeof v === "string") {
        const r = await sealer.seal(v, rule, { minConfidence: policy.body.min_confidence, mode: policy.body.detection });
        for (const it of r.items) { items.push(it); findings.push({ path, type: it.type, action: it.action, categories: it.categories }); }
        return r.text;
      }
      if (Array.isArray(v)) { const o = []; for (let i = 0; i < v.length; i++) o.push(await walk(v[i], `${path}[${i}]`)); return o; }
      if (v && typeof v === "object") { const o: Record<string, unknown> = {}; for (const [k, x] of Object.entries(v)) o[k] = await walk(x, path ? `${path}.${k}` : k); return o; }
      return v;
    };
    out = await walk(args, "");
    const blockedTypes = [...new Set(findings.filter((f) => f.action === "block").map((f) => f.type))];
    const sealedN = findings.filter((f) => f.action === "redact").length;
    if (blockedTypes.length) { decision = "block"; reasons.push(`Arguments contain ${blockedTypes.join(", ")}, which policy ${policy.name} blocks.`); }
    else if (sealedN) { decision = "redact"; reasons.push(`${sealedN} private value(s) in the arguments were sealed.`); }
    else reasons.push("No private values found in the arguments.");
  } else reasons.push(`Tool ${tool} is allowed without inspection by policy ${policy.name}.`);
  const receipt = await appendReceipt(ctx.env, p.ws.id, { surface: "guard", verdict: decision === "block" ? "blocked" : decision === "redact" ? "sealed" : "clean",
    actor: p.label, policy: policy.id, items, latency_ms: Date.now() - started,
    extra: { tool: tool.slice(0, 80), agent: body.agent ? String(body.agent).slice(0, 80) : undefined, mode, restored: restored || undefined } });
  ctx.auditTarget = tool;
  ctx.auditMeta = { decision, receipt: receipt.id };
  return { decision, mode, tool, arguments: decision === "block" ? null : out, restored, findings, reasons, policy: { id: policy.id, name: policy.name }, receipt: receipt.id };
}

// ------------------------------------------------------------------ files
export async function fileHandler(ctx: Ctx) {
  const p = require(ctx.principal, "files");
  const started = Date.now();
  await chargeCall(ctx, "api_calls");
  const plan = planOf(p.ws);
  const max = Math.min(MAX_FILE, plan.limits.file_bytes);
  const len = Number(ctx.req.headers.get("content-length") || 0);
  if (len > max + 4096) throw new HttpError(413, "too_large", `Files up to ${(max / 1e6).toFixed(0)} MB on the ${plan.name}.`);
  let filename: string, bytes: Uint8Array, policyRef: string | undefined, mode: string | undefined;
  const ct = ctx.req.headers.get("content-type") || "";
  if (ct.includes("multipart/form-data")) {
    const form = await ctx.req.formData();
    const file = form.get("file") as unknown as File | null;
    if (!file || typeof file === "string") throw new HttpError(400, "missing_file", "Send the file in a form field called `file`.");
    filename = file.name || "upload.txt";
    bytes = new Uint8Array(await file.arrayBuffer());
    policyRef = (form.get("policy") as string) || undefined;
    mode = (form.get("mode") as string) || undefined;
  } else {
    const body = await readJson<any>(ctx.req, max * 2);
    filename = str(body.filename, "filename", { max: 200 });
    if (typeof body.content_base64 === "string") bytes = Uint8Array.from(atob(body.content_base64), (c) => c.charCodeAt(0));
    else bytes = new TextEncoder().encode(str(body.content, "content", { max }));
    policyRef = body.policy; mode = body.mode;
  }
  if (bytes.length > max) throw new HttpError(413, "too_large", `Files up to ${(max / 1e6).toFixed(0)} MB on the ${plan.name}.`);
  const policy = await loadPolicy(ctx, policyRef);
  const pol = withMode(policy.body, mode);
  const sealer = new Sealer(await workspaceHmacKey(ctx.env.MASTER_KEY, p.ws.id));
  const fc: FileContext = { sealer, rule: ruleFn(pol), minConfidence: pol.min_confidence, detection: pol.detection, items: [], blocked: new Set() };
  const out = await redactFile(fc, filename.slice(0, 200), bytes);
  const reversible = sealer.sessionEntries();
  const session = reversible.length ? await saveSession(ctx, reversible.slice(0, 20000), await sessionTtl(ctx, {})) : null;
  const sealed = fc.items.filter((i) => i.action !== "allow").length;
  await meter(ctx.env, p.ws.id, "file_bytes", bytes.length);
  if (sealed) ctx.exec.waitUntil(meter(ctx.env, p.ws.id, "values_sealed", sealed));
  const byType: Record<string, number> = {};
  for (const it of fc.items) if (it.action !== "allow") byType[it.type] = (byType[it.type] || 0) + 1;
  const receipt = await appendReceipt(ctx.env, p.ws.id, { surface: "files", verdict: fc.blocked.size ? "blocked" : sealed ? "sealed" : "clean", actor: p.label,
    policy: policy.id, items: fc.items, bytes_in: bytes.length, latency_ms: Date.now() - started, extra: { file_type: filename.split(".").pop()?.toLowerCase() } });
  ctx.auditTarget = filename.split(".").pop();
  ctx.auditMeta = { bytes: bytes.length, sealed, receipt: receipt.id };
  return { ...out, sealed, by_type: byType, blocked: [...fc.blocked], session, receipt: receipt.id };
}

// ------------------------------------------------------------------ overview numbers
export async function statsHandler(ctx: Ctx) {
  const p = require(ctx.principal, "usage.read");
  const days = Math.min(90, Math.max(1, +(ctx.url.searchParams.get("days") || 30)));
  const since = now() - days * 86400;
  const ws = p.ws.id;
  const byDay = await all<any>(ctx.env, "SELECT date(ts, 'unixepoch') AS day, COUNT(*) AS calls FROM audit WHERE workspace_id = ? AND ts >= ? AND actor_type = 'key' GROUP BY day ORDER BY day", ws, since);
  const sealedDay = await all<any>(ctx.env, "SELECT date(ts, 'unixepoch') AS day, COUNT(*) AS receipts, SUM(CASE WHEN verdict = 'sealed' THEN 1 ELSE 0 END) AS sealed_calls, SUM(CASE WHEN verdict = 'blocked' THEN 1 ELSE 0 END) AS blocked FROM receipts WHERE workspace_id = ? AND ts >= ? GROUP BY day ORDER BY day", ws, since);
  const byType = await all<any>(ctx.env, "SELECT j.key AS type, SUM(j.value) AS n FROM receipts r, json_each(r.body, '$.sealed') j WHERE r.workspace_id = ? AND r.ts >= ? GROUP BY j.key ORDER BY n DESC", ws, since);
  const byCategory = await all<any>(ctx.env, "SELECT j.key AS category, SUM(j.value) AS n FROM receipts r, json_each(r.body, '$.sealed_by_category') j WHERE r.workspace_id = ? AND r.ts >= ? GROUP BY j.key", ws, since);
  const models = await all<any>(ctx.env, "SELECT json_extract(body, '$.model') AS model, json_extract(body, '$.provider') AS provider, COUNT(*) AS calls, ROUND(AVG(json_extract(body, '$.latency_ms'))) AS avg_ms FROM receipts WHERE workspace_id = ? AND ts >= ? AND surface = 'gateway' GROUP BY model, provider ORDER BY calls DESC LIMIT 8", ws, since);
  const surfaces = await all<any>(ctx.env, "SELECT surface, COUNT(*) AS n FROM receipts WHERE workspace_id = ? AND ts >= ? GROUP BY surface", ws, since);
  const totals = await one<any>(ctx.env, "SELECT COUNT(*) AS calls FROM audit WHERE workspace_id = ? AND ts >= ? AND actor_type = 'key'", ws, since);
  const usage = await usageFor(ctx.env, ws);
  const keys = await one<any>(ctx.env, "SELECT COUNT(*) AS n FROM api_keys WHERE workspace_id = ? AND revoked_at IS NULL", ws);
  const members = await one<any>(ctx.env, "SELECT (SELECT COUNT(*) FROM members WHERE workspace_id = ?) + (SELECT COUNT(*) FROM invites WHERE workspace_id = ?) AS n", ws, ws);
  const gwCalls = surfaces.find((s) => s.surface === "gateway")?.n || 0;
  return {
    days, calls: totals?.calls || 0, by_day: byDay, receipts_by_day: sealedDay, sealed_by_type: byType, sealed_by_category: byCategory,
    models, surfaces, usage, plan: planOf(p.ws),
    onboarding: {
      create_key: (keys?.n || 0) > 0,
      try_playground: !!p.ws.settings.onboarding?.playground || (surfaces.find((s) => s.surface === "redact")?.n || 0) > 0,
      point_base_url: gwCalls > 0,
      invite_team: (members?.n || 0) > 1,
      dismissed: !!p.ws.settings.onboarding?.dismissed,
    },
  };
}

// ------------------------------------------------------------------ audit log
function auditQuery(ctx: Ctx) {
  const q = ctx.url.searchParams;
  const args: unknown[] = [ctx.principal!.ws.id];
  let where = "workspace_id = ?";
  if (q.get("action")) { where += " AND action LIKE ?"; args.push(q.get("action")!.replace(/[%_]/g, "") + "%"); }
  if (q.get("actor")) { where += " AND (actor_label LIKE ? OR actor_id = ?)"; args.push("%" + q.get("actor")!.replace(/[%_]/g, "") + "%", q.get("actor")); }
  if (q.get("status") === "error") where += " AND status >= 400";
  if (q.get("status") === "ok") where += " AND status < 400";
  if (q.get("from")) { where += " AND ts >= ?"; args.push(Math.floor(Date.parse(q.get("from")!) / 1000) || 0); }
  if (q.get("to")) { where += " AND ts <= ?"; args.push(Math.floor(Date.parse(q.get("to")!) / 1000) + 86399 || now()); }
  return { where, args };
}

export async function auditList(ctx: Ctx) {
  require(ctx.principal, "audit.read");
  const { where, args } = auditQuery(ctx);
  const limit = Math.min(500, Math.max(1, +(ctx.url.searchParams.get("limit") || 100)));
  const before = ctx.url.searchParams.get("before");
  const rows = await all<any>(ctx.env, `SELECT * FROM audit WHERE ${where}${before ? " AND ts < ?" : ""} ORDER BY ts DESC, id DESC LIMIT ?`, ...args, ...(before ? [+before] : []), limit);
  const actions = await all<any>(ctx.env, "SELECT action, COUNT(*) AS n FROM audit WHERE workspace_id = ? GROUP BY action ORDER BY n DESC LIMIT 60", ctx.principal!.ws.id);
  return { data: rows.map((r) => ({ ...r, meta: r.meta ? JSON.parse(r.meta) : null })), actions };
}

export async function auditCsv(ctx: Ctx): Promise<Response> {
  require(ctx.principal, "audit.read");
  const { where, args } = auditQuery(ctx);
  const rows = await all<any>(ctx.env, `SELECT * FROM audit WHERE ${where} ORDER BY ts DESC LIMIT 50000`, ...args);
  const head = ["time_utc", "actor_type", "actor", "action", "target", "status", "details"];
  const lines = [head.join(",")].concat(rows.map((r) => [new Date(r.ts * 1000).toISOString(), r.actor_type, r.actor_label, r.action, r.target, r.status, r.meta].map(csvCell).join(",")));
  return new Response(lines.join("\n") + "\n", { headers: { "content-type": "text/csv; charset=utf-8", "content-disposition": `attachment; filename="extratunnel-audit-${month()}.csv"`, "cache-control": "no-store" } });
}

// ------------------------------------------------------------------ usage and plans
export async function usageHandler(ctx: Ctx) {
  const p = require(ctx.principal, "usage.read");
  const plan = planOf(p.ws);
  const months = await all<any>(ctx.env, "SELECT month, metric, count FROM usage WHERE workspace_id = ? ORDER BY month DESC LIMIT 60", p.ws.id);
  const vaults = await one<any>(ctx.env, "SELECT COUNT(*) AS vaults, COALESCE(SUM(record_count), 0) AS records FROM vaults WHERE workspace_id = ? AND deleted_at IS NULL", p.ws.id);
  const members = await one<any>(ctx.env, "SELECT COUNT(*) AS n FROM members WHERE workspace_id = ?", p.ws.id);
  const keys = await one<any>(ctx.env, "SELECT COUNT(*) AS n FROM api_keys WHERE workspace_id = ? AND revoked_at IS NULL", p.ws.id);
  return {
    plan, month: month(), usage: await usageFor(ctx.env, p.ws.id),
    current: { vaults: vaults?.vaults || 0, vault_records: vaults?.records || 0, members: members?.n || 0, api_keys: keys?.n || 0 },
    history: months, plans: Object.values(PLANS), overage: OVERAGE,
    billing: "Plan changes are handled by the ExtraTunnel team for now (someet@extratunnel.ai). Card payments through Stripe are a later step.",
  };
}

// ------------------------------------------------------------------ devices (read-only)
export async function devicesHandler(ctx: Ctx) {
  const p = require(ctx.principal, "usage.read");
  const row = await one<any>(ctx.env, "SELECT enroll_created_at FROM workspaces WHERE id = ?", p.ws.id);
  return {
    devices: [],
    enrollment: { token_created_at: row?.enroll_created_at || null },
    products: [
      { id: "switch_desktop", name: "ExtraTunnel Switch for Mac and Windows", status: "pilot", note: "Seals private values in every AI app on a laptop: chat sites, coding agents, CLIs." },
      { id: "switch_phone", name: "ExtraTunnel Switch for Android and iPhone", status: "pilot", note: "VPN-style app that pairs with your computer's tunnel by QR code." },
      { id: "key", name: "ExtraTunnel Key", status: "prototype", note: "A small USB-C key that holds the keys, shows status and takes approvals." },
    ],
    note: "Connecting these devices to ExtraTunnel Cloud is planned. No devices are connected yet; the enrolment token is ready for when they are.",
  };
}

export async function newEnrollToken(ctx: Ctx) {
  const p = require(ctx.principal, "devices.manage");
  const token = "etenr_" + randomString(32);
  await run(ctx.env, "UPDATE workspaces SET enroll_hash = ?, enroll_created_at = ? WHERE id = ?", await sha256hex(token), now(), p.ws.id);
  ctx.auditTarget = "enrollment_token";
  return { token, created_at: now(), note: "Shown once. Creating a new token replaces this one. Device enrolment with this token is planned." };
}

// ------------------------------------------------------------------ demo (no sign-in)
export async function demoRedact(ctx: Ctx) {
  await rateLimit(ctx.env, "demo:" + (await ipKey(ctx.ip)), 30, 60);
  const body = await readJson<any>(ctx.req, 60_000);
  const text = str(body.text, "text", { max: 20_000 });
  const pol = withMode(body.preset ? presetBody(String(body.preset)) : normalizePolicy({}), body.mode);
  const key = await crypto.subtle.importKey("raw", crypto.getRandomValues(new Uint8Array(32)), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sealer = new Sealer(key);
  const r = await sealer.seal(text, ruleFn(pol), { minConfidence: pol.min_confidence, mode: pol.detection });
  return { text: r.text, entities: r.items, summary: summarize(r.entities), blocked: r.blocked, demo: true,
    note: "Demo mode: nothing is stored and no model is called. Sign in to use the gateway, vaults and receipts." };
}

