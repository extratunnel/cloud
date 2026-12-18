// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Thin helpers over D1, plus rate limits, usage metering, plan limits and the audit log.
import type { Env, Ctx, Workspace } from "./env.ts";
import { HttpError, month, newId, now } from "./util.ts";
import { sha256hex } from "./crypto.ts";

export async function one<T = any>(env: Env, sql: string, ...args: unknown[]): Promise<T | null> {
  return env.DB.prepare(sql).bind(...args).first<T>();
}
export async function all<T = any>(env: Env, sql: string, ...args: unknown[]): Promise<T[]> {
  return (await env.DB.prepare(sql).bind(...args).all<T>()).results || [];
}
export async function run(env: Env, sql: string, ...args: unknown[]): Promise<number> {
  return (await env.DB.prepare(sql).bind(...args).run()).meta?.changes ?? 0;
}

export function parseWorkspace(row: any): Workspace {
  return { id: row.id, name: row.name, plan: row.plan, region: row.region, settings: JSON.parse(row.settings || "{}"), created_at: row.created_at };
}

// ------------------------------------------------------------------ rate limits
/** Fixed-window counter in D1. Throws 429 when `limit` is passed within `windowSec`. */
export async function rateLimit(env: Env, key: string, limit: number, windowSec: number): Promise<void> {
  const w = Math.floor(now() / windowSec);
  const row = await one<{ count: number }>(env,
    "INSERT INTO rate(key, window, count) VALUES(?, ?, 1) ON CONFLICT(key, window) DO UPDATE SET count = count + 1 RETURNING count", key, w);
  if (row && row.count > limit) {
    throw new HttpError(429, "rate_limited", "Too many requests. Try again shortly.", { retry_after: windowSec - (now() % windowSec) });
  }
  if (Math.random() < 0.01) await run(env, "DELETE FROM rate WHERE window < ?", Math.floor(now() / 86400) - 2);
}

export const ipKey = async (ip: string) => (await sha256hex("ip|" + ip)).slice(0, 24);

// ------------------------------------------------------------------ plans and usage
export interface Plan {
  id: string; name: string; price: string; enforced: boolean;
  limits: { api_calls: number; gateway_calls: number; vaults: number; vault_records: number; members: number; api_keys: number;
    file_bytes: number; per_minute: number; session_days: number };
  features: string[];
}

export const OVERAGE = "$0.50 per 1,000 calls over the included amount (not charged yet: billing is a later step)";

export const PLANS: Record<string, Plan> = {
  free: { id: "free", name: "Free sandbox", price: "$0", enforced: true,
    limits: { api_calls: 10_000, gateway_calls: 10_000, vaults: 1, vault_records: 1_000, members: 3, api_keys: 3, file_bytes: 2_000_000, per_minute: 60, session_days: 1 },
    features: ["Detect, redact and re-identify API", "AI gateway (OpenAI and Anthropic)", "1 vault", "Receipts and audit log", "3 members"] },
  team: { id: "team", name: "Team", price: "$7 per user / month", enforced: false,
    limits: { api_calls: 250_000, gateway_calls: 250_000, vaults: 10, vault_records: 100_000, members: 1e6, api_keys: 25, file_bytes: 10_000_000, per_minute: 600, session_days: 7 },
    features: ["Everything in Free", "250,000 calls a month included", "10 vaults", "Policy presets for 13 frameworks", "Compliance evidence reports"] },
  business: { id: "business", name: "Business", price: "$12 per user / month", enforced: false,
    limits: { api_calls: 2_000_000, gateway_calls: 2_000_000, vaults: 1e9, vault_records: 1e12, members: 1e6, api_keys: 100, file_bytes: 10_000_000, per_minute: 3000, session_days: 30 },
    features: ["Everything in Team", "2,000,000 calls a month included", "Unlimited vaults", "30-day redaction sessions", "SSO and SCIM (planned)"] },
  enterprise: { id: "enterprise", name: "Enterprise", price: "Custom", enforced: false,
    limits: { api_calls: 1e12, gateway_calls: 1e12, vaults: 1e9, vault_records: 1e12, members: 1e6, api_keys: 1e6, file_bytes: 10_000_000, per_minute: 1e6, session_days: 30 },
    features: ["Everything in Business", "Custom volumes and regions", "ExtraTunnel Key hardware", "Contract and DPA"] },
};

export const planOf = (ws: Workspace): Plan => PLANS[ws.plan] || PLANS.free;

export async function usageFor(env: Env, wsId: string, m = month()): Promise<Record<string, number>> {
  const rows = await all<{ metric: string; count: number }>(env, "SELECT metric, count FROM usage WHERE workspace_id = ? AND month = ?", wsId, m);
  return Object.fromEntries(rows.map((r) => [r.metric, r.count]));
}

export async function meter(env: Env, wsId: string, metric: string, by = 1): Promise<number> {
  const row = await one<{ count: number }>(env,
    "INSERT INTO usage(workspace_id, month, metric, count) VALUES(?, ?, ?, ?) ON CONFLICT(workspace_id, month, metric) DO UPDATE SET count = count + excluded.count RETURNING count",
    wsId, month(), metric, by);
  return row?.count ?? by;
}

/** Count one call against the plan. The free sandbox is stopped at its limits; paid plans are metered only. */
export async function chargeCall(ctx: Ctx, metric: "api_calls" | "gateway_calls"): Promise<void> {
  const p = ctx.principal!;
  const plan = planOf(p.ws);
  if (plan.enforced) await rateLimit(ctx.env, "ws:" + p.ws.id, plan.limits.per_minute, 60);
  const used = await meter(ctx.env, p.ws.id, metric);
  if (metric === "gateway_calls") await meter(ctx.env, p.ws.id, "api_calls");
  if (plan.enforced && used > plan.limits[metric]) {
    throw new HttpError(402, "plan_limit", `The ${plan.name} includes ${plan.limits[metric].toLocaleString("en-US")} ${metric.replace("_", " ")} a month. Upgrade to keep going.`,
      { limit: plan.limits[metric], used: used - 1 });
  }
}

export function checkLimit(ws: Workspace, what: keyof Plan["limits"], current: number): void {
  const plan = planOf(ws);
  if (plan.enforced && current >= plan.limits[what]) {
    throw new HttpError(402, "plan_limit", `The ${plan.name} allows ${plan.limits[what].toLocaleString("en-US")} ${String(what).replace("_", " ")}.`, { limit: plan.limits[what] });
  }
}

// ------------------------------------------------------------------ audit
export interface AuditEvent { action: string; target?: string; status: number; meta?: Record<string, unknown> }

export async function audit(ctx: Ctx, ev: AuditEvent, wsId?: string): Promise<void> {
  const p = ctx.principal;
  const ws = wsId || p?.ws.id;
  if (!ws) return;
  const meta = { ...(ev.meta || {}), ip: (await ipKey(ctx.ip)).slice(0, 12), ms: Date.now() - ctx.started };
  await run(ctx.env,
    "INSERT INTO audit(id, workspace_id, ts, actor_type, actor_id, actor_label, action, target, status, meta) VALUES(?,?,?,?,?,?,?,?,?,?)",
    newId("evt", 20), ws, now(), p?.kind || "system", p?.id || null, p?.label || null, ev.action, ev.target || null, ev.status, JSON.stringify(meta));
}
