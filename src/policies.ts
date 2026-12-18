// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Policy storage and the policy endpoints. A workspace has one default policy and any number of named ones;
// a call can pick one with `policy` (id or preset name) in the body or the x-et-policy header.
import type { Ctx } from "./env.ts";
import { HttpError, newId, now, str } from "./util.ts";
import { one, all, run } from "./db.ts";
import { require } from "./auth.ts";
import { normalizePolicy, presetBody, presetById, PRESETS, type PolicyBody } from "./policy.ts";
import { ENTITY_TYPES, CATEGORIES } from "./detect/index.ts";
import { MODES } from "./redact/redact.ts";
import { REGIONS } from "./vault.ts";

export interface LoadedPolicy { id: string; name: string; preset: string | null; body: PolicyBody }

export async function loadPolicy(ctx: Ctx, ref?: string | null): Promise<LoadedPolicy> {
  const ws = ctx.principal!.ws;
  ref = ref || ctx.req.headers.get("x-et-policy") || null;
  if (ref && presetById(ref)) return { id: "preset:" + ref, name: presetById(ref)!.name, preset: ref, body: presetBody(ref) };
  const row = ref
    ? await one<any>(ctx.env, "SELECT * FROM policies WHERE workspace_id = ? AND (id = ? OR name = ?)", ws.id, ref, ref)
    : await one<any>(ctx.env, "SELECT * FROM policies WHERE workspace_id = ? AND is_default = 1", ws.id);
  if (!row) {
    if (ref) throw new HttpError(404, "policy_not_found", `No policy or preset called ${ref}.`);
    return { id: "builtin:default", name: "Default", preset: null, body: normalizePolicy({}) };
  }
  return { id: row.id, name: row.name, preset: row.preset, body: normalizePolicy(JSON.parse(row.body)) };
}

export async function listPolicies(ctx: Ctx) {
  const p = require(ctx.principal, "policy.read");
  const rows = await all<any>(ctx.env, "SELECT * FROM policies WHERE workspace_id = ? ORDER BY is_default DESC, created_at", p.ws.id);
  return {
    data: rows.map((r) => ({ id: r.id, name: r.name, preset: r.preset, is_default: !!r.is_default, body: normalizePolicy(JSON.parse(r.body)), updated_at: r.updated_at })),
    presets: PRESETS.map((x) => ({ id: x.id, name: x.name, region: x.region, summary: x.summary, body: presetBody(x.id) })),
    entity_types: Object.entries(ENTITY_TYPES).map(([id, e]) => ({ id, ...e })),
    categories: CATEGORIES, modes: MODES, regions: Object.values(REGIONS),
  };
}

export async function savePolicy(ctx: Ctx, id: string | null, body: any) {
  const p = require(ctx.principal, "policy.write");
  let pbody: PolicyBody;
  if (body.preset && !body.body) pbody = presetBody(String(body.preset));
  else pbody = normalizePolicy(body.body || {});
  const name = str(body.name || (body.preset ? presetById(body.preset)?.name : "") || "Policy", "name", { max: 60 });
  const makeDefault = !!body.is_default;
  if (id) {
    const row = await one<any>(ctx.env, "SELECT id FROM policies WHERE id = ? AND workspace_id = ?", id, p.ws.id);
    if (!row) throw new HttpError(404, "not_found", "No policy with that id.");
    await run(ctx.env, "UPDATE policies SET name = ?, preset = ?, body = ?, updated_at = ? WHERE id = ?", name, body.preset || null, JSON.stringify(pbody), now(), id);
  } else {
    const n = (await one<{ n: number }>(ctx.env, "SELECT COUNT(*) AS n FROM policies WHERE workspace_id = ?", p.ws.id))!.n;
    if (n >= 50) throw new HttpError(402, "plan_limit", "A workspace can hold up to 50 policies.");
    id = newId("pol", 12);
    await run(ctx.env, "INSERT INTO policies(id, workspace_id, name, preset, body, is_default, created_at, updated_at) VALUES(?,?,?,?,?,0,?,?)",
      id, p.ws.id, name, body.preset || null, JSON.stringify(pbody), now(), now());
  }
  if (makeDefault) {
    await run(ctx.env, "UPDATE policies SET is_default = CASE WHEN id = ? THEN 1 ELSE 0 END WHERE workspace_id = ?", id, p.ws.id);
  }
  ctx.auditTarget = id;
  ctx.auditMeta = { preset: body.preset || null, default: makeDefault };
  return { id, name, preset: body.preset || null, is_default: makeDefault, body: pbody };
}

export async function deletePolicy(ctx: Ctx, id: string) {
  const p = require(ctx.principal, "policy.write");
  const row = await one<any>(ctx.env, "SELECT is_default FROM policies WHERE id = ? AND workspace_id = ?", id, p.ws.id);
  if (!row) throw new HttpError(404, "not_found", "No policy with that id.");
  if (row.is_default) throw new HttpError(409, "is_default", "Make another policy the default before deleting this one.");
  await run(ctx.env, "DELETE FROM policies WHERE id = ?", id);
  ctx.auditTarget = id;
  return { id, deleted: true };
}
