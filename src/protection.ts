// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// The switch: one on/off for the whole workspace, the law packs it enforces, and the AI tools seen using it.
// Off means the gateway forwards calls unchanged (still with a receipt that says so); explicit API and MCP
// redact calls keep working either way because the caller asked for them.
import type { Ctx, Env } from "./env.ts";
import { HttpError, now } from "./util.ts";
import { one, all, run } from "./db.ts";
import { require } from "./auth.ts";
import { PRESETS, presetById, mergePacks } from "./policy.ts";

export const PACK_FLAGS: Record<string, string> = { gdpr: "eu", hipaa: "us", pci: "pci", dpdp: "in", ccpa: "us", eu_ai_act: "eu", lgpd: "br",
  pipl: "cn", pdpa_sg: "sg", appi: "jp", pipeda: "ca", au_privacy: "au", uae_pdpl: "ae" };

export const isProtected = (settings: Record<string, any>) => settings.protection_off !== true;

/** Name the AI tool behind a request from its user agent (and MCP clientInfo). */
export function clientFrom(ua: string, mcpName?: string): string {
  const s = (mcpName || ua || "").toLowerCase();
  if (/claude-cli|claude-code|claude code/.test(s)) return "claude_code";
  if (/claude-desktop|claude desktop|claude-ai/.test(s)) return "claude_desktop";
  if (/cursor/.test(s)) return "cursor";
  if (/codex/.test(s)) return "codex";
  if (/windsurf|codeium/.test(s)) return "windsurf";
  if (/vscode|visual studio code|copilot/.test(s)) return "vscode";
  if (/langchain/.test(s)) return "langchain";
  if (/litellm/.test(s)) return "litellm";
  if (/aider/.test(s)) return "aider";
  if (/openai\/python|openai-python/.test(s)) return "openai_python";
  if (/openai\/js|openai-node|openai\/node/.test(s)) return "openai_node";
  if (/anthropic\/python|anthropic-python/.test(s)) return "anthropic_python";
  if (/anthropic\/js|anthropic-typescript|anthropic-node/.test(s)) return "anthropic_node";
  if (/^curl\//.test(s)) return "curl";
  if (/mozilla|chrome|safari/.test(s)) return "browser";
  return mcpName ? "mcp_client" : "other";
}

export async function noteClient(env: Env, wsId: string, client: string, surface: string): Promise<void> {
  const t = now();
  await run(env, "INSERT INTO clients_seen(workspace_id, client, surface, calls, first_seen, last_seen) VALUES(?,?,?,1,?,?) ON CONFLICT(workspace_id, client) DO UPDATE SET calls = calls + 1, last_seen = excluded.last_seen, surface = excluded.surface",
    wsId, client, surface, t, t);
}

export async function getProtection(ctx: Ctx) {
  const p = ctx.principal!;
  const s = p.ws.settings;
  const since = now() - 86400;
  const [today, clients, def] = await Promise.all([
    one<any>(ctx.env, "SELECT COUNT(*) AS calls, SUM(CASE WHEN verdict = 'sealed' THEN 1 ELSE 0 END) AS sealed, SUM(CASE WHEN verdict = 'blocked' THEN 1 ELSE 0 END) AS blocked, SUM(CASE WHEN verdict = 'unprotected' THEN 1 ELSE 0 END) AS unprotected FROM receipts WHERE workspace_id = ? AND ts > ?", p.ws.id, since),
    all<any>(ctx.env, "SELECT client, surface, calls, first_seen, last_seen FROM clients_seen WHERE workspace_id = ? ORDER BY last_seen DESC", p.ws.id),
    one<any>(ctx.env, "SELECT name, preset FROM policies WHERE workspace_id = ? AND is_default = 1", p.ws.id),
  ]);
  const packs: string[] = Array.isArray(s.packs) ? s.packs : [];
  return {
    on: isProtected(s), changed_at: s.protection_changed_at || null, changed_by: s.protection_changed_by || null,
    packs, policy: def ? { name: def.name, managed_by_switch: def.preset === "packs" } : null,
    conflicts: packs.length ? mergePacks(packs).conflicts : [],
    available: PRESETS.map((x) => ({ id: x.id, name: x.name, region: x.region, summary: x.summary, flag: PACK_FLAGS[x.id] })),
    last_24h: { calls: today?.calls || 0, sealed: today?.sealed || 0, blocked: today?.blocked || 0, unprotected: today?.unprotected || 0 },
    clients,
  };
}

export async function setProtection(ctx: Ctx, body: any) {
  const p = require(ctx.principal, "settings.write");
  const settings = { ...p.ws.settings };
  const meta: Record<string, unknown> = {};
  if (body.on !== undefined) {
    if (typeof body.on !== "boolean") throw new HttpError(400, "bad_switch", "`on` must be true or false.");
    settings.protection_off = !body.on;
    settings.protection_changed_at = now();
    settings.protection_changed_by = p.label;
    meta.on = body.on;
  }
  if (body.packs !== undefined) {
    if (!Array.isArray(body.packs) || body.packs.length > PRESETS.length) throw new HttpError(400, "bad_packs", "`packs` must be a list of law pack ids.");
    const packs = [...new Set(body.packs.map(String))] as string[];
    for (const id of packs) if (!presetById(id)) throw new HttpError(400, "unknown_preset", `No law pack called ${id}. Try: ${PRESETS.map((x) => x.id).join(", ")}.`);
    const { body: merged } = mergePacks(packs);
    const name = packs.length ? "Laws: " + packs.map((id) => presetById(id)!.name).join(" + ") : "Default";
    const def = await one<any>(ctx.env, "SELECT id FROM policies WHERE workspace_id = ? AND is_default = 1", p.ws.id);
    if (def) await run(ctx.env, "UPDATE policies SET name = ?, preset = ?, body = ?, updated_at = ? WHERE id = ?", name.slice(0, 60), packs.length ? "packs" : null, JSON.stringify(merged), now(), def.id);
    else await run(ctx.env, "INSERT INTO policies(id, workspace_id, name, preset, body, is_default, created_at, updated_at) VALUES(?,?,?,?,?,1,?,?)",
      "pol_" + crypto.randomUUID().replace(/-/g, "").slice(0, 12), p.ws.id, name.slice(0, 60), packs.length ? "packs" : null, JSON.stringify(merged), now(), now());
    settings.packs = packs;
    meta.packs = packs;
  }
  await run(ctx.env, "UPDATE workspaces SET settings = ? WHERE id = ?", JSON.stringify(settings), p.ws.id);
  p.ws.settings = settings;
  ctx.auditMeta = meta;
  return getProtection(ctx);
}
