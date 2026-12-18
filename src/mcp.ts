// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// MCP server over streamable HTTP (JSON responses). Agents can detect, redact, re-identify and look up
// vault tokens through ExtraTunnel. Auth: Authorization: Bearer et_live_… on every request.
import type { Ctx } from "./env.ts";
import { HttpError, json, readJson } from "./util.ts";
import { appendReceipt } from "./receipts.ts";
import { workspaceHmacKey } from "./crypto.ts";
import { chargeCall } from "./db.ts";
import { require } from "./auth.ts";
import { detect, summarize } from "./detect/index.ts";
import { Sealer, Reidentifier, type SessionEntry } from "./redact/redact.ts";
import { loadPolicy } from "./policies.ts";
import { ruleFn, withMode } from "./policy.ts";
import { saveSession, loadSession, detokenize } from "./vault.ts";
import { clientFrom, noteClient } from "./protection.ts";

const PROTOCOL = "2025-06-18";

const TOOLS = [
  { name: "detect", title: "Find private data",
    description: "Find personal, health, payment and secret values in text. Returns each value's type, position and confidence.",
    inputSchema: { type: "object", properties: { text: { type: "string", description: "Text to scan" } }, required: ["text"] },
    annotations: { readOnlyHint: true } },
  { name: "redact", title: "Seal private data",
    description: "Replace private values in text with stand-ins (realistic fakes), tokens, masks or hashes, following the workspace policy. Returns the sealed text and a session id for reidentify.",
    inputSchema: { type: "object", properties: { text: { type: "string" }, mode: { type: "string", enum: ["synthetic", "token", "mask", "hash", "label"] }, policy: { type: "string", description: "Policy id or preset (gdpr, hipaa, pci, …)" } }, required: ["text"] } },
  { name: "reidentify", title: "Put real values back",
    description: "Replace stand-ins and tokens in text with the real values from a redact session. Only allowed for roles the policy permits.",
    inputSchema: { type: "object", properties: { text: { type: "string" }, session: { type: "string" } }, required: ["text", "session"] } },
  { name: "vault_lookup", title: "Look up vault tokens",
    description: "Resolve vault tokens to values. Each field's policy decides whether you see the plain value, a mask, the last four characters or nothing.",
    inputSchema: { type: "object", properties: { vault: { type: "string" }, tokens: { type: "array", items: { type: "string" } } }, required: ["vault", "tokens"] } },
];

async function callTool(ctx: Ctx, name: string, args: any): Promise<unknown> {
  const p = ctx.principal!;
  if (name === "detect") {
    require(p, "detect");
    const text = String(args?.text || "").slice(0, 200_000);
    const entities = detect(text);
    return { entities: entities.map(({ text: _t, ...e }) => e), summary: summarize(entities) };
  }
  if (name === "redact") {
    require(p, "redact");
    const text = String(args?.text || "").slice(0, 200_000);
    const policy = await loadPolicy(ctx, args?.policy);
    const pol = withMode(policy.body, args?.mode);
    const sealer = new Sealer(await workspaceHmacKey(ctx.env.MASTER_KEY, p.ws.id));
    const r = await sealer.seal(text, ruleFn(pol), { minConfidence: pol.min_confidence, mode: pol.detection });
    const entries = sealer.sessionEntries();
    const session = entries.length ? await saveSession(ctx, entries, 24 * 3600) : null;
    const receipt = await appendReceipt(ctx.env, p.ws.id, { surface: "mcp", verdict: r.blocked.length ? "blocked" : r.items.some((i) => i.action !== "allow") ? "sealed" : "clean",
      actor: p.label, policy: policy.id, items: r.items, extra: { tool: "redact" } });
    return { text: r.text, sealed: r.items.filter((i) => i.action !== "allow").length, blocked: r.blocked, session: session?.id ?? null, receipt: receipt.id };
  }
  if (name === "reidentify") {
    require(p, "reidentify");
    const policy = await loadPolicy(ctx);
    if (!policy.body.reidentify || !policy.body.reidentify_roles.includes(p.role)) throw new HttpError(403, "reidentify_not_allowed", "Policy does not allow this role to see real values.");
    const reid = new Reidentifier((await loadSession(ctx, String(args?.session || ""))) as SessionEntry[]);
    return { text: reid.apply(String(args?.text || "")), restored: reid.count };
  }
  if (name === "vault_lookup") {
    return detokenize(ctx, String(args?.vault || ""), { tokens: args?.tokens });
  }
  throw new HttpError(404, "unknown_tool", `No tool called ${name}.`);
}

export async function mcpHandler(ctx: Ctx): Promise<Response> {
  if (ctx.req.method === "GET") return new Response("This MCP server answers POST requests (streamable HTTP, JSON responses).", { status: 405, headers: { allow: "POST" } });
  if (ctx.req.method === "DELETE") return new Response(null, { status: 204 });
  if (!ctx.principal) {
    return json({ jsonrpc: "2.0", id: null, error: { code: -32001, message: "Send Authorization: Bearer et_live_… (create a key in the console)." } }, 401,
      { "www-authenticate": 'Bearer realm="extratunnel"' });
  }
  const msg = await readJson<any>(ctx.req);
  const batch = Array.isArray(msg) ? msg : [msg];
  const out: unknown[] = [];
  for (const m of batch) {
    if (!m || m.jsonrpc !== "2.0" || typeof m.method !== "string") { out.push({ jsonrpc: "2.0", id: m?.id ?? null, error: { code: -32600, message: "Invalid request" } }); continue; }
    if (m.id === undefined) continue; // notifications (e.g. notifications/initialized) need no answer
    const reply = (result: unknown) => out.push({ jsonrpc: "2.0", id: m.id, result });
    try {
      switch (m.method) {
        case "initialize":
          ctx.exec.waitUntil(noteClient(ctx.env, ctx.principal.ws.id, clientFrom(ctx.req.headers.get("user-agent") || "", String(m.params?.clientInfo?.name || "mcp")), "mcp").catch(() => undefined));
          reply({ protocolVersion: m.params?.protocolVersion || PROTOCOL, capabilities: { tools: { listChanged: false } },
            serverInfo: { name: "extratunnel", title: "ExtraTunnel Cloud", version: "1.0.0" },
            instructions: "Use redact before sending text that may hold personal, health, payment or secret data to any model or tool. Use reidentify on the answer only when a person needs the real values." });
          break;
        case "ping": reply({}); break;
        case "tools/list": reply({ tools: TOOLS }); break;
        case "tools/call": {
          ctx.auditTarget = String(m.params?.name || "");
          await chargeCall(ctx, "api_calls");
          try {
            const result = await callTool(ctx, String(m.params?.name || ""), m.params?.arguments || {});
            reply({ content: [{ type: "text", text: JSON.stringify(result, null, 2) }], structuredContent: result, isError: false });
          } catch (e) {
            if (!(e instanceof HttpError)) throw e;
            reply({ content: [{ type: "text", text: e.message }], isError: true });
          }
          break;
        }
        case "resources/list": reply({ resources: [] }); break;
        case "prompts/list": reply({ prompts: [] }); break;
        default: out.push({ jsonrpc: "2.0", id: m.id, error: { code: -32601, message: `Method not found: ${m.method}` } });
      }
    } catch (e) {
      out.push({ jsonrpc: "2.0", id: m.id, error: { code: e instanceof HttpError && e.status === 402 ? -32002 : -32603, message: e instanceof HttpError ? e.message : "Internal error" } });
    }
  }
  if (!out.length) return new Response(null, { status: 202 });
  return json(Array.isArray(msg) ? out : out[0], 200, { "mcp-protocol-version": PROTOCOL });
}
