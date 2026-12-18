// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// The AI gateway (the tunnel). OpenAI- and Anthropic-compatible: point the SDK's base URL here and the
// gateway seals private values in the prompt (by workspace policy), forwards the call with the customer's
// own provider key, puts the real values back into the answer (streaming too), and signs a receipt.
// Real values stay in this Worker's memory for the length of the call only.
import type { Ctx } from "./env.ts";
import { ROLE_PERMS } from "./env.ts";
import { HttpError, json, now, readJson, newId } from "./util.ts";
import { workspaceHmacKey, workspaceAesKey, aesOpen, aesSeal } from "./crypto.ts";
import { one, all, run, chargeCall, meter } from "./db.ts";
import { require } from "./auth.ts";
import { Sealer, Reidentifier, ReidStream, type RedactedItem } from "./redact/redact.ts";
import { loadPolicy } from "./policies.ts";
import { checkModel, ruleFn, withMode } from "./policy.ts";
import { appendReceipt } from "./receipts.ts";
import { isProtected, clientFrom, noteClient } from "./protection.ts";

export type Provider = "openai" | "anthropic";
const UPSTREAM: Record<Provider, string> = { openai: "https://api.openai.com/v1", anthropic: "https://api.anthropic.com/v1" };
const PASS_HEADERS: Record<Provider, string[]> = {
  openai: ["openai-organization", "openai-project", "openai-beta", "idempotency-key"],
  anthropic: ["anthropic-version", "anthropic-beta", "idempotency-key"],
};

export function providerError(provider: Provider, status: number, code: string, message: string): Response {
  if (provider === "anthropic") return json({ type: "error", error: { type: code, message } }, status);
  return json({ error: { message, type: code, code } }, status);
}

// ------------------------------------------------------------------ provider keys
export async function storedProviderKey(ctx: Ctx, provider: Provider): Promise<string | null> {
  const ws = ctx.principal!.ws;
  const row = await one<any>(ctx.env, "SELECT enc FROM provider_keys WHERE workspace_id = ? AND provider = ?", ws.id, provider);
  if (!row) return null;
  return aesOpen(await workspaceAesKey(ctx.env.MASTER_KEY, ws.id), row.enc, "provider:" + provider);
}

export async function setProviderKey(ctx: Ctx, provider: string, body: any) {
  const p = require(ctx.principal, "settings.write");
  if (provider !== "openai" && provider !== "anthropic") throw new HttpError(400, "bad_provider", "Provider must be openai or anthropic.");
  const key = String(body.key || "").trim();
  if (key.length < 20 || key.length > 300 || /\s/.test(key)) throw new HttpError(400, "bad_key", "That does not look like a provider API key.");
  const enc = await aesSeal(await workspaceAesKey(ctx.env.MASTER_KEY, p.ws.id), key, "provider:" + provider);
  await run(ctx.env, "INSERT INTO provider_keys(workspace_id, provider, enc, last4, updated_by, updated_at) VALUES(?,?,?,?,?,?) ON CONFLICT(workspace_id, provider) DO UPDATE SET enc = excluded.enc, last4 = excluded.last4, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
    p.ws.id, provider, enc, key.slice(-4), p.label, now());
  ctx.auditTarget = provider;
  return { provider, last4: key.slice(-4), stored: true };
}

export async function listProviderKeys(ctx: Ctx) {
  const p = ctx.principal!;
  return { data: await all(ctx.env, "SELECT provider, last4, updated_by, updated_at FROM provider_keys WHERE workspace_id = ?", p.ws.id) };
}

export async function deleteProviderKey(ctx: Ctx, provider: string) {
  const p = require(ctx.principal, "settings.write");
  await run(ctx.env, "DELETE FROM provider_keys WHERE workspace_id = ? AND provider = ?", p.ws.id, provider);
  ctx.auditTarget = provider;
  return { provider, deleted: true };
}

/** The provider key: x-provider-key, else a non-ExtraTunnel Authorization / x-api-key, else the stored one. */
async function providerKey(ctx: Ctx, provider: Provider): Promise<string> {
  const h = ctx.req.headers;
  const direct = h.get("x-provider-key");
  if (direct) return direct.trim();
  const auth = /^Bearer\s+(\S+)$/i.exec(h.get("authorization") || "")?.[1];
  if (auth && !auth.startsWith("et_")) return auth;
  const xk = h.get("x-api-key");
  if (xk && !xk.startsWith("et_")) return xk.trim();
  const stored = await storedProviderKey(ctx, provider);
  if (stored) return stored;
  throw new HttpError(400, "no_provider_key", `No ${provider} key. Save one in the console (Gateway) or send it in the x-provider-key header.`);
}

// ------------------------------------------------------------------ sealing the request
type SealFn = (s: string) => Promise<string>;

async function sealParts(content: any, seal: SealFn, textKeys = ["text"]): Promise<any> {
  if (typeof content === "string") return seal(content);
  if (!Array.isArray(content)) return content;
  for (const part of content) {
    if (!part || typeof part !== "object") continue;
    for (const k of textKeys) if (typeof part[k] === "string") part[k] = await seal(part[k]);
    if (part.type === "tool_result" && part.content !== undefined) part.content = await sealParts(part.content, seal);
    if (part.type === "tool_use" && part.input) part.input = await sealDeep(part.input, seal);
  }
  return content;
}

async function sealDeep(v: any, seal: SealFn): Promise<any> {
  if (typeof v === "string") return seal(v);
  if (Array.isArray(v)) { for (let i = 0; i < v.length; i++) v[i] = await sealDeep(v[i], seal); return v; }
  if (v && typeof v === "object") { for (const k of Object.keys(v)) v[k] = await sealDeep(v[k], seal); return v; }
  return v;
}

export async function sealRequest(kind: "chat" | "responses" | "messages", body: any, seal: SealFn): Promise<void> {
  if (kind === "chat") {
    for (const m of body.messages || []) {
      if (m.content !== undefined && m.content !== null) m.content = await sealParts(m.content, seal);
      for (const tc of m.tool_calls || []) if (tc?.function && typeof tc.function.arguments === "string") tc.function.arguments = await seal(tc.function.arguments);
    }
  } else if (kind === "responses") {
    if (typeof body.instructions === "string") body.instructions = await seal(body.instructions);
    if (typeof body.input === "string") body.input = await seal(body.input);
    else if (Array.isArray(body.input)) {
      for (const it of body.input) {
        if (!it || typeof it !== "object") continue;
        if (it.content !== undefined) it.content = await sealParts(it.content, seal);
        if (typeof it.output === "string") it.output = await seal(it.output);
        if (typeof it.arguments === "string") it.arguments = await seal(it.arguments);
      }
    }
  } else {
    if (typeof body.system === "string") body.system = await seal(body.system);
    else if (Array.isArray(body.system)) body.system = await sealParts(body.system, seal);
    for (const m of body.messages || []) if (m.content !== undefined) m.content = await sealParts(m.content, seal);
  }
}

// ------------------------------------------------------------------ SSE
export function sseEvents(onEvent: (ev: { event?: string; data: string }) => string | string[]): TransformStream<Uint8Array, Uint8Array> {
  const dec = new TextDecoder(), enc = new TextEncoder();
  let buf = "";
  const handle = (block: string, ctl: TransformStreamDefaultController<Uint8Array>) => {
    if (!block.trim()) return;
    let event: string | undefined;
    const data: string[] = [];
    const other: string[] = [];
    for (const line of block.split("\n")) {
      if (line.startsWith("event:")) event = line.slice(6).trim();
      else if (line.startsWith("data:")) data.push(line.slice(5).replace(/^ /, ""));
      else if (line) other.push(line);
    }
    if (!data.length) { ctl.enqueue(enc.encode(block + "\n\n")); return; }
    const out = onEvent({ event, data: data.join("\n") });
    for (const o of Array.isArray(out) ? out : [out]) if (o) ctl.enqueue(enc.encode((other.length ? other.join("\n") + "\n" : "") + o));
  };
  return new TransformStream({
    transform(chunk, ctl) {
      buf += dec.decode(chunk, { stream: true }).replace(/\r\n/g, "\n");
      let i;
      while ((i = buf.indexOf("\n\n")) >= 0) { handle(buf.slice(0, i), ctl); buf = buf.slice(i + 2); }
    },
    flush(ctl) { if (buf) handle(buf, ctl); },
  });
}

const sse = (data: unknown, event?: string) => (event ? `event: ${event}\n` : "") + `data: ${typeof data === "string" ? data : JSON.stringify(data)}\n\n`;

function openaiChatStream(reid: Reidentifier): (ev: { event?: string; data: string }) => string[] {
  const streams = new Map<string, ReidStream>();
  const get = (k: string) => { let s = streams.get(k); if (!s) { s = new ReidStream(reid); streams.set(k, s); } return s; };
  let lastId = "", lastModel = "", created = 0;
  return ({ data }) => {
    if (data.trim() === "[DONE]") {
      const rest: string[] = [];
      for (const [k, s] of streams) {
        const t = s.flush();
        if (t && k.startsWith("c:")) rest.push(sse({ id: lastId, object: "chat.completion.chunk", created, model: lastModel, choices: [{ index: +k.slice(2), delta: { content: t }, finish_reason: null }] }));
      }
      return [...rest, sse("[DONE]")];
    }
    let obj: any;
    try { obj = JSON.parse(data); } catch { return [sse(data)]; }
    lastId = obj.id || lastId; lastModel = obj.model || lastModel; created = obj.created || created;
    for (const ch of obj.choices || []) {
      const d = ch.delta || {};
      const cs = get("c:" + ch.index);
      if (typeof d.content === "string") d.content = cs.feed(d.content);
      for (const tc of d.tool_calls || []) {
        if (tc.function && typeof tc.function.arguments === "string") tc.function.arguments = get(`t:${ch.index}:${tc.index}`).feed(tc.function.arguments);
      }
      if (ch.finish_reason) {
        const rest = cs.flush();
        if (rest) d.content = (d.content || "") + rest;
        for (const [k, s] of streams) {
          if (k.startsWith(`t:${ch.index}:`)) {
            const r = s.flush();
            if (r) { d.tool_calls = d.tool_calls || []; d.tool_calls.push({ index: +k.split(":")[2], function: { arguments: r } }); }
          }
        }
        ch.delta = d;
      }
    }
    return [sse(obj)];
  };
}

function openaiResponsesStream(reid: Reidentifier): (ev: { event?: string; data: string }) => string[] {
  const streams = new Map<string, ReidStream>();
  const get = (k: string) => { let s = streams.get(k); if (!s) { s = new ReidStream(reid); streams.set(k, s); } return s; };
  return ({ event, data }) => {
    let obj: any;
    try { obj = JSON.parse(data); } catch { return [sse(data, event)]; }
    const type = obj.type || event;
    const key = `${obj.item_id}:${obj.output_index}:${obj.content_index ?? ""}`;
    if (type === "response.output_text.delta" || type === "response.function_call_arguments.delta") {
      obj.delta = get(key).feed(obj.delta || "");
      return [sse(obj, event)];
    }
    if (type === "response.output_text.done" || type === "response.function_call_arguments.done") {
      const out: string[] = [];
      const s = streams.get(key);
      const rest = s ? s.flush() : "";
      if (rest) out.push(sse({ ...obj, type: type.replace(".done", ".delta"), delta: rest, text: undefined, arguments: undefined },
        event ? event.replace(".done", ".delta") : undefined));
      if (typeof obj.text === "string") obj.text = reid.apply(obj.text);
      if (typeof obj.arguments === "string") obj.arguments = reid.apply(obj.arguments);
      out.push(sse(obj, event));
      return out;
    }
    if (obj.response) obj.response = reid.deep(obj.response);
    if (obj.item) obj.item = reid.deep(obj.item);
    if (obj.part) obj.part = reid.deep(obj.part);
    return [sse(obj, event)];
  };
}

function anthropicStream(reid: Reidentifier): (ev: { event?: string; data: string }) => string[] {
  const streams = new Map<number, { s: ReidStream; kind: string }>();
  return ({ event, data }) => {
    let obj: any;
    try { obj = JSON.parse(data); } catch { return [sse(data, event)]; }
    if (obj.type === "content_block_delta") {
      const d = obj.delta || {};
      let st = streams.get(obj.index);
      if (!st) { st = { s: new ReidStream(reid), kind: d.type }; streams.set(obj.index, st); }
      if (d.type === "text_delta") d.text = st.s.feed(d.text || "");
      else if (d.type === "input_json_delta") d.partial_json = st.s.feed(d.partial_json || "");
      return [sse(obj, event)];
    }
    if (obj.type === "content_block_stop") {
      const st = streams.get(obj.index);
      const out: string[] = [];
      const rest = st ? st.s.flush() : "";
      if (rest && st) {
        const delta = st.kind === "input_json_delta" ? { type: "input_json_delta", partial_json: rest } : { type: "text_delta", text: rest };
        out.push(sse({ type: "content_block_delta", index: obj.index, delta }, "content_block_delta"));
      }
      out.push(sse(obj, event));
      return out;
    }
    if (obj.type === "content_block_start" && obj.content_block) obj.content_block = reid.deep(obj.content_block);
    return [sse(obj, event)];
  };
}

// ------------------------------------------------------------------ the call
export async function gatewayCall(ctx: Ctx, provider: Provider, kind: "chat" | "responses" | "messages" | "count_tokens"): Promise<Response> {
  const p = require(ctx.principal, "gateway");
  const started = Date.now();
  if (kind !== "count_tokens") await chargeCall(ctx, "gateway_calls");
  const policy = await loadPolicy(ctx);
  const body = await readJson<any>(ctx.req, 4_000_000);
  const model = String(body.model || "");
  checkModel(policy.body, provider, model);
  const pkey = await providerKey(ctx, provider);
  const modeHeader = ctx.req.headers.get("x-et-mode") || undefined;
  const pol = withMode(policy.body, modeHeader);
  const sealer = new Sealer(await workspaceHmacKey(ctx.env.MASTER_KEY, p.ws.id));
  const items: RedactedItem[] = [];
  const blocked = new Set<string>();
  const rule = ruleFn(pol);
  const on = isProtected(p.ws.settings);
  const client = clientFrom(ctx.req.headers.get("user-agent") || "");
  ctx.exec.waitUntil(noteClient(ctx.env, p.ws.id, client, "gateway").catch(() => undefined));
  if (on) await sealRequest(kind === "count_tokens" ? "messages" : kind, body, async (s) => {
    if (!s || s.length < 3) return s;
    const r = await sealer.seal(s, rule, { minConfidence: pol.min_confidence, mode: pol.detection });
    items.push(...r.items);
    r.blocked.forEach((b) => blocked.add(b));
    return r.text;
  });
  const endpoint = kind === "chat" ? "chat.completions" : kind === "responses" ? "responses" : kind === "count_tokens" ? "messages.count_tokens" : "messages";
  const receiptId = newId("rcpt", 20);
  const sealedCount = items.filter((i) => i.action !== "allow").length;
  const base = { id: receiptId, surface: "gateway" as const, actor: p.label, provider, model, endpoint, policy: policy.id, stream: !!body.stream, items, extra: { client, ...(on ? {} : { protection: "off" }) } };
  ctx.auditTarget = `${provider}/${model}`;
  ctx.auditMeta = { sealed: sealedCount, receipt: receiptId };
  if (sealedCount) ctx.exec.waitUntil(meter(ctx.env, p.ws.id, "values_sealed", sealedCount));

  if (blocked.size) {
    await appendReceipt(ctx.env, p.ws.id, { ...base, verdict: "blocked", status: 403, latency_ms: Date.now() - started });
    const res = providerError(provider, 403, "blocked_by_policy", `${pol.block_message} (${[...blocked].join(", ")})`);
    res.headers.set("x-extratunnel-receipt", receiptId);
    return res;
  }

  const headers: Record<string, string> = { "content-type": "application/json" };
  if (provider === "openai") headers.authorization = "Bearer " + pkey;
  else { headers["x-api-key"] = pkey; headers["anthropic-version"] = ctx.req.headers.get("anthropic-version") || "2023-06-01"; }
  for (const h of PASS_HEADERS[provider]) { const v = ctx.req.headers.get(h); if (v) headers[h] = v; }
  const upstreamBase = (provider === "openai" ? ctx.env.OPENAI_BASE : ctx.env.ANTHROPIC_BASE) || UPSTREAM[provider];
  const path = kind === "chat" ? "/chat/completions" : kind === "responses" ? "/responses" : kind === "count_tokens" ? "/messages/count_tokens" : "/messages";
  let up: Response;
  try {
    up = await fetch(upstreamBase + path, { method: "POST", headers, body: JSON.stringify(body) });
  } catch {
    ctx.exec.waitUntil(appendReceipt(ctx.env, p.ws.id, { ...base, verdict: "error", status: 502, latency_ms: Date.now() - started }));
    return providerError(provider, 502, "upstream_unreachable", `Could not reach ${provider}.`);
  }

  const canReid = pol.reidentify && pol.reidentify_roles.includes(p.role) && ROLE_PERMS[p.role].has("reidentify") &&
    ctx.req.headers.get("x-et-reidentify") !== "false";
  const reid = new Reidentifier(canReid ? sealer.sessionEntries() : []);
  const outHeaders = new Headers({ "content-type": up.headers.get("content-type") || "application/json", "x-extratunnel-receipt": receiptId,
    "x-extratunnel-sealed": String(sealedCount), "cache-control": "no-store" });
  for (const h of ["x-request-id", "request-id", "openai-processing-ms", "anthropic-ratelimit-requests-remaining"]) { const v = up.headers.get(h); if (v) outHeaders.set(h, v); }
  const verdict = !on ? "unprotected" : sealedCount ? "sealed" : "clean";
  if (!on) outHeaders.set("x-extratunnel-protection", "off");

  if (!up.ok) {
    ctx.exec.waitUntil(appendReceipt(ctx.env, p.ws.id, { ...base, verdict: "error", status: up.status, latency_ms: Date.now() - started }));
    return new Response(up.body, { status: up.status, headers: outHeaders });
  }

  const isStream = (up.headers.get("content-type") || "").includes("text/event-stream");
  if (isStream && up.body) {
    const handler = kind === "chat" ? openaiChatStream(reid) : kind === "responses" ? openaiResponsesStream(reid) : anthropicStream(reid);
    const t = sseEvents(handler);
    const done = up.body.pipeTo(t.writable).catch(() => undefined).then(() =>
      appendReceipt(ctx.env, p.ws.id, { ...base, verdict, status: up.status, latency_ms: Date.now() - started, restored: reid.count }));
    ctx.exec.waitUntil(done);
    return new Response(t.readable, { status: up.status, headers: outHeaders });
  }

  const raw = await up.text();
  let answer: any;
  try { answer = JSON.parse(raw); } catch {
    ctx.exec.waitUntil(appendReceipt(ctx.env, p.ws.id, { ...base, verdict, status: up.status, latency_ms: Date.now() - started }));
    return new Response(raw, { status: up.status, headers: outHeaders });
  }
  if (answer && canReid) {
    if (kind === "chat" && answer.choices) answer.choices = reid.deep(answer.choices);
    if (kind === "responses") { if (answer.output) answer.output = reid.deep(answer.output); if (typeof answer.output_text === "string") answer.output_text = reid.apply(answer.output_text); }
    if ((kind === "messages") && answer.content) answer.content = reid.deep(answer.content);
  }
  await appendReceipt(ctx.env, p.ws.id, { ...base, verdict, status: up.status, latency_ms: Date.now() - started, restored: reid.count });
  return new Response(JSON.stringify(answer), { status: up.status, headers: outHeaders });
}

export async function gatewayModels(ctx: Ctx, only?: Provider): Promise<Response> {
  require(ctx.principal, "gateway");
  const policy = await loadPolicy(ctx);
  const which: Provider[] = only ? [only] : (["openai", "anthropic"] as Provider[]).filter((x) => policy.body.providers_allowed.includes(x));
  const data: any[] = [];
  const errors: Record<string, string> = {};
  for (const prov of which) {
    let key: string;
    try { key = await providerKey(ctx, prov); } catch { errors[prov] = "no key"; continue; }
    const headers: Record<string, string> = prov === "openai" ? { authorization: "Bearer " + key } : { "x-api-key": key, "anthropic-version": "2023-06-01" };
    const base = (prov === "openai" ? ctx.env.OPENAI_BASE : ctx.env.ANTHROPIC_BASE) || UPSTREAM[prov];
    try {
      const r = await fetch(base + "/models", { headers });
      if (!r.ok) { errors[prov] = `HTTP ${r.status}`; continue; }
      const j: any = await r.json();
      for (const m of j.data || []) {
        const allowed = policy.body.models_allowed.some((g) => new RegExp("^" + g.split("*").map((x) => x.replace(/[.+?^${}()|[\]\\]/g, "\\$&")).join(".*") + "$", "i").test(m.id));
        if (allowed) data.push({ ...m, provider: prov });
      }
    } catch { errors[prov] = "unreachable"; }
  }
  if (only && errors[only]) return providerError(only, 400, "models_unavailable", `Could not list ${only} models (${errors[only]}).`);
  return json({ object: "list", data, ...(Object.keys(errors).length ? { errors } : {}) });
}
