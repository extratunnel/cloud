// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { makeApp, seed, addKey, auth, type TestApp } from "./helpers.ts";

const PROMPT = "Draft a reply to Maria Gonzalez (maria.g@acme.com, +44 20 7946 0958) about card 4111 1111 1111 1111.";
const REALS = ["Maria", "Gonzalez", "maria.g@acme.com", "+44 20 7946 0958", "4111 1111 1111 1111"];

let sent: { url: string; headers: Headers; body: any }[] = [];
let reply: (body: any) => Response;
const realFetch = globalThis.fetch;

beforeEach(() => {
  sent = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    const body = init.body ? JSON.parse(String(init.body)) : null;
    sent.push({ url, headers: new Headers(init.headers), body });
    return reply(body);
  }) as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

/** The fake model echoes every stand-in it was sent, so re-identification has something to restore. */
function echo(body: any): string {
  const msgs = body.messages || [];
  const last = msgs.length ? msgs[msgs.length - 1].content : body.input;
  const text = typeof last === "string" ? last : last.map((p: any) => p.text).join(" ");
  return "Sure. Writing to " + text.replace(/^Draft a reply to /, "");
}

function sseResponse(events: string[]): Response {
  const enc = new TextEncoder();
  // split events at odd places so stand-ins straddle chunk boundaries
  const raw = events.join("");
  const chunks: string[] = [];
  for (let i = 0; i < raw.length; i += 7) chunks.push(raw.slice(i, i + 7));
  return new Response(new ReadableStream({ start(c) { for (const ch of chunks) c.enqueue(enc.encode(ch)); c.close(); } }), { headers: { "content-type": "text/event-stream" } });
}

async function setup(): Promise<{ app: TestApp; key: string; wsId: string }> {
  const app = await makeApp({ OPENAI_BASE: "https://mock-openai.test/v1", ANTHROPIC_BASE: "https://mock-anthropic.test/v1" });
  const s = await seed(app, { role: "developer" });
  return { app, key: s.key, wsId: s.wsId };
}

test("OpenAI chat: prompt sealed upstream, answer re-identified, receipt verifies", async () => {
  const { app, key } = await setup();
  reply = (b) => Response.json({ id: "chatcmpl-1", object: "chat.completion", model: b.model, choices: [{ index: 0, message: { role: "assistant", content: echo(b) }, finish_reason: "stop" }] });
  const res = await app.call("POST", "/v1/gateway/openai/chat/completions", { headers: { ...auth(key), "x-provider-key": "sk-test-provider-key-123456789" },
    body: { model: "gpt-4o-mini", messages: [{ role: "system", content: "Be brief." }, { role: "user", content: PROMPT }] } });
  assert.equal(res.status, 200);
  const upstream = JSON.stringify(sent[0].body);
  for (const v of REALS) assert.ok(!upstream.includes(v), `${v} reached the provider`);
  assert.equal(sent[0].headers.get("authorization"), "Bearer sk-test-provider-key-123456789");
  const j: any = await res.json();
  for (const v of REALS) assert.ok(j.choices[0].message.content.includes(v), `${v} not restored`);
  assert.ok(Number(res.headers.get("x-extratunnel-sealed")) >= 4);
  const rid = res.headers.get("x-extratunnel-receipt")!;
  await app.settle();
  const v: any = await (await app.call("GET", `/v1/receipts/${rid}/verify`, { headers: auth(key) })).json();
  assert.equal(v.valid, true);
  assert.equal(v.receipt.provider, "openai");
  assert.ok(v.receipt.sealed.CREDIT_CARD === 1 && v.receipt.sealed.EMAIL_ADDRESS === 1);
  assert.ok(!JSON.stringify(v.receipt).includes("Gonzalez"), "receipt holds a raw value");
});

test("OpenAI chat streaming: deltas re-identified even when stand-ins are split", async () => {
  const { app, key } = await setup();
  reply = (b) => {
    const text = echo(b);
    const events = [];
    for (let i = 0; i < text.length; i += 3) events.push(`data: ${JSON.stringify({ id: "c1", object: "chat.completion.chunk", created: 1, model: "gpt-4o", choices: [{ index: 0, delta: { content: text.slice(i, i + 3) }, finish_reason: null }] })}\n\n`);
    events.push(`data: ${JSON.stringify({ id: "c1", object: "chat.completion.chunk", created: 1, model: "gpt-4o", choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\n`, "data: [DONE]\n\n");
    return sseResponse(events);
  };
  const res = await app.call("POST", "/v1/gateway/openai/chat/completions", { headers: { ...auth(key), "x-provider-key": "sk-test-provider-key-123456789" },
    body: { model: "gpt-4o", stream: true, messages: [{ role: "user", content: PROMPT }] } });
  const raw = await res.text();
  let out = "";
  for (const line of raw.split("\n")) if (line.startsWith("data: {")) out += JSON.parse(line.slice(6)).choices[0].delta.content || "";
  assert.ok(raw.trim().endsWith("data: [DONE]"));
  for (const v of REALS) assert.ok(out.includes(v), `${v} not restored in stream: ${out}`);
  await app.settle();
  const rows = app.db.raw.prepare("SELECT body FROM receipts").all() as any[];
  assert.equal(rows.length, 1);
  assert.equal(JSON.parse(rows[0].body).stream, true);
});

test("OpenAI Responses API streaming", async () => {
  const { app, key } = await setup();
  reply = (b) => {
    const text = echo(b);
    const ev = (o: any) => `event: ${o.type}\ndata: ${JSON.stringify(o)}\n\n`;
    const events = [ev({ type: "response.created", response: { id: "r1", output: [] } })];
    for (let i = 0; i < text.length; i += 4) events.push(ev({ type: "response.output_text.delta", item_id: "m1", output_index: 0, content_index: 0, delta: text.slice(i, i + 4) }));
    events.push(ev({ type: "response.output_text.done", item_id: "m1", output_index: 0, content_index: 0, text }));
    events.push(ev({ type: "response.completed", response: { id: "r1", output: [{ type: "message", content: [{ type: "output_text", text }] }] } }));
    return sseResponse(events);
  };
  const res = await app.call("POST", "/v1/gateway/openai/responses", { headers: { ...auth(key), "x-provider-key": "sk-test-provider-key-123456789" },
    body: { model: "gpt-4.1", stream: true, input: PROMPT } });
  const raw = await res.text();
  assert.ok(!JSON.stringify(sent[0].body).includes("Gonzalez"));
  let deltas = "", done = "", completed = "";
  for (const block of raw.split("\n\n")) {
    const d = block.split("\n").find((l) => l.startsWith("data: "));
    if (!d) continue;
    const o = JSON.parse(d.slice(6));
    if (o.type === "response.output_text.delta") deltas += o.delta;
    if (o.type === "response.output_text.done") done = o.text;
    if (o.type === "response.completed") completed = o.response.output[0].content[0].text;
  }
  for (const v of REALS) { assert.ok(deltas.includes(v), "delta " + v); assert.ok(done.includes(v)); assert.ok(completed.includes(v)); }
});

test("Anthropic messages streaming with x-api-key provider key and x-et-key", async () => {
  const { app, key } = await setup();
  reply = (b) => {
    const text = echo(b);
    const ev = (o: any) => `event: ${o.type}\ndata: ${JSON.stringify(o)}\n\n`;
    const events = [ev({ type: "message_start", message: { id: "m1", content: [] } }), ev({ type: "content_block_start", index: 0, content_block: { type: "text", text: "" } })];
    for (let i = 0; i < text.length; i += 5) events.push(ev({ type: "content_block_delta", index: 0, delta: { type: "text_delta", text: text.slice(i, i + 5) } }));
    events.push(ev({ type: "content_block_stop", index: 0 }), ev({ type: "message_stop" }));
    return sseResponse(events);
  };
  const res = await app.call("POST", "/v1/gateway/anthropic/v1/messages", { headers: { "x-et-key": key, "x-api-key": "sk-ant-api03-provider-key-abcdefghijkl", "anthropic-version": "2023-06-01" },
    body: { model: "claude-sonnet-4-5", max_tokens: 200, stream: true, system: "You help support agents.", messages: [{ role: "user", content: [{ type: "text", text: PROMPT }] }] } });
  assert.equal(res.status, 200);
  assert.equal(sent[0].headers.get("x-api-key"), "sk-ant-api03-provider-key-abcdefghijkl");
  assert.ok(sent[0].url.endsWith("/messages"));
  let out = "";
  for (const block of (await res.text()).split("\n\n")) {
    const d = block.split("\n").find((l) => l.startsWith("data: "));
    if (d) { const o = JSON.parse(d.slice(6)); if (o.type === "content_block_delta") out += o.delta.text; }
  }
  for (const v of REALS) assert.ok(out.includes(v), `${v} not restored: ${out}`);
});

test("Anthropic non-streaming, stored provider key", async () => {
  const { app, key, wsId } = await setup();
  const admin = await addKey(app, wsId, "admin");
  assert.equal((await app.call("PUT", "/v1/provider-keys/anthropic", { headers: auth(admin), body: { key: "sk-ant-api03-stored-key-abcdefghijklmn" } })).status, 200);
  const stored = app.db.raw.prepare("SELECT enc FROM provider_keys").get() as any;
  assert.ok(!stored.enc.includes("stored-key"), "provider key stored in plain text");
  reply = (b) => Response.json({ id: "m1", type: "message", content: [{ type: "text", text: echo(b) }] });
  const res = await app.call("POST", "/v1/gateway/anthropic/messages", { headers: auth(key), body: { model: "claude-haiku-4-5", max_tokens: 100, messages: [{ role: "user", content: PROMPT }] } });
  assert.equal(sent[0].headers.get("x-api-key"), "sk-ant-api03-stored-key-abcdefghijklmn");
  const j: any = await res.json();
  for (const v of REALS) assert.ok(j.content[0].text.includes(v));
});

test("policy: blocked types stop the call before the provider; model allowlist enforced", async () => {
  const { app, key, wsId } = await setup();
  const admin = await addKey(app, wsId, "admin");
  const pol: any = await (await app.call("POST", "/v1/policies", { headers: auth(admin), body: { name: "Strict", preset: "pci", is_default: true } })).json();
  assert.equal(pol.is_default, true);
  reply = () => Response.json({});
  const blocked = await app.call("POST", "/v1/gateway/openai/chat/completions", { headers: { ...auth(key), "x-provider-key": "sk-test-provider-key-123456789" },
    body: { model: "gpt-4o", messages: [{ role: "user", content: "Charge card 4111 1111 1111 1111 with CVV 381." }] } });
  assert.equal(blocked.status, 403);
  assert.equal(((await blocked.json()) as any).error.type, "blocked_by_policy");
  assert.equal(sent.length, 0);
  await app.call("PUT", `/v1/policies/${pol.id}`, { headers: auth(admin), body: { name: "Strict", body: { ...pol.body, models_allowed: ["gpt-4o-mini"] } } });
  const denied = await app.call("POST", "/v1/gateway/openai/chat/completions", { headers: { ...auth(key), "x-provider-key": "sk-test-provider-key-123456789" },
    body: { model: "gpt-4o", messages: [{ role: "user", content: "hello" }] } });
  assert.equal(denied.status, 403);
  assert.equal(((await denied.json()) as any).error.code, "model_not_allowed");
});

test("gateway without any provider key explains what to do", async () => {
  const { app, key } = await setup();
  const res = await app.call("POST", "/v1/gateway/openai/chat/completions", { headers: auth(key), body: { model: "gpt-4o", messages: [{ role: "user", content: "hi" }] } });
  assert.equal(res.status, 400);
  assert.match(((await res.json()) as any).error.message, /x-provider-key/);
});
