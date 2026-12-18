// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Real-world scenarios end to end through the Worker: the switch, law packs, coding agents, MCP, industries,
// data subject requests, retention and agreements. The model is a fake that records exactly what reached it.
import { test, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { makeApp, seed, addKey, auth, type TestApp } from "./helpers.ts";

let sent: { url: string; headers: Headers; body: any }[] = [];
const realFetch = globalThis.fetch;
beforeEach(() => {
  sent = [];
  globalThis.fetch = (async (url: string, init: RequestInit) => {
    const body = init.body ? JSON.parse(String(init.body)) : null;
    sent.push({ url, headers: new Headers(init.headers), body });
    if (String(url).endsWith("/count_tokens")) return Response.json({ input_tokens: 42 });
    if (String(url).includes("anthropic")) {
      const last = body.messages[body.messages.length - 1];
      const text = typeof last.content === "string" ? last.content : JSON.stringify(last.content);
      return Response.json({ id: "msg_1", type: "message", role: "assistant", model: body.model, content: [{ type: "text", text: "Echo: " + text }], stop_reason: "end_turn" });
    }
    const last = body.messages[body.messages.length - 1];
    return Response.json({ id: "c1", object: "chat.completion", model: body.model, choices: [{ index: 0, message: { role: "assistant", content: "Echo: " + last.content }, finish_reason: "stop" }] });
  }) as typeof fetch;
});
afterEach(() => { globalThis.fetch = realFetch; });

async function setup(role = "admin") {
  const app = await makeApp({ OPENAI_BASE: "https://mock-openai.test/v1", ANTHROPIC_BASE: "https://mock-anthropic.test/v1" });
  const s = await seed(app, { role });
  return { app, ...s };
}
const PK = { "x-provider-key": "sk-test-provider-key-123456789" };
const upstream = () => JSON.stringify(sent.map((s) => s.body));

async function chat(app: TestApp, key: string, content: string, extra: Record<string, string> = {}) {
  return app.call("POST", "/v1/gateway/openai/chat/completions", { headers: { ...auth(key), ...PK, ...extra }, body: { model: "gpt-4o-mini", messages: [{ role: "user", content }] } });
}

// ------------------------------------------------------------------ industries
const INDUSTRY: [string, string, string[]][] = [
  ["hotel chain: guest folio and passport at check-in",
    "Guest Sofia Rossi, passport YA1234567, card 4111 1111 1111 1111 exp 09/28, email sofia.rossi@example.it, phone +39 06 6982 1234, staying in room 1204. Write a polite upgrade offer.",
    ["Sofia Rossi", "4111 1111 1111 1111", "sofia.rossi@example.it", "+39 06 6982 1234"]],
  ["hospital: discharge summary",
    "Discharge summary for James Okafor, DOB 14/03/1961, MRN 00482211, NHS number 943 476 5919. Diagnosed with type 2 diabetes. Summarise for the GP.",
    ["James Okafor", "00482211", "943 476 5919"]],
  ["bank: KYC and wire",
    "Customer Hannah Schmidt (IBAN DE89 3704 0044 0532 0130 00, SSN 123-45-6789) asked why the wire failed. Draft a reply to hannah.schmidt@contoso.de.",
    ["Hannah Schmidt", "DE89 3704 0044 0532 0130 00", "123-45-6789", "hannah.schmidt@contoso.de"]],
  ["retail support: card on file",
    "Refund order 88123 for Priya Raman, card 5555 5555 5555 4444, call her on (415) 555-0132.",
    ["Priya Raman", "5555 5555 5555 4444", "(415) 555-0132"]],
];
for (const [name, prompt, reals] of INDUSTRY) {
  test(`industry · ${name}: real values never reach the model and come back in the answer`, async () => {
    const { app, key } = await setup();
    const res = await chat(app, key, prompt);
    assert.equal(res.status, 200);
    for (const v of reals) assert.ok(!upstream().includes(v), `${v} reached the model`);
    const j: any = await res.json();
    for (const v of reals) assert.ok(j.choices[0].message.content.includes(v), `${v} was not put back`);
  });
}

// ------------------------------------------------------------------ coding agents
test("Claude Code shaped request: system blocks, tool_result with .env secrets, count_tokens, client detected", async () => {
  const { app, key } = await setup();
  const envFile = "DATABASE_URL=postgres://admin:Sup3rS3cret!@db.internal:5432/prod\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nSTRIPE_KEY=sk_live_51HxQ2bKZ8vR3nT9pL0mW4yE6uI8oA2sD4fG6hJ8kL0z";
  const body = { model: "claude-opus-5-5", max_tokens: 1024, system: [{ type: "text", text: "You are Claude Code." }],
    messages: [{ role: "user", content: [{ type: "text", text: "Why does the app fail to boot? Owner is alice.wong@acme.io" }] },
      { role: "assistant", content: [{ type: "tool_use", id: "t1", name: "Read", input: { file_path: "/app/.env" } }] },
      { role: "user", content: [{ type: "tool_result", tool_use_id: "t1", content: envFile }] }] };
  const h = { ...auth(key), "x-api-key": "sk-ant-test-provider-key-0123456789", "user-agent": "claude-cli/2.1.0 (external, cli)", "anthropic-version": "2023-06-01" };
  const res = await app.call("POST", "/v1/gateway/anthropic/v1/messages", { headers: h, body });
  assert.equal(res.status, 200);
  for (const v of ["alice.wong@acme.io", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "sk_live_51HxQ2bKZ8vR3nT9pL0mW4yE6uI8oA2sD4fG6hJ8kL0z"]) assert.ok(!upstream().includes(v), `${v} reached the model`);
  const ct = await app.call("POST", "/v1/gateway/anthropic/v1/messages/count_tokens", { headers: h, body: { model: body.model, messages: body.messages } });
  assert.equal(ct.status, 200);
  assert.equal(((await ct.json()) as any).input_tokens, 42);
  assert.ok(sent[1].url.endsWith("/messages/count_tokens"));
  assert.ok(!JSON.stringify(sent[1].body).includes("alice.wong@acme.io"));
  await app.settle();
  const pr: any = await (await app.call("GET", "/v1/protection", { headers: auth(key) })).json();
  assert.equal(pr.clients[0].client, "claude_code");
  assert.equal(pr.clients[0].calls, 2);
});

test("OpenAI SDK and Cursor user agents are recognised", async () => {
  const { app, key } = await setup();
  await chat(app, key, "hi there", { "user-agent": "OpenAI/Python 1.54.0" });
  await chat(app, key, "hi again", { "user-agent": "Cursor/2.3 (darwin)" });
  await app.settle();
  const pr: any = await (await app.call("GET", "/v1/protection", { headers: auth(key) })).json();
  assert.deepEqual(pr.clients.map((c: any) => c.client).sort(), ["cursor", "openai_python"]);
});

// ------------------------------------------------------------------ the switch
test("switch off: the gateway forwards unchanged and the receipt says protection was off; on again seals", async () => {
  const { app, key } = await setup();
  const off: any = await (await app.call("PUT", "/v1/protection", { headers: auth(key), body: { on: false } })).json();
  assert.equal(off.on, false);
  const r1 = await chat(app, key, "Email maria.g@acme.com about her card 4111 1111 1111 1111");
  assert.equal(r1.headers.get("x-extratunnel-protection"), "off");
  assert.ok(upstream().includes("maria.g@acme.com"));
  await app.settle();
  const v: any = await (await app.call("GET", `/v1/receipts/${r1.headers.get("x-extratunnel-receipt")}/verify`, { headers: auth(key) })).json();
  assert.equal(v.receipt.verdict, "unprotected");
  assert.equal(v.receipt.protection, "off");
  sent = [];
  await app.call("PUT", "/v1/protection", { headers: auth(key), body: { on: true } });
  await chat(app, key, "Email maria.g@acme.com about her card 4111 1111 1111 1111");
  assert.ok(!upstream().includes("maria.g@acme.com"));
  const audit: any = await (await app.call("GET", "/v1/audit?action=protection.update", { headers: auth(key) })).json();
  assert.ok(audit.data.length >= 2);
});

test("switch needs settings permission: a developer key cannot turn protection off", async () => {
  const { app, wsId } = await setup();
  const dev = await addKey(app, wsId, "developer");
  const r = await app.call("PUT", "/v1/protection", { headers: auth(dev), body: { on: false } });
  assert.equal(r.status, 403);
});

test("law packs: HIPAA + PCI merge strictest rules into the default policy and change what is sealed", async () => {
  const { app, key } = await setup();
  // default policy lets plain dates pass
  await chat(app, key, "Appointment on 2026-03-14 for card 4111 1111 1111 1111 cvv 123");
  assert.ok(upstream().includes("2026-03-14"));
  sent = [];
  const pr: any = await (await app.call("PUT", "/v1/protection", { headers: auth(key), body: { packs: ["hipaa", "pci"] } })).json();
  assert.deepEqual(pr.packs, ["hipaa", "pci"]);
  assert.equal(pr.policy.name, "Laws: HIPAA + PCI DSS");
  const r = await chat(app, key, "Appointment on 2026-03-14 for card 4111 1111 1111 1111 cvv 123");
  // PCI blocks security codes: the call stops before the model
  assert.equal(r.status, 403);
  assert.equal(sent.length, 0);
  const r2 = await chat(app, key, "Appointment on 2026-03-14 for patient Tom Baker");
  assert.equal(r2.status, 200);
  assert.ok(!upstream().includes("2026-03-14"), "HIPAA should seal dates");
  const pols: any = await (await app.call("GET", "/v1/policies", { headers: auth(key) })).json();
  assert.equal(pols.data.find((p: any) => p.is_default).body.entities.CARD_CVV.action, "block");
});

test("law packs with no shared region report the conflict", async () => {
  const { app, key } = await setup();
  const pr: any = await (await app.call("PUT", "/v1/protection", { headers: auth(key), body: { packs: ["gdpr", "dpdp"] } })).json();
  assert.equal(pr.conflicts.length, 1);
  const bad = await app.call("PUT", "/v1/protection", { headers: auth(key), body: { packs: ["nope"] } });
  assert.equal(bad.status, 400);
});

// ------------------------------------------------------------------ MCP
test("MCP: initialize records the client, tools/list, redact then reidentify round trip", async () => {
  const { app, key } = await setup();
  const rpc = (id: number, method: string, params: any = {}) => app.call("POST", "/mcp", { headers: auth(key), body: { jsonrpc: "2.0", id, method, params } });
  const init: any = await (await rpc(1, "initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "claude-desktop", version: "1.0" }, capabilities: {} })).json();
  assert.equal(init.result.serverInfo.name, "extratunnel");
  const list: any = await (await rpc(2, "tools/list")).json();
  assert.deepEqual(list.result.tools.map((t: any) => t.name), ["detect", "redact", "reidentify", "vault_lookup"]);
  const red: any = await (await rpc(3, "tools/call", { name: "redact", arguments: { text: "Call Dr. Amelia Clarke on +44 20 7946 0958" } })).json();
  const sc = red.result.structuredContent;
  assert.ok(!sc.text.includes("+44 20 7946 0958"));
  const back: any = await (await rpc(4, "tools/call", { name: "reidentify", arguments: { text: sc.text, session: sc.session } })).json();
  assert.ok(back.result.structuredContent.text.includes("+44 20 7946 0958"));
  await app.settle();
  const pr: any = await (await app.call("GET", "/v1/protection", { headers: auth(key) })).json();
  assert.equal(pr.clients[0].client, "claude_desktop");
});

// ------------------------------------------------------------------ data subject requests
async function vaultWith(app: TestApp, key: string) {
  const v: any = await (await app.call("POST", "/v1/vaults", { headers: auth(key), body: { name: "Guests", fields: [{ name: "name", type: "PERSON_NAME" }, { name: "email", type: "EMAIL_ADDRESS" }, { name: "phone", type: "PHONE_NUMBER" }] } })).json();
  await app.call("POST", `/v1/vaults/${v.id}/records`, { headers: auth(key), body: { records: [
    { fields: { name: "Sofia Rossi", email: "Sofia.Rossi@example.it", phone: "+39 06 6982 1234" } },
    { fields: { name: "Liam Chen", email: "liam.chen@example.com", phone: "+1 415 555 0132" } },
    { fields: { name: "Sofia Rossi", email: "sofia.rossi@example.it", phone: "+39 06 0000 0000" } }] } });
  return v;
}

test("data subject request: find, export and erase by email; tokens stop resolving; nothing personal is logged", async () => {
  const { app, key } = await setup("owner");
  const v = await vaultWith(app, key);
  const tok: any = await (await app.call("POST", `/v1/vaults/${v.id}/tokenize`, { headers: auth(key), body: { values: [{ value: "keep@example.com", field: "email" }] } })).json();
  const find: any = await (await app.call("POST", "/v1/privacy/requests", { headers: auth(key), body: { action: "find", subject: "sofia.rossi@example.it" } })).json();
  assert.equal(find.records_found, 2, "case-insensitive match on both of Sofia's records");
  const exp: any = await (await app.call("POST", "/v1/privacy/requests", { headers: auth(key), body: { action: "export", subject: "+39 06 6982 1234" } })).json();
  assert.equal(exp.records_found, 1);
  assert.equal(exp.records[0].fields.name, "Sofia Rossi");
  const er: any = await (await app.call("POST", "/v1/privacy/requests", { headers: auth(key), body: { action: "erase", subject: "Sofia Rossi", reference: "Ticket 4411" } })).json();
  assert.equal(er.erased, 2);
  const again: any = await (await app.call("POST", "/v1/privacy/requests", { headers: auth(key), body: { action: "find", subject: "Sofia Rossi" } })).json();
  assert.equal(again.records_found, 0);
  const still: any = await (await app.call("POST", `/v1/vaults/${v.id}/detokenize`, { headers: auth(key), body: { tokens: [tok.tokens[0].token] } })).json();
  assert.equal(still.data[0].found, true, "other people's tokens still work");
  const vv: any = await (await app.call("GET", `/v1/vaults/${v.id}`, { headers: auth(key) })).json();
  assert.equal(vv.record_count, 2);
  const log: any = await (await app.call("GET", "/v1/privacy/requests", { headers: auth(key) })).json();
  assert.equal(log.data.length, 4);
  const dump = JSON.stringify(app.db.raw.prepare("SELECT * FROM subject_requests").all()) + JSON.stringify(app.db.raw.prepare("SELECT * FROM audit").all());
  assert.ok(!/sofia|rossi|6982/i.test(dump), "subject values were logged");
});

test("data subject export and erase need vault admin; a developer can only find", async () => {
  const { app, key, wsId } = await setup("owner");
  await vaultWith(app, key);
  const dev = await addKey(app, wsId, "developer");
  assert.equal((await app.call("POST", "/v1/privacy/requests", { headers: auth(dev), body: { action: "find", subject: "Liam Chen" } })).status, 200);
  assert.equal((await app.call("POST", "/v1/privacy/requests", { headers: auth(dev), body: { action: "erase", subject: "Liam Chen" } })).status, 403);
});

// ------------------------------------------------------------------ retention and residency
test("retention: old receipts and audit rows go, the remaining chain still verifies", async () => {
  const { app, key, wsId } = await setup("owner");
  for (let i = 0; i < 3; i++) await chat(app, key, "note for maria.g@acme.com " + i);
  await app.settle();
  const bad = await app.call("PATCH", "/v1/workspace", { headers: auth(key), body: { retention: { receipts_days: 5 } } });
  assert.equal(bad.status, 400);
  assert.equal((await app.call("PATCH", "/v1/workspace", { headers: auth(key), body: { retention: { receipts_days: 30, audit_days: 90 } } })).status, 200);
  // age the first two receipts
  app.db.raw.prepare("UPDATE receipts SET ts = ts - 40 * 86400 WHERE workspace_id = ? AND seq <= 2").run(wsId);
  const run: any = await (await app.call("POST", "/v1/privacy/retention/run", { headers: auth(key) })).json();
  assert.equal(run.removed.receipts, 2);
  const last = app.db.raw.prepare("SELECT id FROM receipts WHERE workspace_id = ? ORDER BY seq DESC LIMIT 1").get(wsId) as any;
  const v: any = await (await app.call("GET", `/v1/receipts/${last.id}/verify`, { headers: auth(key) })).json();
  assert.equal(v.valid, true);
  assert.match(v.checks.chain, /retention/);
});

test("region pinning: with the workspace pinned to the EU, a US vault is refused", async () => {
  const { app, key } = await setup("owner");
  await app.call("PATCH", "/v1/workspace", { headers: auth(key), body: { region: "eu", region_pinned: true } });
  assert.equal((await app.call("POST", "/v1/vaults", { headers: auth(key), body: { name: "US", region: "us" } })).status, 403);
  assert.equal((await app.call("POST", "/v1/vaults", { headers: auth(key), body: { name: "EU", region: "eu" } })).status, 201);
});

// ------------------------------------------------------------------ agreements
test("DPA click-through is recorded; BAA is a request; auditors cannot sign", async () => {
  const { app, key, wsId } = await setup("owner");
  assert.equal((await app.call("POST", "/v1/agreements/dpa", { headers: auth(key), body: { company: "Acme Hotels", signer_name: "Jo Park" } })).status, 400);
  const d: any = await (await app.call("POST", "/v1/agreements/dpa", { headers: auth(key), body: { company: "Acme Hotels", signer_name: "Jo Park", signer_title: "DPO", accept: true } })).json();
  assert.equal(d.status, "signed");
  const b: any = await (await app.call("POST", "/v1/agreements/baa", { headers: auth(key), body: { company: "Acme Health", signer_name: "Jo Park" } })).json();
  assert.equal(b.status, "requested");
  const l: any = await (await app.call("GET", "/v1/agreements", { headers: auth(key) })).json();
  assert.equal(l.data.length, 2);
  const aud = await addKey(app, wsId, "auditor");
  assert.equal((await app.call("POST", "/v1/agreements/dpa", { headers: auth(aud), body: { company: "X", signer_name: "Y", accept: true } })).status, 403);
});

test("Claude Code system prompt with macOS temp paths is not blocked as a credential under a strict pack", async () => {
  const { app, key } = await setup();
  await app.call("PUT", "/v1/protection", { headers: auth(key), body: { packs: ["gdpr"] } });
  const sys = "Primary working directory: /private/var/folders/j3/pq2zhsns3yj8m65c_qs2c15h0000gn/T/tmp.iu41SUoCt9\nMemory at `~/.claude/projects/-private-var-folders-j3-pq2zhsns3yj8m65c-qs2c15h0000gn-T-tmp-iu41SUoCt9/memory/`.";
  const res = await app.call("POST", "/v1/gateway/anthropic/v1/messages", { headers: { ...auth(key), "x-api-key": "sk-ant-test-provider-key-0123456789" },
    body: { model: "claude-opus-5-5", max_tokens: 10, system: sys, messages: [{ role: "user", content: "hi, and AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" }] } });
  assert.equal(res.status, 403, "a real secret is still blocked under GDPR");
  const ok = await app.call("POST", "/v1/gateway/anthropic/v1/messages", { headers: { ...auth(key), "x-api-key": "sk-ant-test-provider-key-0123456789" },
    body: { model: "claude-opus-5-5", max_tokens: 10, system: sys, messages: [{ role: "user", content: "list files" }] } });
  assert.equal(ok.status, 200);
  assert.ok(upstream().includes("pq2zhsns3yj8m65c_qs2c15h0000gn"), "paths pass unchanged");
});

test("detector: CSV cells after a number, Amex grouping, product names vs people", async () => {
  const { detect } = await import("../src/detect/index.ts");
  const row = detect("4\tAmara Okafor,amara.okafor@example.ng,+44 20 7946 0958,3782 822463 10005\n");
  assert.ok(row.some((e) => e.type === "CREDIT_CARD" && e.text === "3782 822463 10005"));
  assert.equal(detect("revenue was 1,234,567 dollars").length, 0);
  assert.equal(detect("this replaces Claude Code's own guidance").length, 0);
  assert.ok(detect("Patient: Claude Dubois").some((e) => e.type === "PERSON_NAME"));
});

test("detector: context rules (labels, tables, references, usernames, companies) and strict mode", async () => {
  const { detect } = await import("../src/detect/index.ts");
  const found = (t: string, opts: any = {}) => detect(t, { minConfidence: 0.6, ...opts }).map((e) => [e.text, e.type]);
  const has = (t: string, v: string, opts: any = {}) => found(t, opts).some(([x]) => x === v);
  assert.ok(has('{"first_name": "joy", "last_name": "farmer"}', "joy"));
  assert.ok(has("Booking HX-HSK0KY was moved to Friday.", "HX-HSK0KY"));
  assert.ok(has("Claim CLM-72154460 is open.", "CLM-72154460"));
  assert.ok(has("User Name: t.perez", "t.perez"));
  assert.ok(has("cache at /Users/afarah39/Library/Caches", "afarah39"));
  assert.ok(has("Employer: Vertex Health Partners", "Vertex Health Partners"));
  assert.ok(has('{"cvc":"239"}', "239"));
  assert.ok(has("address is 38031 Jennifer Islands, Suite 003.", "38031 Jennifer Islands, Suite 003"));
  assert.ok(has("reach me at kwame dot kumar at fastmail dot com", "kwame dot kumar at fastmail dot com"));
  assert.ok(has("name,email\nJane Brown,jb@x.io\n", "Jane Brown"));
  // smart mode leaves rare names alone; strict seals every word outside public English vocabulary
  const rare = "Please note that Kadar Zimeri has requested a special room.";
  assert.ok(!has(rare, "Kadar Zimeri"));
  assert.ok(has(rare, "Kadar Zimeri", { mode: "strict" }));
  // strict leaves code lines and ordinary words readable
  assert.deepEqual(found("const total = items.reduce((a, b) => a + b, 0);", { mode: "strict" }), []);
  assert.deepEqual(found("The quarterly report is ready for review.", { mode: "strict" }), []);
  assert.equal(found("password: ••••••••").length, 0);
});

test("strict policy: sealed and restored exactly through the API", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  await app.call("POST", "/v1/policies", { headers: auth(key), body: { name: "Strict", body: { detection: "strict" }, is_default: true } });
  const text = "Guest Kadar Zimeri (BILL) asked Bill to hold room 4471 at Hotel Meridiana; loyalty HX-88213.";
  const r: any = await (await app.call("POST", "/v1/redact", { headers: auth(key), body: { text } })).json();
  for (const v of ["Kadar", "Zimeri", "HX-88213", "Meridiana"]) assert.ok(!r.text.includes(v), `${v} leaked: ${r.text}`);
  const back: any = await (await app.call("POST", "/v1/reidentify", { headers: auth(key), body: { text: r.text, session: r.session.id } })).json();
  assert.equal(back.text, text);
});

// ------------------------------------------------------------------ regressions from the recorded sessions (15 Dec 2026)
test("restore: rewritten stand-ins (other date format, card last four, name from a stand-in email) come back real", async () => {
  const { Reidentifier } = await import("../src/redact/redact.ts");
  const reid = new Reidentifier([
    { r: "12/19/1963", v: "03/14/1961", t: "DATE_OF_BIRTH" },
    { r: "4363 1949 0989 7724", v: "4111 1111 1111 1111", t: "CREDIT_CARD" },
    { r: "jasper.jansen@example.com", v: "sofia.rossi@example.it", t: "EMAIL_ADDRESS" },
  ]);
  const out = reid.apply("Born December 19, 1963 (1963-12-19). Card ending in 7724, shown as **** 7724. Dear Jasper Jansen, hi Jasper.");
  assert.equal(out, "Born March 14, 1961 (1961-03-14). Card ending in 1111, shown as **** 1111. Dear Sofia Rossi, hi Sofia.");
  assert.equal(reid.apply("We sold 7724 units."), "We sold 7724 units."); // four digits without a card cue stay
});

test("stand-ins pass format checks: SSN area/group/serial rules, ZIP prefix kept with its state", async () => {
  const { makeStandIn, rngFrom } = await import("../src/redact/standins.ts");
  const V = await import("../src/detect/validators.ts");
  for (let i = 0; i < 300; i++) {
    const rng = rngFrom(crypto.getRandomValues(new Uint8Array(16)));
    for (const real of ["078-05-1121", "666-12-3456", "219099999"]) {
      const s = makeStandIn(real.includes("666") ? "NATIONAL_ID" : "US_SSN", real, rng);
      assert.ok(V.usSsn(s), `bad SSN stand-in ${s}`);
      assert.ok(!/^(?:000|666|9)/.test(s.replace(/\D/g, "")));
    }
    const zip = makeStandIn("POSTAL_CODE", "94105", rng);
    assert.ok(zip.startsWith("941") && zip !== "94105" && !zip.endsWith("00"), zip);
    assert.match(makeStandIn("POSTAL_CODE", "CA 94105", rng), /^CA 941\d\d$/);
    const addr = makeStandIn("STREET_ADDRESS", "221 Pine Street, San Francisco, CA 94105", rng);
    assert.match(addr, /, CA 941\d\d$/);
  }
});

test("detector: loyalty and booking ids without a cue word", async () => {
  const { detect } = await import("../src/detect/index.ts");
  for (const [t, v] of [["LC-7729183", "LC-7729183"], ["Points posted to LC-7729183 today.", "LC-7729183"], ["Your rewards number is 88123456", "88123456"], ["frequent flyer BA88213744", "BA88213744"]])
    assert.ok(detect(t, { minConfidence: 0.6 }).some((e) => e.text === v), `${v} missed in "${t}"`);
  assert.equal(detect("Certified to ISO-27001; see RFC-9110.", { minConfidence: 0.6 }).length, 0);
});

test("tool-call guard: the tool runs with real values; stand-ins from the model are put back", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  const sealed: any = await (await app.call("POST", "/v1/redact", { headers: auth(key), body: { text: "Email maria.g@acme.com about card 4111 1111 1111 1111" } })).json();
  const standIn = sealed.entities.find((e: any) => e.type === "EMAIL_ADDRESS").replacement;
  const g = async (body: unknown) => (await (await app.call("POST", "/v1/guard/tool-call", { headers: auth(key), body })).json()) as any;
  // the model asks to email the stand-in address: the tool must get the real one
  const r = await g({ tool: "send_email", session: sealed.session.id, arguments: { to: standIn, body: `Hi, about ${standIn}` } });
  assert.equal(r.decision, "restore");
  assert.equal(r.arguments.to, "maria.g@acme.com");
  assert.equal(r.restored, 2);
  // an agent's own real recipient is left alone
  const direct = await g({ tool: "send_email", arguments: { to: "maria.g@acme.com", body: "Your order shipped" } });
  assert.equal(direct.decision, "allow");
  assert.equal(direct.arguments.to, "maria.g@acme.com");
  // blocked types still stop the call
  await app.call("POST", "/v1/policies", { headers: auth(key), body: { name: "Agents", preset: "gdpr", is_default: true } });
  const b = await g({ tool: "http_post", arguments: { headers: { Authorization: "Bearer sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123" } } });
  assert.equal(b.decision, "block");
});
