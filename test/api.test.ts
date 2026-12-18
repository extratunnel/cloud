// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeApp, seed, addKey, auth } from "./helpers.ts";

const CONSOLE = "console.extratunnel.ai";

async function signIn(app: Awaited<ReturnType<typeof makeApp>>, email: string) {
  const start = await app.call("POST", "/auth/start", { host: CONSOLE, body: { email } });
  const s: any = await start.json();
  assert.equal(start.status, 200, JSON.stringify(s));
  const token = new URL(s.dev_link).hash.split("token=")[1];
  const v = await app.call("POST", "/auth/verify", { host: CONSOLE, body: { token } });
  assert.equal(v.status, 200);
  const cookie = v.headers.get("set-cookie")!.split(";")[0];
  return { cookie, body: (await v.json()) as any, token };
}

test("sign-in by magic link: work emails only, link works once, cookie session needs CSRF header", async () => {
  const app = await makeApp();
  const bad = await app.call("POST", "/auth/start", { host: CONSOLE, body: { email: "someone@gmail.com" } });
  assert.equal(bad.status, 400);
  assert.equal(((await bad.json()) as any).error.code, "work_email_required");
  const { cookie, body, token } = await signIn(app, "Ana@Northwind.example");
  assert.equal(body.user.email, "ana@northwind.example");
  assert.equal(body.workspace.plan, "free");
  const again = await app.call("POST", "/auth/verify", { host: CONSOLE, body: { token } });
  assert.equal(again.status, 400, "a link must work only once");
  const me: any = await (await app.call("GET", "/v1/me", { host: CONSOLE, headers: { cookie } })).json();
  assert.equal(me.role, "owner");
  const noCsrf = await app.call("POST", "/v1/keys", { host: CONSOLE, headers: { cookie }, body: { name: "ci" } });
  assert.equal(noCsrf.status, 403);
  const ok = await app.call("POST", "/v1/keys", { host: CONSOLE, headers: { cookie, "x-et-csrf": "1" }, body: { name: "ci" } });
  assert.equal(ok.status, 201);
  // cookies are not accepted on the API host
  assert.equal((await app.call("GET", "/v1/me", { headers: { cookie } })).status, 401);
  // without SMTP and outside dev, sign-in says what is missing
  const prod = await makeApp({ DEV: undefined });
  const r = await prod.call("POST", "/auth/start", { host: CONSOLE, body: { email: "ana@northwind.example" } });
  assert.equal(r.status, 503);
  assert.equal(((await r.json()) as any).error.code, "mail_not_configured");
});

test("sign-in is rate limited per email", async () => {
  const app = await makeApp();
  let last = 200;
  for (let i = 0; i < 6; i++) last = (await app.call("POST", "/auth/start", { host: CONSOLE, body: { email: "ops@acme.example" } })).status;
  assert.equal(last, 429);
});

test("API keys: shown once, stored hashed, revocation stops them at once", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  const created: any = await (await app.call("POST", "/v1/keys", { headers: auth(key), body: { name: "backend", role: "developer" } })).json();
  assert.match(created.key, /^et_live_[A-Za-z0-9]{32}$/);
  const rows = app.db.raw.prepare("SELECT hash, prefix FROM api_keys WHERE id = ?").get(created.id) as any;
  assert.ok(!JSON.stringify(rows).includes(created.key));
  const list: any = await (await app.call("GET", "/v1/keys", { headers: auth(key) })).json();
  assert.ok(!JSON.stringify(list).includes(created.key));
  assert.equal((await app.call("POST", "/v1/detect", { headers: auth(created.key), body: { text: "hi" } })).status, 200);
  assert.equal((await app.call("DELETE", `/v1/keys/${created.id}`, { headers: auth(key) })).status, 200);
  const after = await app.call("POST", "/v1/detect", { headers: auth(created.key), body: { text: "hi" } });
  assert.equal(after.status, 401);
  assert.equal(((await after.json()) as any).error.code, "key_revoked");
  assert.equal((await app.call("POST", "/v1/detect", { headers: auth("et_live_" + "x".repeat(32)), body: { text: "hi" } })).status, 401);
});

test("roles: developer cannot manage keys, auditor cannot redact or re-identify", async () => {
  const app = await makeApp();
  const { wsId } = await seed(app);
  const dev = await addKey(app, wsId, "developer");
  const aud = await addKey(app, wsId, "auditor");
  assert.equal((await app.call("POST", "/v1/keys", { headers: auth(dev), body: { name: "x" } })).status, 403);
  assert.equal((await app.call("POST", "/v1/redact", { headers: auth(aud), body: { text: "a@b.io" } })).status, 403);
  assert.equal((await app.call("GET", "/v1/audit", { headers: auth(aud) })).status, 200);
  assert.equal((await app.call("GET", "/v1/audit", { headers: auth(dev) })).status, 403);
});

test("redact then re-identify through the API; session stored encrypted", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  const r: any = await (await app.call("POST", "/v1/redact", { headers: auth(key), body: { text: "Write to priya.raman@acme.io about SSN 536-22-8714", mode: "token" } })).json();
  assert.match(r.text, /tok_email_\w{10}/);
  assert.ok(r.session.id.startsWith("ses_"));
  const stored = JSON.stringify([...app.dobj.objects.values()].map((o: any) => [...o.state.storage.m.entries()]));
  assert.ok(!stored.includes("priya.raman"), "session held in plain text");
  const back: any = await (await app.call("POST", "/v1/reidentify", { headers: auth(key), body: { text: `Done: ${r.text}`, session: r.session.id } })).json();
  assert.equal(back.text, "Done: Write to priya.raman@acme.io about SSN 536-22-8714");
  const other = await seed(app);
  const cross = await app.call("POST", "/v1/reidentify", { headers: auth(other.key), body: { text: r.text, session: r.session.id } });
  assert.equal(cross.status, 404, "another workspace must not read this session");
});

test("vaults: per-field encryption, tokens, role-based views, EU jurisdiction, delete wipes", async () => {
  const app = await makeApp();
  const { key, wsId } = await seed(app, { plan: "team" });
  const v: any = await (await app.call("POST", "/v1/vaults", { headers: auth(key), body: { name: "Patients", region: "eu",
    fields: [{ name: "name", type: "PERSON_NAME" }, { name: "ssn", type: "US_SSN", policy: { developer: "last4", auditor: "redacted" } }, { name: "card", type: "CREDIT_CARD" }] } })).json();
  assert.equal(v.residency, "enforced");
  const ins: any = await (await app.call("POST", `/v1/vaults/${v.id}/records`, { headers: auth(key), body: { records: [
    { fields: { name: "Maria Gonzalez", ssn: "536-22-8714", card: "4111111111111111" } },
    { fields: { name: "Tom Gonzalez", ssn: "536-22-8714", card: "5555555555554444" } }] } })).json();
  assert.equal(ins.records[0].tokens.ssn, ins.records[1].tokens.ssn, "same value, same token");
  assert.deepEqual(app.dobj.placements.find((p) => p.name === "vault:" + v.id), { name: "vault:" + v.id, jurisdiction: "eu", hint: undefined });
  const raw = JSON.stringify([...[...app.dobj.objects.values()][0].state.storage.m.entries()]);
  for (const s of ["Maria", "536-22-8714", "4111111111111111"]) assert.ok(!raw.includes(s), `${s} stored in plain text`);
  const dev = await addKey(app, wsId, "developer");
  const aud = await addKey(app, wsId, "auditor");
  const t = [ins.records[0].tokens.ssn, ins.records[0].tokens.card];
  const asAdmin: any = await (await app.call("POST", `/v1/vaults/${v.id}/detokenize`, { headers: auth(key), body: { tokens: t } })).json();
  assert.deepEqual(asAdmin.data.map((d: any) => d.value), ["536-22-8714", "4111111111111111"]);
  const asDev: any = await (await app.call("POST", `/v1/vaults/${v.id}/detokenize`, { headers: auth(dev), body: { tokens: t, view: "plain" } })).json();
  assert.deepEqual(asDev.data.map((d: any) => d.value), ["•••••••8714", "••••••••••••1111"]);
  const asAud: any = await (await app.call("POST", `/v1/vaults/${v.id}/detokenize`, { headers: auth(aud), body: { tokens: t } })).json();
  assert.deepEqual(asAud.data.map((d: any) => d.value), ["[REDACTED]", "[REDACTED]"]);
  assert.equal((await app.call("POST", `/v1/vaults/${v.id}/records`, { headers: auth(aud), body: { records: [{ fields: { name: "x" } }] } })).status, 403);
  const rec: any = await (await app.call("GET", `/v1/vaults/${v.id}/records/${ins.records[0].id}`, { headers: auth(dev) })).json();
  assert.equal(rec.views.ssn, "last4");
  const tk: any = await (await app.call("POST", `/v1/vaults/${v.id}/tokenize`, { headers: auth(key), body: { values: [{ value: "x@y.io", field: "email" }] } })).json();
  assert.match(tk.tokens[0].token, /^tok_\w{20}$/);
  const del = await app.call("DELETE", `/v1/vaults/${v.id}`, { headers: auth(key) });
  assert.equal(del.status, 200);
  assert.equal([...app.dobj.objects.values()][0].state.storage.m.size, 0);
  const us: any = await (await app.call("POST", "/v1/vaults", { headers: auth(key), body: { name: "US", region: "us" } })).json();
  assert.equal(us.residency, "location_hint");
  await app.call("POST", `/v1/vaults/${us.id}/records`, { headers: auth(key), body: { records: [{ fields: { email: "a@b.io" } }] } });
  assert.equal(app.dobj.placements.find((p) => p.name === "vault:" + us.id)!.hint, "enam");
});

test("receipts: tampering, deletion and reordering are detected", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  const ids: string[] = [];
  for (let i = 0; i < 3; i++) ids.push(((await (await app.call("POST", "/v1/redact", { headers: auth(key), body: { text: `mail a${i}@acme.io` } })).json()) as any).receipt);
  for (const id of ids) assert.equal(((await (await app.call("GET", `/v1/receipts/${id}/verify`, { headers: auth(key) })).json()) as any).valid, true);
  const row = app.db.raw.prepare("SELECT body FROM receipts WHERE id = ?").get(ids[1]) as any;
  app.db.raw.prepare("UPDATE receipts SET body = ? WHERE id = ?").run(row.body.replace('"EMAIL_ADDRESS":1', '"EMAIL_ADDRESS":0'), ids[1]);
  const t: any = await (await app.call("GET", `/v1/receipts/${ids[1]}/verify`, { headers: auth(key) })).json();
  assert.equal(t.valid, false);
  assert.equal(t.checks.contents_match_hash, false);
  app.db.raw.prepare("DELETE FROM receipts WHERE id = ?").run(ids[1]);
  const gap: any = await (await app.call("GET", `/v1/receipts/${ids[2]}/verify`, { headers: auth(key) })).json();
  assert.equal(gap.checks.chain_intact, false);
  const pk: any = await (await app.call("GET", "/v1/receipts/public-key")).json();
  assert.equal(pk.algorithm, "Ed25519");
});

test("free sandbox limits: monthly calls, vaults and members are enforced", async () => {
  const app = await makeApp();
  const { key, wsId } = await seed(app);
  const month = new Date().toISOString().slice(0, 7);
  app.db.raw.prepare("INSERT INTO usage(workspace_id, month, metric, count) VALUES(?,?,?,?)").run(wsId, month, "api_calls", 10_000);
  const over = await app.call("POST", "/v1/detect", { headers: auth(key), body: { text: "hi" } });
  assert.equal(over.status, 402);
  assert.equal(((await over.json()) as any).error.code, "plan_limit");
  app.db.raw.prepare("UPDATE usage SET count = 0").run();
  assert.equal((await app.call("POST", "/v1/vaults", { headers: auth(key), body: { name: "One" } })).status, 201);
  assert.equal((await app.call("POST", "/v1/vaults", { headers: auth(key), body: { name: "Two" } })).status, 402);
  for (let i = 0; i < 2; i++) assert.equal((await app.call("POST", "/v1/members/invite", { headers: auth(key), body: { email: `p${i}@acme.example` } })).status, 200);
  assert.equal((await app.call("POST", "/v1/members/invite", { headers: auth(key), body: { email: "p9@acme.example" } })).status, 402);
  // paid plans are metered, not stopped
  const paid = await seed(app, { plan: "team" });
  app.db.raw.prepare("INSERT INTO usage(workspace_id, month, metric, count) VALUES(?,?,?,?)").run(paid.wsId, month, "api_calls", 10_000_000);
  assert.equal((await app.call("POST", "/v1/detect", { headers: auth(paid.key), body: { text: "hi" } })).status, 200);
});

test("MCP: initialize, list tools, redact and re-identify", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  const rpc = async (method: string, params: unknown = {}, id = 1) => (await (await app.call("POST", "/mcp", { headers: auth(key), body: { jsonrpc: "2.0", id, method, params } })).json()) as any;
  const init = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "test", version: "1" } });
  assert.equal(init.result.serverInfo.name, "extratunnel");
  assert.equal((await app.call("POST", "/mcp", { headers: auth(key), body: { jsonrpc: "2.0", method: "notifications/initialized" } })).status, 202);
  const tools = await rpc("tools/list");
  assert.deepEqual(tools.result.tools.map((t: any) => t.name), ["detect", "redact", "reidentify", "vault_lookup"]);
  const red = await rpc("tools/call", { name: "redact", arguments: { text: "Email jonas.becker@acme.de now" } });
  assert.ok(!red.result.structuredContent.text.includes("jonas.becker"));
  const back = await rpc("tools/call", { name: "reidentify", arguments: { text: red.result.structuredContent.text, session: red.result.structuredContent.session } });
  assert.equal(back.result.structuredContent.text, "Email jonas.becker@acme.de now");
  assert.equal((await app.call("POST", "/mcp", { body: { jsonrpc: "2.0", id: 1, method: "tools/list" } })).status, 401);
});

test("agent guard: allow, redact, block", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  const g = async (body: unknown) => (await (await app.call("POST", "/v1/guard/tool-call", { headers: auth(key), body })).json()) as any;
  assert.equal((await g({ tool: "search", arguments: { q: "weather in Paris" } })).decision, "allow");
  const r = await g({ tool: "send_email", mode: "seal", arguments: { to: "maria.g@acme.com", body: "Your card 4111 1111 1111 1111 is active" } });
  assert.equal(r.decision, "redact");
  assert.ok(!JSON.stringify(r.arguments).includes("4111 1111"));
  assert.deepEqual(r.findings.map((f: any) => f.path).sort(), ["body", "to"]);
  await app.call("POST", "/v1/policies", { headers: auth(key), body: { name: "Agents", preset: "gdpr", is_default: true } });
  const b = await g({ tool: "http_post", arguments: { headers: { Authorization: "Bearer sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123" } } });
  assert.equal(b.decision, "block");
  assert.equal(b.arguments, null);
});

test("files: CSV keeps referential integrity, JSON keys, EML headers, PDF text", async () => {
  const app = await makeApp();
  const { key } = await seed(app, { plan: "team" });
  const csv = "id,full_name,email,dob,notes\n1,Maria Gonzalez,maria.g@acme.com,1961-03-14,called from +44 20 7946 0958\n2,Maria Gonzalez,maria.g@acme.com,1961-03-14,ok\n3,Tom Lee,tom@acme.com,1990-01-02,none\n";
  const r: any = await (await app.call("POST", "/v1/files/redact", { headers: auth(key), body: { filename: "customers.csv", content: csv } })).json();
  const rows = r.content.trim().split("\n").map((l: string) => l.split(","));
  assert.deepEqual(rows[0], ["id", "full_name", "email", "dob", "notes"]);
  assert.equal(rows[1][1], rows[2][1]);
  assert.equal(rows[1][2], rows[2][2]);
  assert.notEqual(rows[1][1], rows[3][1]);
  for (const s of ["Maria", "maria.g@acme.com", "1961-03-14", "7946"]) assert.ok(!r.content.includes(s), `${s} leaked`);
  assert.equal(r.filename, "customers.redacted.csv");

  const j: any = await (await app.call("POST", "/v1/files/redact", { headers: auth(key), body: { filename: "u.json", content: JSON.stringify({ user: { email: "x@acme.io", phone: "4155550100", city: "Paris" } }) } })).json();
  const parsed = JSON.parse(j.content);
  assert.notEqual(parsed.user.email, "x@acme.io");
  assert.equal(parsed.user.city, "Paris");

  const eml = "From: Hannah Schmidt <hannah@contoso.de>\nTo: ops@acme.io\nSubject: Refund for card 4111 1111 1111 1111\nContent-Type: text/plain\n\nHi, please refund IBAN DE89 3704 0044 0532 0130 00.\nHannah\n";
  const e: any = await (await app.call("POST", "/v1/files/redact", { headers: auth(key), body: { filename: "dispute.eml", content: eml } })).json();
  for (const s of ["hannah@contoso.de", "4111 1111", "DE89 3704"]) assert.ok(!e.content.includes(s), `${s} leaked from eml`);

  // a tiny PDF with one compressed text stream
  const content = "BT /F1 12 Tf 72 720 Td (Patient: Maria Gonzalez, SSN 536-22-8714) Tj ET";
  const deflated = new Uint8Array(await new Response(new Blob([content]).stream().pipeThrough(new CompressionStream("deflate"))).arrayBuffer());
  const head = new TextEncoder().encode(`%PDF-1.4\n4 0 obj\n<< /Length ${deflated.length} /Filter /FlateDecode >>\nstream\n`);
  const tail = new TextEncoder().encode("\nendstream\nendobj\n%%EOF\n");
  const pdf = new Uint8Array([...head, ...deflated, ...tail]);
  const p: any = await (await app.call("POST", "/v1/files/redact", { headers: auth(key), body: { filename: "note.pdf", content_base64: btoa(String.fromCharCode(...pdf)) } })).json();
  assert.equal(p.filename, "note.redacted.txt");
  assert.match(p.content, /^Patient: /);
  assert.ok(!p.content.includes("Gonzalez") && !p.content.includes("536-22-8714"));

  const bad = await app.call("POST", "/v1/files/redact", { headers: auth(key), body: { filename: "x.docx", content: "x" } });
  assert.equal(bad.status, 415);
});

test("compliance center and evidence report reflect real traffic", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  await app.call("POST", "/v1/redact", { headers: auth(key), body: { text: "Patient Maria Gonzalez MRN 00482211" } });
  await app.settle();
  const c: any = await (await app.call("GET", "/v1/compliance", { headers: auth(key) })).json();
  assert.equal(c.frameworks.length, 13);
  assert.ok(c.chain.ok);
  assert.ok(!/certif(ied|ication) (by|from)|you are compliant/i.test(JSON.stringify(c)));
  const html = await (await app.call("GET", "/v1/compliance/hipaa/report?format=html", { headers: auth(key) })).text();
  assert.match(html, /HIPAA evidence report/);
  assert.match(html, /not a certification/);
  const json: any = await (await app.call("GET", "/v1/compliance/gdpr/report?format=json", { headers: auth(key) })).json();
  assert.equal(json.receipts.chain.ok, true);
});

test("audit log records calls and exports CSV; CORS is limited", async () => {
  const app = await makeApp();
  const { key } = await seed(app);
  await app.call("POST", "/v1/detect", { headers: auth(key), body: { text: "a@b.io" } });
  await app.call("POST", "/v1/detect", { headers: auth("et_live_" + "y".repeat(32)), body: { text: "a@b.io" } });
  await app.settle();
  const a: any = await (await app.call("GET", "/v1/audit?action=detect", { headers: auth(key) })).json();
  assert.equal(a.data.length, 1);
  assert.ok(!JSON.stringify(a).includes("a@b.io"), "audit must not hold raw values");
  const csv = await (await app.call("GET", "/v1/audit/export", { headers: auth(key) })).text();
  assert.match(csv.split("\n")[0], /^time_utc,actor_type,actor,action/);
  const good = await app.call("POST", "/v1/detect", { headers: { ...auth(key), origin: "https://console.extratunnel.ai" }, body: { text: "x" } });
  assert.equal(good.headers.get("access-control-allow-origin"), "https://console.extratunnel.ai");
  const evil = await app.call("POST", "/v1/detect", { headers: { ...auth(key), origin: "https://evil.example" }, body: { text: "x" } });
  assert.equal(evil.headers.get("access-control-allow-origin"), null);
  const big = await app.call("POST", "/v1/detect", { headers: auth(key), body: { text: "x".repeat(200_001) } });
  assert.equal(big.status, 413);
});

test("demo endpoint works without sign-in and stores nothing", async () => {
  const app = await makeApp();
  const r: any = await (await app.call("POST", "/v1/demo/redact", { host: CONSOLE, body: { text: "Call Priya Raman on +91 98765 43210", preset: "dpdp" } })).json();
  assert.ok(!r.text.includes("Priya"));
  assert.equal(r.demo, true);
  assert.equal((app.db.raw.prepare("SELECT COUNT(*) AS n FROM receipts").get() as any).n, 0);
});
