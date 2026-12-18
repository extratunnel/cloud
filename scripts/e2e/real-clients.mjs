// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// End to end with real clients against a local Worker: curl, the OpenAI and Anthropic Python SDKs, Claude Code
// (a real agent session that reads a file of guest records) and an MCP client. A recording fake model stands in for
// the providers and logs everything it receives; the run fails if any real value reached it.
//   node scripts/e2e/real-clients.mjs            (needs: wrangler, uv, claude on PATH)
import { spawn, execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync, readFileSync, existsSync, realpathSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url)), root = join(here, "..", "..");
const W = 8799, M = 8797, BASE = `http://localhost:${W}`;
const dir = realpathSync(mkdtempSync(join(tmpdir(), "et-e2e-"))), seen = join(dir, "seen.jsonl");
const GUESTS = [
  ["Sofia Rossi", "sofia.rossi@example.com", "+44 20 7946 0874", "4111 1111 1111 1111"],
  ["Liam Chen", "liam.chen@example.com", "+1 415 555 0132", "5555 5555 5555 4444"],
  ["Amara Okafor", "amara.okafor@example.com", "+44 20 7946 0958", "3782 822463 10005"],
];
writeFileSync(join(dir, "guests.csv"), "name,email,phone,card\n" + GUESTS.map((g) => g.join(",")).join("\n") + "\n");
const REALS = GUESTS.flat();
const procs = [];
const results = [];
const ok = (name, pass, detail = "") => { results.push({ name, pass, detail }); console.log(`${pass ? "PASS" : "FAIL"}  ${name}${detail ? "  — " + detail : ""}`); };
const wait = (ms) => new Promise((r) => setTimeout(r, ms));
async function up(url, tries = 60) { for (let i = 0; i < tries; i++) { try { const r = await fetch(url); if (r.status < 500) return; } catch {} await wait(1000); } throw new Error("not up: " + url); }

function start(cmd, args, env = {}) {
  const p = spawn(cmd, args, { cwd: root, env: { ...process.env, ...env }, stdio: ["ignore", "pipe", "pipe"] });
  let out = ""; p.stdout.on("data", (d) => (out += d)); p.stderr.on("data", (d) => (out += d));
  procs.push(p); p.log = () => out; return p;
}
function cleanup() { for (const p of procs) try { p.kill("SIGTERM"); } catch {} }
process.on("exit", cleanup);

const leaked = (since = 0) => {
  if (!existsSync(seen)) return [];
  const lines = readFileSync(seen, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((l) => l.t >= since);
  const all = JSON.stringify(lines.map((l) => l.body));
  return REALS.filter((v) => all.includes(v));
};
const calls = (since = 0) => existsSync(seen) ? readFileSync(seen, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)).filter((l) => l.t >= since) : [];

try {
  execFileSync("npx", ["wrangler@4", "d1", "migrations", "apply", "extratunnel-cloud", "--local"], { cwd: root, stdio: "ignore", env: { ...process.env, CI: "1" } });
  start("node", [join(here, "recording-model.mjs"), String(M), seen], { E2E_DIR: dir });
  const wr = start("npx", ["wrangler@4", "dev", "--local", "--port", String(W), "--var", `OPENAI_BASE:http://localhost:${M}/v1`, "--var", `ANTHROPIC_BASE:http://localhost:${M}/v1`, "--var", `DEV_ORIGIN:${BASE}`]);
  await up(`${BASE}/healthz`).catch((e) => { console.log(wr.log()); throw e; });

  // sign in the way the console does and make a key
  const csrf = { "x-et-csrf": "1", "content-type": "application/json" };
  const email = `it-${Date.now()}@grand-meridian-hotels.example`;
  const st = await (await fetch(`${BASE}/auth/start`, { method: "POST", headers: csrf, body: JSON.stringify({ email }) })).json();
  const token = /token=([A-Za-z0-9]+)/.exec(st.dev_link)[1];
  const vr = await fetch(`${BASE}/auth/verify`, { method: "POST", headers: csrf, body: JSON.stringify({ token }) });
  const cookie = vr.headers.get("set-cookie").split(";")[0];
  const H = { ...csrf, cookie };
  const key = (await (await fetch(`${BASE}/v1/keys`, { method: "POST", headers: H, body: JSON.stringify({ name: "e2e", role: "developer" }) })).json()).key;
  for (const p of ["openai", "anthropic"]) await fetch(`${BASE}/v1/provider-keys/${p}`, { method: "PUT", headers: H, body: JSON.stringify({ key: `sk-${p}-e2e-fake-key-0123456789abcdef` }) });
  await fetch(`${BASE}/v1/protection`, { method: "PUT", headers: H, body: JSON.stringify({ on: true, packs: ["gdpr", "pci"] }) });
  writeFileSync(join(dir, "key.txt"), key);
  const prompt = `Write a welcome note to ${GUESTS[0][0]} (${GUESTS[0][1]}, ${GUESTS[0][2]}), card ${GUESTS[0][3]}.`;

  // 1. curl
  let t = Date.now();
  const curl = execFileSync("curl", ["-s", `${BASE}/v1/gateway/openai/chat/completions`, "-H", `Authorization: Bearer ${key}`, "-H", "content-type: application/json",
    "-d", JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: prompt }] })], { encoding: "utf8" });
  ok("curl → OpenAI chat", leaked(t).length === 0 && curl.includes(GUESTS[0][1]), leaked(t).length ? "leaked " + leaked(t) : "sealed out, restored in");

  // 2. OpenAI Python SDK, streaming
  t = Date.now();
  const py = `from openai import OpenAI\nc=OpenAI(base_url="${BASE}/v1/gateway/openai",api_key="${key}")\ns=c.chat.completions.create(model="gpt-4o-mini",stream=True,messages=[{"role":"user","content":${JSON.stringify(prompt)}}])\nprint("".join((x.choices[0].delta.content or "") for x in s if x.choices))`;
  const oa = execFileSync("uv", ["run", "--quiet", "--with", "openai", "python", "-c", py], { encoding: "utf8" });
  ok("OpenAI Python SDK (streaming)", leaked(t).length === 0 && oa.includes(GUESTS[0][1]), oa.trim().slice(0, 90));

  // 3. Anthropic Python SDK
  t = Date.now();
  const an = `import anthropic\nc=anthropic.Anthropic(base_url="${BASE}/v1/gateway/anthropic",api_key="${key}")\nm=c.messages.create(model="claude-opus-5-5",max_tokens=200,messages=[{"role":"user","content":${JSON.stringify(prompt)}}])\nprint(m.content[0].text)`;
  const ao = execFileSync("uv", ["run", "--quiet", "--with", "anthropic", "python", "-c", an], { encoding: "utf8" });
  ok("Anthropic Python SDK", leaked(t).length === 0 && ao.includes(GUESTS[0][1]), ao.trim().slice(0, 90));

  // 4. Claude Code: a real agent session that reads a file of guest records through its Read tool
  t = Date.now();
  let cc = "";
  try {
    cc = execFileSync("claude", ["-p", "Read guests.csv and list the guests.", "--allowedTools", "Read", "--model", "claude-opus-5-5"], {
      cwd: dir, encoding: "utf8", timeout: 120_000,
      env: { ...process.env, ANTHROPIC_BASE_URL: `${BASE}/v1/gateway/anthropic`, ANTHROPIC_AUTH_TOKEN: key, ANTHROPIC_API_KEY: "", CLAUDE_CONFIG_DIR: join(dir, ".claude"),
        CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC: "1", DISABLE_AUTOUPDATER: "1" } });
  } catch (e) { cc = String(e.stdout || "") + String(e.stderr || e.message); }
  writeFileSync(join(dir, "claude-code-output.txt"), cc);
  const ccCalls = calls(t);
  const sawTool = ccCalls.some((c) => JSON.stringify(c.body).includes("tool_result"));
  ok("Claude Code agent session (Read tool on guests.csv)", ccCalls.length > 0 && sawTool && leaked(t).length === 0 && GUESTS.some((g) => cc.includes(g[0])),
    `${ccCalls.length} model calls, tool_result sealed: ${sawTool && !leaked(t).length}; answer: ${cc.trim().slice(0, 120)}`);

  // 5. MCP client (JSON-RPC over HTTP)
  const rpc = async (id, method, params) => (await (await fetch(`${BASE}/mcp`, { method: "POST", headers: { authorization: "Bearer " + key, "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id, method, params }) })).json());
  await rpc(1, "initialize", { protocolVersion: "2025-06-18", clientInfo: { name: "cursor", version: "2.3" }, capabilities: {} });
  const r = (await rpc(2, "tools/call", { name: "redact", arguments: { text: prompt } })).result.structuredContent;
  const back = (await rpc(3, "tools/call", { name: "reidentify", arguments: { text: r.text, session: r.session } })).result.structuredContent;
  ok("MCP redact → reidentify", !REALS.some((v) => r.text.includes(v)) && back.text === prompt, r.text.slice(0, 90));

  // 6. the switch: off forwards unchanged and says so
  await fetch(`${BASE}/v1/protection`, { method: "PUT", headers: H, body: JSON.stringify({ on: false }) });
  t = Date.now();
  const offRes = await fetch(`${BASE}/v1/gateway/openai/chat/completions`, { method: "POST", headers: { authorization: "Bearer " + key, "content-type": "application/json" }, body: JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: prompt }] }) });
  ok("Switch off: forwarded unchanged, flagged", offRes.headers.get("x-extratunnel-protection") === "off" && leaked(t).length > 0);
  await fetch(`${BASE}/v1/protection`, { method: "PUT", headers: H, body: JSON.stringify({ on: true }) });

  const pr = await (await fetch(`${BASE}/v1/protection`, { headers: H })).json();
  ok("Tools detected on the switch page", ["claude_code", "openai_python", "anthropic_python", "curl", "cursor"].every((c) => pr.clients.some((x) => x.client === c)), pr.clients.map((c) => c.client).join(", "));
  writeFileSync(join(root, "scripts", "e2e", "last-run.json"), JSON.stringify({ at: new Date().toISOString(), dir, email, results }, null, 2));
  console.log(`\n${results.filter((r) => r.pass).length}/${results.length} passed. Workspace kept at ${BASE} while this process runs; files in ${dir}`);
  if (process.env.E2E_HOLD) { console.log("holding for screenshots (Ctrl-C to stop)"); await new Promise(() => {}); }
  process.exitCode = results.every((r) => r.pass) ? 0 : 1;
} catch (e) {
  console.error("e2e error:", e.message);
  process.exitCode = 1;
} finally { if (!process.env.E2E_HOLD) cleanup(); }
