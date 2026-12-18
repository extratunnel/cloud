// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Drive the console in a real browser and save screenshots to screenshots/.
// Needs `npm run dev` (with DEV=1, DEV_ORIGIN and the mock provider bases in .dev.vars) and scripts/mock-provider.mjs running.
//   node scripts/shots.mjs [http://localhost:8799]
import { createRequire } from "node:module";
import { mkdirSync } from "node:fs";

const require = createRequire(import.meta.url);
const { chromium } = require(process.env.PLAYWRIGHT || `${process.env.HOME}/Developer/extratunnel/extension/node_modules/playwright`);
const BASE = process.argv[2] || "http://localhost:8799";
const OUT = new URL("../screenshots/", import.meta.url).pathname;
mkdirSync(OUT, { recursive: true });

const browser = await chromium.launch();
const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 }, deviceScaleFactor: 2 });
const page = await ctx.newPage();
const errors = [];
page.on("pageerror", (e) => errors.push(`pageerror: ${e.message}`));
page.on("console", (m) => { if (m.type() === "error" && !/status of 401/.test(m.text())) errors.push(`console: ${m.text()}`); });

const shot = async (name, full = false) => { if (full) await page.evaluate(() => window.scrollTo(0, 0)); await page.waitForTimeout(350); await page.screenshot({ path: OUT + name + ".png", fullPage: full }); console.log("saved", name); };
const nav = async (path) => { await page.goto(BASE + path); await page.waitForLoadState("networkidle"); await page.waitForTimeout(300); };
const call = (method, path, data) => page.request.fetch(BASE + path, { method, data, headers: { "x-et-csrf": "1" } }).then(async (r) => { if (!r.ok()) throw new Error(`${method} ${path} ${r.status()} ${await r.text()}`); return r.json(); });

// 1. signed out
await nav("/signin");
await shot("01-sign-in");
await nav("/playground");
await page.getByRole("button", { name: "Card dispute email" }).click();
await page.waitForSelector("mark.standin");
await shot("02-playground-demo", true);

// 2. sign in with the local-development link
const email = `alex+${Date.now().toString(36)}@example.com`;
const start = await (await page.request.post(BASE + "/auth/start", { data: { email } })).json();
await page.goto(start.dev_link);
await page.waitForURL("**/overview");
await page.waitForLoadState("networkidle");
await shot("03-overview-empty");

// 3. some real traffic through the API so the console has something to show
const key = await call("POST", "/v1/keys", { name: "backend-prod", role: "developer" });
await call("POST", "/v1/keys", { name: "ci-tests", role: "developer" });
await call("PUT", "/v1/provider-keys/anthropic", { key: "sk-ant-local-mock-key-000000000000" });
await call("PUT", "/v1/provider-keys/openai", { key: "sk-local-mock-key-0000000000000000" });
const api = (path, data, headers = {}) => page.request.post(BASE + path, { data, headers: { authorization: `Bearer ${key.key}`, ...headers } });
const texts = [
  "Patient Maria Gonzalez, DOB 03/14/1961, MRN 00482211, admitted with pneumonia. Call her daughter on +1 (415) 555-0172.",
  "Refund card 4111 1111 1111 1111 for hannah.schmidt@contoso.example, IBAN DE89 3704 0044 0532 0130 00.",
  "Rohan Mehta, PAN ABCPM1234F, Aadhaar 2345 6789 0124, UPI rohan.mehta@okhdfcbank.",
  "AWS key AKIAIOSFODNN7EXAMPLE leaked in deploy.py, ping dev.ops@acme.example",
  "Jonas Becker (jonas.becker@mail.example) moved to Hauptstrasse 12, 10115 Berlin.",
];
for (let i = 0; i < 14; i++) {
  const t = texts[i % texts.length];
  await api("/v1/redact", { text: t });
  if (i % 2 === 0) await api("/v1/gateway/anthropic/v1/messages", { model: "claude-opus-5-5", max_tokens: 512, messages: [{ role: "user", content: t }] });
  if (i % 3 === 0) await api("/v1/gateway/openai/chat/completions", { model: "gpt-4o-mini", messages: [{ role: "user", content: t }] });
}
await api("/v1/gateway/openai/chat/completions", { model: "gpt-4o-mini", messages: [{ role: "user", content: "deploy with sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123" }] }, { "x-et-policy": "gdpr" });
await api("/v1/guard/tool-call", { tool: "send_email", arguments: { to: "maria.g@acme.example", body: "card 4111 1111 1111 1111" } });
await api("/v1/files/redact", { filename: "customers.csv", content: "name,email,dob\nPriya Raman,priya.raman@acme.example,1990-11-23\n" });
const vault = await call("POST", "/v1/vaults", { name: "Patients", region: "eu", fields: [
  { name: "full_name", type: "PERSON_NAME" }, { name: "ssn", type: "US_SSN", policy: { developer: "last4" } }, { name: "card", type: "CREDIT_CARD", policy: { developer: "last4" } }] });
const recs = await call("POST", `/v1/vaults/${vault.id}/records`, { records: [
  { fields: { full_name: "Maria Gonzalez", ssn: "536-22-8714", card: "4111111111111111" } },
  { fields: { full_name: "Samuel Okafor", ssn: "219-09-9999", card: "5555555555554444" } }] });
await call("POST", "/v1/members/invite", { email: "someet@extratunnel.ai", role: "auditor" });
await call("POST", "/v1/policies", { preset: "hipaa", name: "HIPAA" });

await nav("/overview");
await shot("04-overview", true);

// 4. playground with a model answer
await nav("/playground");
await page.getByRole("button", { name: "Hospital discharge note" }).click();
await page.waitForSelector("mark.standin");
await shot("05-playground");
await page.getByRole("button", { name: "Send through the gateway" }).click();
await page.waitForSelector("text=What you get back");
await page.locator("text=Ask a model").scrollIntoViewIfNeeded();
await shot("06-playground-answer", true);

// 5. the other pages
for (const [path, name, full] of [
  ["/gateway", "07-gateway", true], ["/vaults", "08-vaults", false], [`/vaults/${vault.id}`, "09-vault-detail", true],
  ["/files", "10-files", false], ["/policies", "12-policies", true], ["/compliance", "14-compliance", true], ["/audit", "15-audit-log", false],
  ["/audit?tab=receipts", "16-receipts", false], ["/devices", "17-devices", false], ["/keys", "18-api-keys", false], ["/team", "19-team", false],
  ["/usage", "20-usage", true], ["/settings", "21-settings", true],
]) {
  await nav(path);
  if (name === "09-vault-detail") {
    await page.fill("textarea[aria-label=Tokens]", Object.values(recs.records[0].tokens).join("\n"));
    await page.getByRole("button", { name: "Look up" }).click();
    await page.waitForSelector("mark.real");
  }
  if (name === "10-files") {
    await page.setInputFiles("input[type=file]", { name: "customers.csv", mimeType: "text/csv",
      buffer: Buffer.from("customer_id,full_name,email,phone,date_of_birth\nCUS-10442,Jonas Becker,jonas.becker@mail.example,+44 7700 900123,1984-07-02\nCUS-10443,Priya Raman,priya.raman@acme.example,+44 20 7946 0958,1990-11-23\nCUS-10444,Jonas Becker,jonas.becker@mail.example,+44 7700 900123,1984-07-02\n") });
    await page.waitForSelector("text=Download redacted file");
    await shot("11-files-result", true);
    continue;
  }
  if (name === "16-receipts") { await page.getByRole("button", { name: "Verify" }).first().click(); await page.waitForSelector("text=Verified"); }
  await shot(name, full);
  if (name === "12-policies") {
    await page.getByRole("link", { name: "HIPAA" }).first().click();
    await page.waitForSelector("text=What happens to each kind of data");
    await shot("13-policy-editor", true);
  }
}

// 6. dark theme
await nav("/overview");
await page.getByRole("button", { name: "Switch theme" }).click();
await shot("22-overview-dark");
await nav("/playground");
await page.getByRole("button", { name: "Customers CSV" }).click();
await page.waitForSelector("mark.standin");
await shot("23-playground-dark");
await page.getByRole("button", { name: "Switch theme" }).click();

// 7. narrow screen
await page.setViewportSize({ width: 420, height: 900 });
await nav("/overview");
await shot("24-overview-mobile");

await browser.close();
if (errors.length) { console.log("\nBrowser errors:\n" + errors.join("\n")); process.exit(1); }
console.log("\nNo browser errors.");
