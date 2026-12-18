// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { test } from "node:test";
import assert from "node:assert/strict";
import { Sealer, Reidentifier, ReidStream, mask } from "../src/redact/redact.ts";
import { ruleFn, withMode, normalizePolicy, presetBody, ruleFor } from "../src/policy.ts";
import { workspaceHmacKey } from "../src/crypto.ts";
import { detect } from "../src/detect/index.ts";
import * as V from "../src/detect/validators.ts";
import { b64 } from "../src/util.ts";

const MASTER = b64(crypto.getRandomValues(new Uint8Array(32)));
const TEXT = "Patient Maria Gonzalez (DOB 03/14/1961) can be reached at (415) 555-0132 or maria.g@acme.com. Card 4111 1111 1111 1111, IBAN DE89 3704 0044 0532 0130 00, SSN 536-22-8714.";

async function seal(mode: string, ws = "ws_a", text = TEXT) {
  const s = new Sealer(await workspaceHmacKey(MASTER, ws));
  const r = await s.seal(text, ruleFn(withMode(normalizePolicy({}), mode)), { minConfidence: 0.6 });
  return { s, r };
}

test("synthetic: same-shape stand-ins, checksums valid, round trip restores every value", async () => {
  const { s, r } = await seal("synthetic");
  for (const v of ["Maria", "Gonzalez", "(415) 555-0132", "maria.g@acme.com", "4111 1111 1111 1111", "536-22-8714"]) assert.ok(!r.text.includes(v), `${v} leaked`);
  const card = r.items.find((i) => i.type === "CREDIT_CARD")!.replacement!;
  assert.ok(V.card(card) && /^\d{4} \d{4} \d{4} \d{4}$/.test(card));
  assert.ok(V.iban(r.items.find((i) => i.type === "IBAN")!.replacement!));
  assert.match(r.items.find((i) => i.type === "PHONE_NUMBER")!.replacement!, /^\(\d{3}\) 555-01\d{2}$/);
  assert.match(r.items.find((i) => i.type === "EMAIL_ADDRESS")!.replacement!, /@example\.(com|org|net)$/);
  const back = new Reidentifier(s.sessionEntries()).apply(r.text);
  assert.equal(back, TEXT);
});

test("synthetic stand-ins are deterministic per workspace and differ across workspaces", async () => {
  const a1 = (await seal("synthetic", "ws_a")).r.text;
  const a2 = (await seal("synthetic", "ws_a")).r.text;
  const b = (await seal("synthetic", "ws_b")).r.text;
  assert.equal(a1, a2);
  assert.notEqual(a1, b);
});

test("names keep family links: shared surname gets the same stand-in", async () => {
  const { s, r } = await seal("synthetic", "ws_a", "Maria Gonzalez and her son Tom Gonzalez visited.");
  const names = r.items.filter((i) => i.type === "PERSON_NAME").map((i) => i.replacement!);
  assert.equal(names.length, 2);
  assert.equal(names[0].split(" ")[1], names[1].split(" ")[1]);
  // a model that only uses the first name still gets it back
  const first = names[0].split(" ")[0];
  assert.equal(new Reidentifier(s.sessionEntries()).apply(`${first} is recovering.`), "Maria is recovering.");
});

test("token mode: tok_ handles, reversible, same value same token", async () => {
  const { s, r } = await seal("token", "ws_a", "Email a@acme.io then a@acme.io again.");
  const toks = r.text.match(/tok_email_[a-z0-9]{10}/g)!;
  assert.equal(toks.length, 2);
  assert.equal(toks[0], toks[1]);
  assert.equal(new Reidentifier(s.sessionEntries()).apply(r.text), "Email a@acme.io then a@acme.io again.");
});

test("mask and hash modes are one-way", async () => {
  const m = await seal("mask");
  assert.ok(m.r.text.includes("•••• •••• •••• 1111"));
  assert.equal(m.s.sessionEntries().length, 0);
  const h = await seal("hash");
  assert.match(h.r.text, /\[card:[0-9a-f]{12}\]/);
  assert.equal(h.s.sessionEntries().length, 0);
  assert.equal(mask("US_SSN", "536-22-8714"), "•••-••-8714");
});

test("streamed answers are re-identified across any chunk split", async () => {
  const { s, r } = await seal("synthetic");
  const answer = `Summary for ${r.text} End.`;
  const want = new Reidentifier(s.sessionEntries()).apply(answer);
  for (const size of [1, 2, 3, 5, 7, 13, 64]) {
    const st = new ReidStream(new Reidentifier(s.sessionEntries()));
    let out = "";
    for (let i = 0; i < answer.length; i += size) out += st.feed(answer.slice(i, i + size));
    out += st.flush();
    assert.equal(out, want, `chunk size ${size}`);
  }
});

test("policy rules: type override beats category; strictest category wins; presets", () => {
  const pci = presetBody("pci");
  assert.equal(ruleFor(pci, { type: "CARD_CVV", categories: ["PCI"] }).action, "block");
  assert.equal(ruleFor(pci, { type: "CREDIT_CARD", categories: ["PCI", "PII"] }).mode, "token");
  const hipaa = presetBody("hipaa");
  assert.equal(ruleFor(hipaa, { type: "DATE", categories: ["PHI"] }).action, "redact");
  assert.equal(ruleFor(hipaa, { type: "ICD10_CODE", categories: ["PHI"] }).action, "allow");
  assert.equal(ruleFor(normalizePolicy({}), { type: "DATE", categories: ["PHI"] }).action, "allow");
  const p = normalizePolicy({ categories: { PII: { action: "redact" }, SECRET: { action: "block" } } });
  assert.equal(ruleFor(p, { type: "X", categories: ["PII", "SECRET"] }).action, "block");
  assert.throws(() => normalizePolicy({ entities: { NOPE: { action: "redact" } } }));
  for (const id of ["gdpr", "hipaa", "pci", "dpdp", "ccpa", "eu_ai_act", "lgpd", "pipl", "pdpa_sg", "appi", "pipeda", "au_privacy", "uae_pdpl"]) presetBody(id);
});

test("block rule: blocked values never appear and are reported", async () => {
  const s = new Sealer(await workspaceHmacKey(MASTER, "ws_a"));
  const r = await s.seal("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz0123", ruleFn(presetBody("gdpr")));
  assert.deepEqual(r.blocked, ["API_KEY"]);
  assert.ok(!r.text.includes("sk-ant"));
  assert.ok(detect(r.text).every((e) => e.type !== "API_KEY"));
});
