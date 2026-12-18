// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// App sign-in (phone + email codes), app tokens, devices and posture, number reputation, the domain blocklist
// and breach checks. Contract: AUTH.md.
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeApp, type TestApp } from "./helpers.ts";
import { refreshIntel, SOURCES, parseList } from "../src/intel.ts";
import { maskPhone, maskEmail, normalizePhone } from "../src/otp.ts";

const TEST_PHONE = "+15555550100";
const TEST_CODE = "424242";
const bearer = (t: string) => ({ authorization: "Bearer " + t });
const j = async (r: Response) => (await r.json()) as any;

async function app(extra: Record<string, string> = {}) {
  return makeApp({ TEST_NUMBERS: TEST_PHONE + ", +919000000001", TEST_CODE, ...extra } as any);
}

/** Let the 30-second resend wait pass. */
function age(a: TestApp, table = "phone_challenges", by = 60) {
  a.db.raw.prepare(`UPDATE ${table} SET created_at = created_at - ?`).run(by);
}

async function signIn(a: TestApp, phone = TEST_PHONE) {
  const s = await j(await a.call("POST", "/v1/auth/phone/start", { body: { phone } }));
  const v = await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code: s.dev_code } });
  assert.equal(v.status, 200);
  return j(v);
}

test("phone sign-in: test number gets the fixed code, verify returns a token, code is stored only as a salted hash", async () => {
  const a = await app();
  const r = await a.call("POST", "/v1/auth/phone/start", { body: { phone: "+1 (555) 555-0100" } });
  assert.equal(r.status, 200);
  const s = await j(r);
  assert.equal(s.delivery, "test");
  assert.equal(s.dev_code, TEST_CODE);
  assert.equal(s.retry_after, 30);
  assert.match(s.challenge_id, /^pc_/);
  const row = a.db.raw.prepare("SELECT * FROM phone_challenges WHERE id = ?").get(s.challenge_id) as any;
  assert.ok(row.code_hash && row.salt && !JSON.stringify(row).includes(TEST_CODE));
  assert.equal(row.expires_at - row.created_at, 300);

  const v = await j(await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code: TEST_CODE } }));
  assert.match(v.token, /^ets_[A-Za-z0-9]{48}$/);
  assert.deepEqual(v.user, { id: v.user.id, phone: TEST_PHONE, name: null, email: null, email_verified: false });
  assert.equal(v.needs_profile, true);
  // the token is stored hashed, and the user owns a personal workspace
  assert.ok(!JSON.stringify(a.db.raw.prepare("SELECT * FROM app_sessions").all()).includes(v.token));
  const m = a.db.raw.prepare("SELECT m.role, w.name FROM members m JOIN workspaces w ON w.id = m.workspace_id WHERE m.user_id = ?").get(v.user.id) as any;
  assert.deepEqual({ ...m }, { role: "owner", name: "Personal" });
  // a code works once
  const again = await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code: TEST_CODE } });
  assert.equal(again.status, 400);
  // signing in again finds the same account
  age(a);
  const second = await signIn(a);
  assert.equal(second.user.id, v.user.id);
});

test("phone sign-in: in production (no DEV) a test number gets no code back but signs in with the TEST_CODE secret", async () => {
  const a = await app({ DEV: undefined } as any);
  const s = await j(await a.call("POST", "/v1/auth/phone/start", { body: { phone: TEST_PHONE } }));
  assert.equal(s.delivery, "test");
  assert.equal(s.dev_code, undefined);
  assert.ok(!JSON.stringify(s).includes(TEST_CODE));
  const v = await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code: TEST_CODE } });
  assert.equal(v.status, 200);
});

test("phone sign-in: numbers outside TEST_NUMBERS get delivery unavailable and no code when no SMS provider is set", async () => {
  const a = await app();
  const r = await a.call("POST", "/v1/auth/phone/start", { body: { phone: "+919876543210" } });
  assert.equal(r.status, 503);
  const e = (await j(r)).error;
  assert.equal(e.code, "sms_unavailable");
  assert.equal(e.delivery, "unavailable");
  assert.equal(e.dev_code, undefined);
  assert.equal((a.db.raw.prepare("SELECT COUNT(*) AS n FROM phone_challenges").get() as any).n, 0);
  assert.equal((await a.call("POST", "/v1/auth/phone/start", { body: { phone: "12345" } })).status, 400);
});

test("phone sign-in: with an SMS provider, real numbers get an SMS and never a dev_code; test numbers still skip SMS", async () => {
  const a = await app({ SMS_PROVIDER: "msg91", MSG91_AUTH_KEY: "k", MSG91_TEMPLATE_ID: "t" });
  const sent: URL[] = [];
  const orig = globalThis.fetch;
  globalThis.fetch = (async (u: any) => { sent.push(new URL(String(u))); return new Response(JSON.stringify({ type: "success" })); }) as any;
  try {
    const s = await j(await a.call("POST", "/v1/auth/phone/start", { body: { phone: "+919876543210" } }));
    assert.equal(s.delivery, "sms");
    assert.equal(s.dev_code, undefined);
    assert.equal(sent.length, 1);
    assert.equal(sent[0].searchParams.get("mobile"), "919876543210");
    const code = sent[0].searchParams.get("otp")!;
    assert.match(code, /^\d{6}$/);
    const v = await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code } });
    assert.equal(v.status, 200);
    const t = await j(await a.call("POST", "/v1/auth/phone/start", { body: { phone: TEST_PHONE } }));
    assert.equal(t.delivery, "test");
    assert.equal(sent.length, 1, "test numbers never send an SMS");
  } finally { globalThis.fetch = orig; }
});

test("phone sign-in: 5 tries then the code locks; 3 locked codes lock the number; resend waits 30 seconds", async () => {
  const a = await app();
  const s = await j(await a.call("POST", "/v1/auth/phone/start", { body: { phone: TEST_PHONE } }));
  const soon = await a.call("POST", "/v1/auth/phone/start", { body: { phone: TEST_PHONE } });
  assert.equal(soon.status, 429);
  assert.equal((await j(soon)).error.code, "too_soon");
  const lefts: number[] = [];
  for (let i = 0; i < 4; i++) {
    const r = await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code: "000000" } });
    assert.equal(r.status, 400);
    lefts.push((await j(r)).error.attempts_left);
  }
  assert.deepEqual(lefts, [4, 3, 2, 1]);
  const fifth = await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code: "000001" } });
  assert.equal(fifth.status, 429);
  const right = await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code: TEST_CODE } });
  assert.equal(right.status, 429, "the right code no longer works once locked");
  assert.equal((await j(right)).error.code, "too_many_attempts");
  // two more locked codes -> the number is locked for an hour
  for (let k = 0; k < 2; k++) {
    age(a);
    const c = await j(await a.call("POST", "/v1/auth/phone/start", { body: { phone: TEST_PHONE } }));
    for (let i = 0; i < 5; i++) await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: c.challenge_id, code: "999999" } });
  }
  age(a);
  const locked = await a.call("POST", "/v1/auth/phone/start", { body: { phone: TEST_PHONE } });
  assert.equal(locked.status, 429);
  assert.equal((await j(locked)).error.code, "phone_locked");
});

test("phone sign-in: expired codes fail; per-number rate limit", async () => {
  const a = await app();
  const s = await j(await a.call("POST", "/v1/auth/phone/start", { body: { phone: TEST_PHONE } }));
  a.db.raw.prepare("UPDATE phone_challenges SET expires_at = ? WHERE id = ?").run(Math.floor(Date.now() / 1000) - 1, s.challenge_id);
  const r = await a.call("POST", "/v1/auth/phone/verify", { body: { challenge_id: s.challenge_id, code: TEST_CODE } });
  assert.equal((await j(r)).error.code, "code_expired");
  let last = 200;
  for (let i = 0; i < 6; i++) { age(a); last = (await a.call("POST", "/v1/auth/phone/start", { body: { phone: TEST_PHONE } })).status; }
  assert.equal(last, 429);
});

test("profile and email code: name saved, code emailed (dev shows it), verify marks the email verified; wrong codes lock", async () => {
  const a = await app();
  const { token } = await signIn(a);
  assert.equal((await a.call("POST", "/v1/auth/profile", { body: { name: "Asha", email: "asha@example.com" } })).status, 401);
  const p = await j(await a.call("POST", "/v1/auth/profile", { headers: bearer(token), body: { name: "  Asha  Rao ", email: "Asha@Example.com" } }));
  assert.equal(p.email, "asha@example.com");
  assert.match(p.dev_code, /^\d{6}$/);
  const me1 = await j(await a.call("GET", "/v1/me", { headers: bearer(token) }));
  assert.equal(me1.user.name, "Asha Rao");
  assert.equal(me1.user.email, null);
  assert.equal(me1.pending_email, "asha@example.com");
  assert.equal(me1.needs_profile, true);
  const bad = await a.call("POST", "/v1/auth/email/verify", { headers: bearer(token), body: { code: p.dev_code === "111111" ? "222222" : "111111" } });
  assert.equal((await j(bad)).error.attempts_left, 4);
  const ok = await j(await a.call("POST", "/v1/auth/email/verify", { headers: bearer(token), body: { code: p.dev_code } }));
  assert.equal(ok.email_verified, true);
  const me2 = await j(await a.call("GET", "/v1/me", { headers: bearer(token) }));
  assert.equal(me2.user.email_verified, true);
  assert.equal(me2.needs_profile, false);
  // resend: nothing pending now
  assert.equal((await a.call("POST", "/v1/auth/email/resend", { headers: bearer(token) })).status, 400);
  // lockout on the email code
  age(a, "email_challenges");
  const p2 = await j(await a.call("POST", "/v1/auth/profile", { headers: bearer(token), body: { name: "Asha", email: "asha.rao@example.org" } }));
  for (let i = 0; i < 5; i++) await a.call("POST", "/v1/auth/email/verify", { headers: bearer(token), body: { code: p2.dev_code === "000000" ? "000001" : "000000" } });
  const late = await a.call("POST", "/v1/auth/email/verify", { headers: bearer(token), body: { code: p2.dev_code } });
  assert.equal(late.status, 429);
  // resend issues a fresh code to the pending address
  age(a, "email_challenges");
  const rs = await j(await a.call("POST", "/v1/auth/email/resend", { headers: bearer(token) }));
  assert.equal(rs.email, "asha.rao@example.org");
});

test("verifying an email that already has a console account links the phone into it", async () => {
  const a = await app();
  a.db.raw.prepare("INSERT INTO users(id, email, email_verified_at, created_at) VALUES('usr_console', 'lead@acme.example', 1, 1)").run();
  a.db.raw.prepare("INSERT INTO workspaces(id, name, plan, region, settings, created_at) VALUES('ws_acme', 'Acme', 'free', 'us', '{}', 1)").run();
  a.db.raw.prepare("INSERT INTO members(workspace_id, user_id, role, created_at) VALUES('ws_acme', 'usr_console', 'owner', 1)").run();
  const { token, user } = await signIn(a);
  const p = await j(await a.call("POST", "/v1/auth/profile", { headers: bearer(token), body: { name: "Lead", email: "lead@acme.example" } }));
  const v = await j(await a.call("POST", "/v1/auth/email/verify", { headers: bearer(token), body: { code: p.dev_code } }));
  assert.equal(v.linked, true);
  assert.equal(v.user.id, "usr_console");
  assert.equal(v.user.phone, TEST_PHONE);
  const me = await j(await a.call("GET", "/v1/me", { headers: bearer(token) }));
  assert.equal(me.user.id, "usr_console");
  assert.equal(me.workspace.id, "ws_acme");
  assert.equal(a.db.raw.prepare("SELECT 1 FROM users WHERE id = ?").get(user.id), undefined);
  assert.equal(a.db.raw.prepare("SELECT 1 FROM workspaces WHERE name = 'Personal'").get(), undefined, "the empty personal workspace is removed");
});

test("app tokens: bad and expired tokens are refused; logout ends the token; account deletion removes everything", async () => {
  const a = await app();
  assert.equal((await a.call("GET", "/v1/me", { headers: bearer("ets_" + "A".repeat(48)) })).status, 401);
  const { token, user } = await signIn(a);
  assert.equal((await a.call("GET", "/v1/me", { headers: bearer(token) })).status, 200);
  // app tokens also work on the console host without the CSRF header (they are not cookies)
  assert.equal((await a.call("POST", "/v1/auth/logout", { host: "console.extratunnel.ai", headers: bearer(token) })).status, 200);
  assert.equal((await a.call("GET", "/v1/me", { headers: bearer(token) })).status, 401);

  age(a);
  const s2 = await signIn(a);
  a.db.raw.prepare("UPDATE app_sessions SET expires_at = 1").run();
  assert.equal((await a.call("GET", "/v1/me", { headers: bearer(s2.token) })).status, 401);

  age(a);
  const s3 = await signIn(a);
  const dev = await j(await a.call("POST", "/v1/devices", { headers: bearer(s3.token), body: { platform: "android", model: "Pixel 9", os: "Android 16", app_version: "0.1.0" } }));
  await a.call("POST", `/v1/devices/${dev.id}/posture`, { headers: bearer(s3.token), body: { checks: { screen_lock: true } } });
  await a.call("POST", "/v1/intel/number/report", { headers: bearer(s3.token), body: { e164: "+14155550123", category: "spam" } });
  const del = await a.call("DELETE", "/v1/me", { headers: bearer(s3.token) });
  assert.equal(del.status, 200);
  assert.equal((await a.call("GET", "/v1/me", { headers: bearer(s3.token) })).status, 401);
  for (const t of ["users", "app_sessions", "devices", "device_posture", "number_reports", "members", "workspaces", "phone_challenges"]) {
    assert.equal((a.db.raw.prepare(`SELECT COUNT(*) AS n FROM ${t}`).get() as any).n, 0, t + " should be empty");
  }
  assert.equal(user.id, s3.user.id);
});

test("devices: register (idempotent by install id), posture keeps known check ids and counts only, list", async () => {
  const a = await app();
  const { token } = await signIn(a);
  const d1 = await a.call("POST", "/v1/devices", { headers: bearer(token), body: { platform: "android", model: "Pixel 9", os: "Android 16", app_version: "0.1.0", install_id: "abc" } });
  assert.equal(d1.status, 201);
  const dev = await j(d1);
  const again = await j(await a.call("POST", "/v1/devices", { headers: bearer(token), body: { platform: "android", model: "Pixel 9", os: "Android 16.1", app_version: "0.1.1", install_id: "abc" } }));
  assert.equal(again.id, dev.id);
  assert.equal(again.existing, true);
  assert.equal((await a.call("POST", "/v1/devices", { headers: bearer(token), body: { platform: "symbian" } })).status, 400);
  const p = await j(await a.call("POST", `/v1/devices/${dev.id}/posture`, { headers: bearer(token), body: {
    checks: { screen_lock: true, encryption: true, no_root: false, play_protect: null, filevault: "n/a", contacts: ["mum", "+91…"], sms_inbox: "hello" },
  } }));
  assert.deepEqual([p.passed, p.failed, p.unknown, p.score], [2, 1, 1, 67]);
  assert.deepEqual(p.ignored.sort(), ["contacts", "sms_inbox"]);
  const stored = JSON.stringify(a.db.raw.prepare("SELECT * FROM devices").all()) + JSON.stringify(a.db.raw.prepare("SELECT * FROM device_posture").all());
  assert.ok(!stored.includes("mum") && !stored.includes("hello"), "nothing outside the known checks is stored");
  const list = await j(await a.call("GET", "/v1/devices", { headers: bearer(token) }));
  assert.equal(list.data.length, 1);
  assert.equal(list.data[0].posture.score, 67);
  assert.equal(list.data[0].posture.checks.no_root, "fail");
  // someone else's token cannot post posture for this device
  age(a);
  const other = await signIn(a, "+919000000001");
  assert.equal((await a.call("POST", `/v1/devices/${dev.id}/posture`, { headers: bearer(other.token), body: { checks: { screen_lock: true } } })).status, 404);
  // 31 reports keep only the last 30
  for (let i = 0; i < 31; i++) a.db.raw.prepare("INSERT INTO device_posture(id, device_id, ts, score, passed, failed, unknown, checks) VALUES(?,?,?,?,?,?,?,?)").run("x" + i, dev.id, i, 1, 1, 0, 0, "{}");
  await a.call("POST", `/v1/devices/${dev.id}/posture`, { headers: bearer(token), body: { checks: { screen_lock: true } } });
  assert.equal((a.db.raw.prepare("SELECT COUNT(*) AS n FROM device_posture WHERE device_id = ?").get(dev.id) as any).n, 30);
});

async function reporters(a: TestApp, n: number) {
  const out: string[] = [];
  for (let i = 0; i < n; i++) {
    const phone = "+1555555" + String(1000 + i);
    const uid = "usr_r" + i;
    a.db.raw.prepare("INSERT INTO users(id, phone, phone_verified_at, created_at) VALUES(?,?,1,1)").run(uid, phone);
    a.db.raw.prepare("INSERT INTO workspaces(id, name, plan, region, settings, created_at) VALUES(?, 'Personal', 'free', 'us', '{}', 1)").run("ws_r" + i);
    a.db.raw.prepare("INSERT INTO members(workspace_id, user_id, role, created_at) VALUES(?,?, 'owner', 1)").run("ws_r" + i, uid);
    const token = "ets_" + "R".repeat(46) + String(10 + i);
    const { sha256hex } = await import("../src/crypto.ts");
    a.db.raw.prepare("INSERT INTO app_sessions(id_hash, user_id, created_at, last_used_at, expires_at) VALUES(?,?,?,?,?)").run(await sha256hex(token), uid, 1, Math.floor(Date.now() / 1000), 9e9);
    out.push(token);
  }
  return out;
}

test("number intel: score needs several distinct reporters; one report per person; safe reports pull it down; TRAI 140 pattern", async () => {
  const a = await app();
  const N = "+14152224567";
  const ts = await reporters(a, 6);
  assert.equal((await a.call("POST", "/v1/intel/number/report", { body: { e164: N, category: "scam" } })).status, 401);
  for (let i = 0; i < 2; i++) await a.call("POST", "/v1/intel/number/report", { headers: bearer(ts[i]), body: { e164: N, category: "scam", note: "said I won a prize" } });
  // the same person reporting again does not add weight
  for (let i = 0; i < 3; i++) await a.call("POST", "/v1/intel/number/report", { headers: bearer(ts[0]), body: { e164: N, category: "fraud" } });
  let n = await j(await a.call("GET", "/v1/intel/number/" + encodeURIComponent(N)));
  assert.equal(n.reports, 2);
  assert.equal(n.score, 0, "two reporters are not enough");
  assert.equal(n.label, "unknown");
  assert.equal(JSON.stringify(n).includes("prize"), false, "notes are never returned");
  await a.call("POST", "/v1/intel/number/report", { headers: bearer(ts[2]), body: { e164: N, category: "scam" } });
  n = await j(await a.call("GET", "/v1/intel/number/" + N));
  assert.equal(n.reports, 3);
  assert.ok(n.score > 30 && n.score <= 100, String(n.score));
  assert.match(n.label, /scam|fraud/);
  const high = n.score;
  for (let i = 3; i < 6; i++) await a.call("POST", "/v1/intel/number/report", { headers: bearer(ts[i]), body: { e164: N, category: "safe" } });
  n = await j(await a.call("GET", "/v1/intel/number/" + N));
  assert.ok(n.score < high, "safe reports lower the score");
  assert.equal((await a.call("POST", "/v1/intel/number/report", { headers: bearer(ts[0]), body: { e164: N, category: "nice" } })).status, 400);
  assert.equal((await a.call("POST", "/v1/intel/number/report", { headers: bearer(ts[0]), body: { e164: "+15555551000", category: "spam" } })).status, 400, "own number");

  const tm = await j(await a.call("GET", "/v1/intel/number/+911401234567"));
  assert.equal(tm.label, "telemarketing");
  assert.equal(tm.pattern.id, "in_trai_140");
  assert.ok(tm.score > 0);
  const plain = await j(await a.call("GET", "/v1/intel/number/919876543210"));
  assert.deepEqual([plain.e164, plain.score, plain.label], ["+919876543210", 0, "unknown"]);
  assert.equal((await a.call("GET", "/v1/intel/number/hello")).status, 400);
});

test("number reports are rate limited per user", async () => {
  const a = await app();
  const [t] = await reporters(a, 1);
  let last = 200;
  for (let i = 0; i < 21; i++) last = (await a.call("POST", "/v1/intel/number/report", { headers: bearer(t), body: { e164: "+1415555" + String(1000 + i), category: "spam" } })).status;
  assert.equal(last, 429);
});

function feed(url: string): string {
  const src = SOURCES.find((s) => s.url === url)!;
  switch (src.id) {
    case "phishdb-new": return "paypa1-login.example\nsecure-bank-verify.example\n";
    case "sw-malware": return "#\n#    File: Malware\nevil-downloads.example\namazonaws.com\n1.2.3.4\n";
    case "fademind-risk": return "0.0.0.0 risky.example\n0.0.0.0 paypa1-login.example\n";
    case "sw-scam": return "fake-shop.example\n";
    case "durablenapkin-scam": return "# Scam Blocklist\n0.0.0.0 gift-card-win.example\n";
    case "fademind-2o7": return "0.0.0.0 metrics.tracker.example\n";
    case "adguard-cname": return "# Title: x\ncname-track.example\n";
    default: return "";
  }
}
const fakeFetch = (async (u: any) => new Response(feed(String(u)))) as typeof fetch;

test("domain intel: cron builds a gzip list with categories, ETag/since gives 304, lookups match parent domains", async () => {
  const a = await app();
  const notReady = await a.call("GET", "/v1/intel/domains");
  assert.equal(notReady.status, 503);
  a.pending.length = 0; // do not run the background refresh against the network
  const meta = (await refreshIntel(a.env, fakeFetch))!;
  assert.equal(meta.count, 8);
  assert.deepEqual(meta.counts, { phishing: 2, malware: 2, scam: 2, tracker: 2 });
  assert.equal(await refreshIntel(a.env, fakeFetch), null, "unchanged feeds do not publish a new version");

  const r = await a.call("GET", "/v1/intel/domains");
  assert.equal(r.status, 200);
  assert.equal(r.headers.get("content-type"), "application/gzip");
  const etag = r.headers.get("x-intel-version")!;
  const text = await new Response(r.body!.pipeThrough(new DecompressionStream("gzip"))).text();
  assert.match(text, /^# ExtraTunnel threat-intel domain blocklist/);
  assert.ok(text.includes("\npaypa1-login.example phishing\n"), "phishing wins over malware for the same domain");
  assert.ok(text.includes("\nfake-shop.example scam\n"));
  assert.ok(!text.includes("amazonaws.com") && !text.includes("1.2.3.4"), "never-block names and IPs are dropped");
  assert.equal((await a.call("GET", "/v1/intel/domains?since=" + etag)).status, 304);
  assert.equal((await a.call("GET", "/v1/intel/domains", { headers: { "if-none-match": `"${etag}"` } })).status, 304);

  const v1 = await j(await a.call("GET", "/v1/intel/domain/login.paypa1-login.example"));
  assert.deepEqual([v1.verdict, v1.category, v1.matched], ["block", "phishing", "paypa1-login.example"]);
  const v2 = await j(await a.call("GET", "/v1/intel/domain/example.org"));
  assert.equal(v2.verdict, "allow");
  const v3 = await j(await a.call("GET", "/v1/intel/domain/" + encodeURIComponent("https://metrics.tracker.example/path")));
  assert.equal(v3.category, "tracker");
  assert.equal((await a.call("GET", "/v1/intel/domain/not_a_domain")).status, 400);
  const src = await j(await a.call("GET", "/v1/intel/sources"));
  assert.ok(src.sources.every((s: any) => s.licence && s.ok));

  // phishing "new today" domains are remembered for 30 days even after they drop off the feed
  const later = (async (u: any) => new Response(String(u).includes("NEW-today") ? "brand-new-phish.example\n" : feed(String(u)))) as typeof fetch;
  const m2 = (await refreshIntel(a.env, later))!;
  assert.equal(m2.counts.phishing, 3);
});

test("domain intel: a failed feed keeps the previous list", async () => {
  const a = await app();
  await refreshIntel(a.env, fakeFetch);
  const broken = (async (u: any) => (String(u).includes("Scam") ? new Response("", { status: 500 }) : new Response(feed(String(u)) + "new.example\n"))) as typeof fetch;
  assert.equal(await refreshIntel(a.env, broken), null);
  assert.equal(parseList("0.0.0.0 a.example # comment\n127.0.0.1 b.example\n! adblock\nc.example.\nlocalhost\n").join(","), "a.example,b.example,c.example");
});

test("breach check: own verified email only; unavailable without a provider key; HIBP results cached 24h", async () => {
  const a = await app();
  const { token } = await signIn(a);
  assert.equal((await a.call("POST", "/v1/breach/email", { headers: bearer(token), body: {} })).status, 403);
  const p = await j(await a.call("POST", "/v1/auth/profile", { headers: bearer(token), body: { name: "Asha", email: "asha@example.com" } }));
  await a.call("POST", "/v1/auth/email/verify", { headers: bearer(token), body: { code: p.dev_code } });
  const off = await j(await a.call("POST", "/v1/breach/email", { headers: bearer(token), body: {} }));
  assert.equal(off.available, false);
  assert.match(off.reason, /XposedOrNot/);

  const b = await app({ HIBP_API_KEY: "hibp-test" });
  const s = await signIn(b);
  const p2 = await j(await b.call("POST", "/v1/auth/profile", { headers: bearer(s.token), body: { name: "Asha", email: "asha@example.com" } }));
  await b.call("POST", "/v1/auth/email/verify", { headers: bearer(s.token), body: { code: p2.dev_code } });
  assert.equal((await b.call("POST", "/v1/breach/email", { headers: bearer(s.token), body: { email: "someone@else.example" } })).status, 403);
  let calls = 0;
  const orig = globalThis.fetch;
  globalThis.fetch = (async (u: any, init: any) => {
    calls++;
    assert.match(String(u), /haveibeenpwned\.com\/api\/v3\/breachedaccount\/asha%40example\.com/);
    assert.equal(init.headers["hibp-api-key"], "hibp-test");
    return new Response(JSON.stringify([{ Name: "Adobe", Title: "Adobe", BreachDate: "2013-10-04", DataClasses: ["Email addresses", "Passwords"] }]));
  }) as any;
  try {
    const r1 = await j(await b.call("POST", "/v1/breach/email", { headers: bearer(s.token), body: {} }));
    assert.deepEqual([r1.available, r1.provider, r1.breached, r1.cached, r1.breaches[0].name], [true, "hibp", true, false, "Adobe"]);
    const r2 = await j(await b.call("POST", "/v1/breach/email", { headers: bearer(s.token), body: {} }));
    assert.equal(r2.cached, true);
    assert.equal(calls, 1);
    assert.ok(!JSON.stringify(b.db.raw.prepare("SELECT * FROM breach_cache").all()).includes("asha@"), "cache is keyed by a hash");
  } finally { globalThis.fetch = orig; }
});

test("CORS: app endpoints answer preflight only for ExtraTunnel origins", async () => {
  const a = await app();
  const evil = await a.call("OPTIONS", "/v1/auth/phone/start", { headers: { origin: "https://evil.example", "access-control-request-method": "POST" } });
  assert.equal(evil.headers.get("access-control-allow-origin"), null);
  const ours = await a.call("OPTIONS", "/v1/auth/phone/start", { headers: { origin: "https://extratunnel.ai", "access-control-request-method": "POST" } });
  assert.equal(ours.headers.get("access-control-allow-origin"), "https://extratunnel.ai");
});

test("masking helpers never show a full phone or email", () => {
  assert.equal(maskPhone("+919876543210"), "+91•••••••210");
  assert.equal(maskEmail("asha@example.com"), "a••@e••••••.com");
  assert.equal(normalizePhone("0091 98765-43210"), "+919876543210");
  assert.equal(normalizePhone("98765"), null);
});

test("console magic-link users count as email-verified", async () => {
  const a = await app();
  const start = await j(await a.call("POST", "/auth/start", { host: "console.extratunnel.ai", body: { email: "ana@northwind.example" } }));
  const token = new URL(start.dev_link).hash.split("token=")[1];
  assert.equal((await a.call("POST", "/auth/verify", { host: "console.extratunnel.ai", body: { token } })).status, 200);
  const u = a.db.raw.prepare("SELECT email_verified_at, phone FROM users WHERE email = 'ana@northwind.example'").get() as any;
  assert.ok(u.email_verified_at > 0);
  assert.equal(u.phone, null);
});
