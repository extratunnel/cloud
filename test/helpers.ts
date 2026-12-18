// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Test harness: the Worker runs in Node with an in-memory SQLite (node:sqlite) standing in for D1, an
// in-memory storage object standing in for the Durable Object, and generated secrets.
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { handle, VaultStore } from "../src/index.ts";
import { generateSigningKey, sha256hex } from "../src/crypto.ts";
import { b64, randomString, now } from "../src/util.ts";
import type { Env } from "../src/env.ts";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

class Stmt {
  db: DatabaseSync; sql: string; args: unknown[] = [];
  constructor(db: DatabaseSync, sql: string) { this.db = db; this.sql = sql; }
  bind(...args: unknown[]) { const s = new Stmt(this.db, this.sql); s.args = args.map((a) => (a === undefined ? null : typeof a === "boolean" ? (a ? 1 : 0) : a)); return s; }
  async first<T>() { return (this.db.prepare(this.sql).get(...(this.args as any[])) as T) ?? null; }
  async all<T>() { return { results: this.db.prepare(this.sql).all(...(this.args as any[])) as T[] }; }
  async run() { const r = this.db.prepare(this.sql).run(...(this.args as any[])); return { results: [], meta: { changes: Number(r.changes) } }; }
}

export function makeD1() {
  const db = new DatabaseSync(":memory:");
  for (const f of ["0001_init.sql", "0002_protection_privacy.sql", "0003_phone_auth_intel.sql"]) db.exec(readFileSync(join(root, "migrations", f), "utf8"));
  return {
    raw: db,
    prepare: (sql: string) => new Stmt(db, sql),
    async batch(stmts: Stmt[]) { db.exec("BEGIN"); try { const out = []; for (const s of stmts) out.push(await s.run()); db.exec("COMMIT"); return out; } catch (e) { db.exec("ROLLBACK"); throw e; } },
  };
}

class MemStorage {
  m = new Map<string, any>();
  alarm: number | null = null;
  async get(k: string | string[]) { if (Array.isArray(k)) { const o = new Map(); for (const x of k) if (this.m.has(x)) o.set(x, structuredClone(this.m.get(x))); return o; } return structuredClone(this.m.get(k)); }
  async put(k: any, v?: any) { if (typeof k === "string") this.m.set(k, structuredClone(v)); else for (const [a, b] of Object.entries(k)) this.m.set(a, structuredClone(b)); }
  async delete(k: string | string[]) { for (const x of Array.isArray(k) ? k : [k]) this.m.delete(x); }
  async list(o: { prefix?: string; limit?: number; start?: string }) { const out = new Map(); for (const [k, v] of [...this.m.entries()].sort()) { if (o.prefix && !k.startsWith(o.prefix)) continue; if (o.start && k < o.start) continue; out.set(k, structuredClone(v)); if (o.limit && out.size >= o.limit) break; } return out; }
  async deleteAll() { this.m.clear(); }
  async setAlarm(t: number) { this.alarm = t; }
  async getAlarm() { return this.alarm; }
}

export function makeDO() {
  const objects = new Map<string, VaultStore>();
  const placements: { name: string; jurisdiction?: string; hint?: string }[] = [];
  const ns = (jurisdiction?: string): any => ({
    idFromName: (name: string) => ({ name, jurisdiction }),
    get: (id: { name: string; jurisdiction?: string }, opts?: { locationHint?: string }) => {
      const key = (id.jurisdiction || "") + "|" + id.name;
      if (!objects.has(key)) { objects.set(key, new VaultStore({ storage: new MemStorage() } as any)); placements.push({ name: id.name, jurisdiction: id.jurisdiction, hint: opts?.locationHint }); }
      const obj = objects.get(key)!;
      return { fetch: (url: string, init: RequestInit) => obj.fetch(new Request(url, init)) };
    },
    jurisdiction: (j: string) => ns(j),
  });
  return { ns: ns(), objects, placements };
}

/** In-memory KV with the parts of the Workers KV API the Worker uses. */
export function makeKV() {
  const m = new Map<string, { v: string | ArrayBuffer; exp?: number }>();
  let writes = 0;
  return {
    m, get writes() { return writes; },
    async get(key: string, opts?: any) {
      const e = m.get(key);
      if (!e || (e.exp && e.exp < Date.now())) return null;
      const type = typeof opts === "string" ? opts : opts?.type || "text";
      if (type === "json") return JSON.parse(e.v as string);
      if (type === "arrayBuffer") return e.v instanceof ArrayBuffer ? e.v.slice(0) : new TextEncoder().encode(e.v as string).buffer;
      return typeof e.v === "string" ? e.v : new TextDecoder().decode(e.v);
    },
    async put(key: string, v: string | ArrayBuffer | Uint8Array, o?: { expirationTtl?: number }) {
      writes++;
      m.set(key, { v: v instanceof Uint8Array ? v.slice().buffer : v, exp: o?.expirationTtl ? Date.now() + o.expirationTtl * 1000 : undefined });
    },
    async delete(key: string) { m.delete(key); },
  };
}

export interface TestApp {
  env: Env; db: ReturnType<typeof makeD1>; dobj: ReturnType<typeof makeDO>; pending: Promise<unknown>[];
  call(method: string, path: string, opts?: { body?: unknown; headers?: Record<string, string>; host?: string; raw?: BodyInit }): Promise<Response>;
  settle(): Promise<void>;
}

export async function makeApp(extra: Partial<Env> = {}): Promise<TestApp> {
  const db = makeD1();
  const dobj = makeDO();
  const env: Env = {
    DB: db as any, VAULT_STORE: dobj.ns, INTEL: makeKV() as any, MASTER_KEY: b64(crypto.getRandomValues(new Uint8Array(32))),
    RECEIPT_SIGNING_KEY: await generateSigningKey(), DEV: "1", CONSOLE_ORIGIN: "https://console.extratunnel.ai", ...extra,
  };
  const pending: Promise<unknown>[] = [];
  const app: TestApp = {
    env, db, dobj, pending,
    async call(method, path, opts = {}) {
      const headers: Record<string, string> = { "cf-connecting-ip": "203.0.113.9", ...(opts.headers || {}) };
      let bodyInit: BodyInit | undefined = opts.raw;
      if (opts.body !== undefined) { bodyInit = JSON.stringify(opts.body); headers["content-type"] = "application/json"; }
      const req = new Request(`https://${opts.host || "api.extratunnel.ai"}${path}`, { method, headers, body: bodyInit });
      return handle(req, env, { waitUntil: (p) => { pending.push(p); } });
    },
    async settle() { while (pending.length) await pending.shift(); },
  };
  return app;
}

/** Create a user, workspace and API key straight in the database (what sign-in + "Create key" do). */
export async function seed(app: TestApp, opts: { email?: string; role?: string; plan?: string } = {}) {
  const userId = "usr_" + randomString(12), wsId = "ws_" + randomString(12);
  const { defaultPolicyBody } = await import("../src/policy.ts");
  const d = app.db.raw;
  d.prepare("INSERT INTO users(id, email, created_at) VALUES(?,?,?)").run(userId, opts.email || `owner-${randomString(5)}@acme.test`, now());
  d.prepare("INSERT INTO workspaces(id, name, plan, region, settings, created_at) VALUES(?,?,?,?,?,?)").run(wsId, "Acme", opts.plan || "free", "us", "{}", now());
  d.prepare("INSERT INTO members(workspace_id, user_id, role, created_at) VALUES(?,?,?,?)").run(wsId, userId, "owner", now());
  d.prepare("INSERT INTO policies(id, workspace_id, name, body, is_default, created_at, updated_at) VALUES(?,?,?,?,1,?,?)").run("pol_" + randomString(12), wsId, "Default", JSON.stringify(defaultPolicyBody()), now(), now());
  const key = await addKey(app, wsId, opts.role || "admin");
  return { userId, wsId, key };
}

export async function addKey(app: TestApp, wsId: string, role = "developer"): Promise<string> {
  const key = "et_live_" + randomString(32, "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789");
  app.db.raw.prepare("INSERT INTO api_keys(id, workspace_id, name, prefix, hash, role, created_at) VALUES(?,?,?,?,?,?,?)")
    .run("key_" + randomString(12), wsId, "test " + role, key.slice(0, 12), await sha256hex(key), role, now());
  return key;
}

export const auth = (key: string) => ({ authorization: "Bearer " + key });
