// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Vaults: encrypted field storage with tokens and field-level policies, and the storage object (Durable
// Object) that holds the ciphertext. Each vault has its own 256-bit data key, wrapped by MASTER_KEY; the
// Worker encrypts each field with AES-GCM before it reaches storage, so the storage object only ever holds
// ciphertext. Region: "eu" vaults live in Cloudflare's EU jurisdiction (storage enforced inside the EU);
// other regions are a location hint (Cloudflare places the object near that region when it is first
// created; this is a placement preference, not a legal guarantee).
import type { Ctx, Env, DONamespace, Role } from "./env.ts";
import { HttpError, newId, now, randomString, str, b64 } from "./util.ts";
import { aesOpen, aesSeal, hmac, newWrappedDataKey, unwrapDataKey, workspaceHmacKey } from "./crypto.ts";
import { one, all, run, checkLimit } from "./db.ts";
import { require } from "./auth.ts";
import { mask } from "./redact/redact.ts";
import { ENTITY_TYPES } from "./detect/index.ts";

export interface RegionInfo { id: string; name: string; enforced: boolean; jurisdiction?: string; hint?: string; note: string }
export const REGIONS: Record<string, RegionInfo> = {
  us: { id: "us", name: "United States", enforced: false, hint: "enam", note: "Location hint: eastern North America." },
  eu: { id: "eu", name: "European Union", enforced: true, jurisdiction: "eu", note: "EU jurisdiction: Cloudflare keeps the storage object inside the EU." },
  uk: { id: "uk", name: "United Kingdom", enforced: false, hint: "weur", note: "Location hint: western Europe (Cloudflare has no UK-only jurisdiction)." },
  in: { id: "in", name: "India", enforced: false, hint: "apac", note: "Location hint: Asia-Pacific (Cloudflare has no India-only jurisdiction)." },
  sg: { id: "sg", name: "Singapore", enforced: false, hint: "apac", note: "Location hint: Asia-Pacific." },
  au: { id: "au", name: "Australia", enforced: false, hint: "oc", note: "Location hint: Oceania." },
  jp: { id: "jp", name: "Japan", enforced: false, hint: "apac", note: "Location hint: Asia-Pacific." },
  ca: { id: "ca", name: "Canada", enforced: false, hint: "enam", note: "Location hint: eastern North America." },
  br: { id: "br", name: "Brazil", enforced: false, hint: "sam", note: "Location hint: South America." },
  ae: { id: "ae", name: "United Arab Emirates", enforced: false, hint: "me", note: "Location hint: Middle East." },
};

export function storeFor(env: Env, region: string, name: string) {
  const r = REGIONS[region] || REGIONS.us;
  let ns: DONamespace = env.VAULT_STORE;
  // local workerd has no jurisdictions; production does. Local development stores EU vaults without the restriction.
  if (r.jurisdiction && ns.jurisdiction && !(env.DEV === "1" && env.DEV_ORIGIN)) ns = ns.jurisdiction(r.jurisdiction);
  const stub = ns.get(ns.idFromName(name), r.hint ? { locationHint: r.hint } : undefined);
  return async (op: Record<string, unknown>): Promise<any> => {
    const res = await stub.fetch("https://vault.internal/op", { method: "POST", body: JSON.stringify(op), headers: { "content-type": "application/json" } });
    if (!res.ok) throw new HttpError(502, "storage_error", "Vault storage did not answer.");
    return res.json();
  };
}

// ------------------------------------------------------------------ the storage object
interface DOState { storage: { get(k: string | string[]): Promise<any>; put(k: any, v?: any): Promise<void>; delete(k: string | string[]): Promise<any>;
  list(o: { prefix?: string; limit?: number; start?: string }): Promise<Map<string, any>>; deleteAll(): Promise<void>; setAlarm(t: number): Promise<void>; getAlarm(): Promise<number | null> } }

export class VaultStore {
  state: DOState;
  constructor(state: DOState, _env?: unknown) { this.state = state; }

  async fetch(req: Request): Promise<Response> {
    const op = (await req.json()) as any;
    const s = this.state.storage;
    switch (op.op) {
      case "put": {
        const entries: Record<string, unknown> = Object.fromEntries(op.entries);
        // storage.put with an object writes up to 128 keys at once
        const keys = Object.keys(entries);
        for (let i = 0; i < keys.length; i += 128) await s.put(Object.fromEntries(keys.slice(i, i + 128).map((k) => [k, entries[k]])));
        if (op.expires && !(await s.getAlarm())) await s.setAlarm(Date.now() + 3600_000);
        return Response.json({ ok: true });
      }
      case "get": {
        const m: Map<string, any> = await s.get(op.keys);
        return Response.json({ values: Object.fromEntries(m instanceof Map ? m : []) });
      }
      case "list": {
        const m = await s.list({ prefix: op.prefix, limit: Math.min(op.limit || 100, 1000), start: op.start });
        return Response.json({ entries: [...m.entries()] });
      }
      case "delete": await s.delete(op.keys); return Response.json({ ok: true });
      case "wipe": await s.deleteAll(); return Response.json({ ok: true });
      default: return Response.json({ error: "unknown op" }, { status: 400 });
    }
  }

  /** Hourly: drop expired redaction sessions. */
  async alarm(): Promise<void> {
    const s = this.state.storage;
    const m = await s.list({ prefix: "s:", limit: 1000 });
    const dead = [...m.entries()].filter(([, v]) => v && v.exp && v.exp < Date.now() / 1000).map(([k]) => k);
    if (dead.length) await s.delete(dead.slice(0, 128));
    if (m.size) await s.setAlarm(Date.now() + 3600_000);
  }
}

// ------------------------------------------------------------------ vault API
export type View = "plain" | "masked" | "last4" | "redacted";
const VIEW_RANK: Record<View, number> = { redacted: 0, last4: 1, masked: 2, plain: 3 };
export const DEFAULT_FIELD_POLICY: Record<Role, View> = { owner: "plain", admin: "plain", developer: "masked", auditor: "redacted" };

interface FieldSpec { name: string; type: string; policy: Record<Role, View> }
export interface VaultRow { id: string; workspace_id: string; name: string; region: string; enforced: number; wrapped_key: string; schema: string; record_count: number; created_at: number }

function parseFields(input: any): FieldSpec[] {
  if (input === undefined) return [];
  if (!Array.isArray(input) || input.length > 50) throw new HttpError(400, "bad_fields", "`fields` must be a list of up to 50 fields.");
  return input.map((f: any, i: number) => {
    const name = str(f?.name, `fields[${i}].name`, { max: 64 });
    if (!/^[a-z][a-z0-9_]{0,63}$/.test(name)) throw new HttpError(400, "bad_fields", `fields[${i}].name: use lower-case letters, digits and _.`);
    const type = f.type ? String(f.type) : "TEXT";
    if (type !== "TEXT" && !ENTITY_TYPES[type]) throw new HttpError(400, "bad_fields", `fields[${i}].type: unknown entity type ${type}.`);
    const policy = { ...DEFAULT_FIELD_POLICY, ...(f.policy || {}) } as Record<Role, View>;
    for (const [role, v] of Object.entries(policy)) {
      if (!(v in VIEW_RANK)) throw new HttpError(400, "bad_fields", `fields[${i}].policy.${role}: use plain, masked, last4 or redacted.`);
    }
    return { name, type, policy };
  });
}

export const fieldsOf = (v: VaultRow): FieldSpec[] => JSON.parse(v.schema).fields || [];
const specFor = (v: VaultRow, name: string): FieldSpec => fieldsOf(v).find((f) => f.name === name) || { name, type: "TEXT", policy: DEFAULT_FIELD_POLICY };

function publicVault(v: VaultRow) {
  const r = REGIONS[v.region];
  return { id: v.id, name: v.name, region: v.region, region_name: r?.name, residency: r?.enforced ? "enforced" : "location_hint", residency_note: r?.note,
    fields: fieldsOf(v), record_count: v.record_count, created_at: v.created_at };
}

async function loadVault(ctx: Ctx, id: string): Promise<VaultRow> {
  const v = await one<VaultRow>(ctx.env, "SELECT * FROM vaults WHERE id = ? AND workspace_id = ? AND deleted_at IS NULL", id, ctx.principal!.ws.id);
  if (!v) throw new HttpError(404, "not_found", "No vault with that id in this workspace.");
  return v;
}

export async function createVault(ctx: Ctx, body: any, regionsAllowed: string[]) {
  const p = require(ctx.principal, "vault.admin");
  const name = str(body.name, "name", { max: 80 });
  const region = String(body.region || p.ws.region || "us");
  if (!REGIONS[region]) throw new HttpError(400, "bad_region", `Region must be one of ${Object.keys(REGIONS).join(", ")}.`);
  if (!regionsAllowed.includes(region)) throw new HttpError(403, "region_not_allowed", `Your workspace policy does not allow vaults in ${REGIONS[region].name}.`);
  const count = (await one<{ n: number }>(ctx.env, "SELECT COUNT(*) AS n FROM vaults WHERE workspace_id = ? AND deleted_at IS NULL", p.ws.id))!.n;
  checkLimit(p.ws, "vaults", count);
  const fields = parseFields(body.fields);
  const id = newId("vlt", 14);
  const wrapped = await newWrappedDataKey(ctx.env.MASTER_KEY, id);
  await run(ctx.env, "INSERT INTO vaults(id, workspace_id, name, region, enforced, wrapped_key, schema, created_by, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
    id, p.ws.id, name, region, REGIONS[region].enforced ? 1 : 0, wrapped, JSON.stringify({ fields }), p.label, now());
  ctx.auditTarget = id;
  return publicVault((await one<VaultRow>(ctx.env, "SELECT * FROM vaults WHERE id = ?", id))!);
}

export async function listVaults(ctx: Ctx) {
  const p = require(ctx.principal, "vault.read");
  const rows = await all<VaultRow>(ctx.env, "SELECT * FROM vaults WHERE workspace_id = ? AND deleted_at IS NULL ORDER BY created_at DESC", p.ws.id);
  return { data: rows.map(publicVault), regions: Object.values(REGIONS) };
}

export async function getVault(ctx: Ctx, id: string) {
  require(ctx.principal, "vault.read");
  return publicVault(await loadVault(ctx, id));
}

export async function deleteVault(ctx: Ctx, id: string) {
  require(ctx.principal, "vault.admin");
  const v = await loadVault(ctx, id);
  await storeFor(ctx.env, v.region, "vault:" + v.id)({ op: "wipe" });
  await run(ctx.env, "UPDATE vaults SET deleted_at = ?, wrapped_key = '' WHERE id = ?", now(), v.id);
  ctx.auditTarget = id;
  return { id, deleted: true, note: "Stored data was wiped and the vault's data key destroyed." };
}

export async function valueIndex(ctx: Ctx, v: VaultRow, field: string, value: string): Promise<string> {
  const k = await workspaceHmacKey(ctx.env.MASTER_KEY, v.workspace_id + ":" + v.id);
  return b64(await hmac(k, field + "\u0000" + value)).replace(/[+/=]/g, "").slice(0, 32);
}

/** Store records. Each field is encrypted on its own and gets a token. Same value in the same field -> same token. */
export async function insertRecords(ctx: Ctx, id: string, body: any) {
  const p = require(ctx.principal, "vault.write");
  const v = await loadVault(ctx, id);
  const records = Array.isArray(body.records) ? body.records : body.fields ? [{ fields: body.fields }] : null;
  if (!records || !records.length || records.length > 100) throw new HttpError(400, "bad_records", "Send `records`: a list of 1 to 100 items like { fields: { … } }.");
  const total = (await one<{ n: number }>(ctx.env, "SELECT COALESCE(SUM(record_count), 0) AS n FROM vaults WHERE workspace_id = ? AND deleted_at IS NULL", p.ws.id))!.n;
  checkLimit(p.ws, "vault_records", total + records.length - 1);
  const key = await unwrapDataKey(ctx.env.MASTER_KEY, v.id, v.wrapped_key);
  const store = storeFor(ctx.env, v.region, "vault:" + v.id);
  const known = new Set(fieldsOf(v).map((f) => f.name));
  const strict = known.size > 0 && body.strict !== false;
  const out: any[] = [];
  const puts: [string, unknown][] = [];
  const idxKeys: string[] = [];
  const prepared: { rid: string; fields: [string, string, string][] }[] = [];
  for (const [i, rec] of records.entries()) {
    const fields = rec?.fields;
    if (!fields || typeof fields !== "object") throw new HttpError(400, "bad_records", `records[${i}].fields must be an object.`);
    const rid = newId("rec", 16);
    const list: [string, string, string][] = [];
    for (const [name, raw] of Object.entries(fields)) {
      if (strict && !known.has(name)) throw new HttpError(400, "unknown_field", `records[${i}]: ${name} is not a field of this vault.`);
      const value = str(typeof raw === "number" ? String(raw) : raw, `records[${i}].fields.${name}`, { max: 10_000 });
      const idx = await valueIndex(ctx, v, name, value);
      idxKeys.push("h:" + idx);
      list.push([name, value, idx]);
    }
    prepared.push({ rid, fields: list });
  }
  const existing = (await store({ op: "get", keys: idxKeys })).values as Record<string, any>;
  for (const rec of prepared) {
    const enc: Record<string, string> = {};
    const tokens: Record<string, string> = {};
    for (const [name, value, idx] of rec.fields) {
      enc[name] = await aesSeal(key, value, `${v.id}:${rec.rid}:${name}`);
      const prior = existing["h:" + idx];
      const token = prior?.token || "tok_" + randomString(20);
      tokens[name] = token;
      if (!prior) {
        const ref = { token, rid: rec.rid, field: name };
        existing["h:" + idx] = ref;
        puts.push(["h:" + idx, ref], ["t:" + token, { rid: rec.rid, field: name }]);
      }
    }
    puts.push(["r:" + rec.rid, { fields: enc, created: now() }]);
    out.push({ id: rec.rid, tokens });
  }
  await store({ op: "put", entries: puts });
  await run(ctx.env, "UPDATE vaults SET record_count = record_count + ? WHERE id = ?", out.length, v.id);
  ctx.auditTarget = v.id;
  ctx.auditMeta = { records: out.length };
  return { vault: v.id, records: out };
}

function view(value: string, spec: FieldSpec, v: View): string {
  if (v === "plain") return value;
  if (v === "redacted") return "[REDACTED]";
  if (v === "last4") return "•".repeat(Math.max(0, Math.min(8, value.length - 4))) + value.slice(-4);
  return mask(spec.type, value);
}

function allowedView(spec: FieldSpec, role: Role, requested?: string): View {
  const max = spec.policy[role] || "redacted";
  const want = (requested && requested in VIEW_RANK ? requested : max) as View;
  return VIEW_RANK[want] <= VIEW_RANK[max] ? want : max;
}

export async function getRecord(ctx: Ctx, id: string, rid: string) {
  const p = require(ctx.principal, "vault.read");
  const v = await loadVault(ctx, id);
  const store = storeFor(ctx.env, v.region, "vault:" + v.id);
  const rec = (await store({ op: "get", keys: ["r:" + rid] })).values["r:" + rid];
  if (!rec) throw new HttpError(404, "not_found", "No record with that id.");
  const key = await unwrapDataKey(ctx.env.MASTER_KEY, v.id, v.wrapped_key);
  const fields: Record<string, unknown> = {};
  const views: Record<string, View> = {};
  for (const [name, enc] of Object.entries(rec.fields as Record<string, string>)) {
    const spec = specFor(v, name);
    const vw = allowedView(spec, p.role, ctx.url.searchParams.get("view") || undefined);
    views[name] = vw;
    fields[name] = view(await aesOpen(key, enc, `${v.id}:${rid}:${name}`), spec, vw);
  }
  ctx.auditTarget = `${v.id}/${rid}`;
  ctx.auditMeta = { views };
  return { id: rid, vault: v.id, fields, views, created_at: rec.created };
}

export async function deleteRecord(ctx: Ctx, id: string, rid: string) {
  require(ctx.principal, "vault.write");
  const v = await loadVault(ctx, id);
  const store = storeFor(ctx.env, v.region, "vault:" + v.id);
  const rec = (await store({ op: "get", keys: ["r:" + rid] })).values["r:" + rid];
  if (!rec) throw new HttpError(404, "not_found", "No record with that id.");
  await store({ op: "delete", keys: ["r:" + rid] });
  await run(ctx.env, "UPDATE vaults SET record_count = MAX(0, record_count - 1) WHERE id = ?", v.id);
  ctx.auditTarget = `${v.id}/${rid}`;
  return { id: rid, deleted: true, note: "Tokens that pointed at this record now resolve to nothing." };
}

/** Tokenize loose values: each is stored as a one-field record. */
export async function tokenize(ctx: Ctx, id: string, body: any) {
  const items: any[] = Array.isArray(body.values) ? body.values : body.value !== undefined ? [{ value: body.value, field: body.field }] : [];
  if (!items.length || items.length > 100) throw new HttpError(400, "bad_values", "Send `values`: a list of 1 to 100 items like { value, field? }.");
  const records = items.map((it, i) => {
    const val = typeof it === "string" ? it : it?.value;
    const field = (typeof it === "object" && it?.field) || "value";
    return { fields: { [field]: str(val, `values[${i}].value`, { max: 10_000 }) }, field };
  });
  const res = await insertRecords(ctx, id, { records: records.map((r) => ({ fields: r.fields })), strict: false });
  return { vault: id, tokens: res.records.map((r: any, i: number) => ({ token: r.tokens[records[i].field], field: records[i].field, record: r.id })) };
}

export async function detokenize(ctx: Ctx, id: string, body: any) {
  const p = require(ctx.principal, "vault.read");
  const tokens: string[] = Array.isArray(body.tokens) ? body.tokens.map(String) : body.token ? [String(body.token)] : [];
  if (!tokens.length || tokens.length > 100) throw new HttpError(400, "bad_tokens", "Send `tokens`: a list of 1 to 100 tokens.");
  const v = await loadVault(ctx, id);
  const store = storeFor(ctx.env, v.region, "vault:" + v.id);
  const refs = (await store({ op: "get", keys: tokens.map((t) => "t:" + t) })).values as Record<string, any>;
  const rids = [...new Set(Object.values(refs).map((r: any) => "r:" + r.rid))];
  const recs = rids.length ? ((await store({ op: "get", keys: rids })).values as Record<string, any>) : {};
  const key = await unwrapDataKey(ctx.env.MASTER_KEY, v.id, v.wrapped_key);
  const out = [];
  const views: Record<string, number> = {};
  for (const t of tokens) {
    const ref = refs["t:" + t];
    const rec = ref && recs["r:" + ref.rid];
    if (!ref || !rec || !rec.fields[ref.field]) { out.push({ token: t, found: false }); continue; }
    const spec = specFor(v, ref.field);
    const vw = allowedView(spec, p.role, body.view);
    views[vw] = (views[vw] || 0) + 1;
    const value = await aesOpen(key, rec.fields[ref.field], `${v.id}:${ref.rid}:${ref.field}`);
    out.push({ token: t, found: true, field: ref.field, record: ref.rid, view: vw, value: view(value, spec, vw) });
  }
  ctx.auditTarget = v.id;
  ctx.auditMeta = { tokens: tokens.length, views };
  return { vault: v.id, role: p.role, data: out };
}

// ------------------------------------------------------------------ redaction sessions
/** Reversible redactions are kept, encrypted, in the workspace's home region for a limited time. */
export async function saveSession(ctx: Ctx, entries: unknown[], ttlSec: number): Promise<{ id: string; expires_at: number }> {
  const ws = ctx.principal!.ws;
  const id = newId("ses", 20);
  const { workspaceAesKey } = await import("./crypto.ts");
  const key = await workspaceAesKey(ctx.env.MASTER_KEY, ws.id);
  const exp = now() + ttlSec;
  await storeFor(ctx.env, ws.region, "sessions:" + ws.id)({ op: "put", expires: true,
    entries: [["s:" + id, { exp, data: await aesSeal(key, JSON.stringify(entries), "session:" + id) }]] });
  return { id, expires_at: exp };
}

export async function loadSession(ctx: Ctx, id: string): Promise<any[]> {
  const ws = ctx.principal!.ws;
  if (!/^ses_[a-z0-9]{20}$/.test(id)) throw new HttpError(400, "bad_session", "That is not a session id.");
  const row = (await storeFor(ctx.env, ws.region, "sessions:" + ws.id)({ op: "get", keys: ["s:" + id] })).values["s:" + id];
  if (!row || row.exp < now()) throw new HttpError(404, "session_expired", "No such session, or it has expired.");
  const { workspaceAesKey } = await import("./crypto.ts");
  const key = await workspaceAesKey(ctx.env.MASTER_KEY, ws.id);
  return JSON.parse(await aesOpen(key, row.data, "session:" + id));
}
