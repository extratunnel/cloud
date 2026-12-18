// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Controls auditors ask about: data subject requests (find, export, erase a person's stored values),
// retention of receipts and the audit log, and the DPA / BAA paperwork.
import type { Ctx, Env } from "./env.ts";
import { HttpError, newId, now, str, b64 } from "./util.ts";
import { one, all, run } from "./db.ts";
import { require } from "./auth.ts";
import { storeFor, valueIndex, fieldsOf, type VaultRow } from "./vault.ts";
import { unwrapDataKey, aesOpen, hmac, workspaceHmacKey } from "./crypto.ts";
import { sendMail, mailConfigured } from "./mail.ts";
import { escapeHtml } from "./util.ts";

const norm = (s: string) => s.normalize("NFKC").trim().toLowerCase().replace(/\s+/g, " ");
const digits = (s: string) => s.replace(/[\s\-().+]/g, "");
function matches(stored: string, subject: string, mode: "exact" | "contains"): boolean {
  const a = norm(stored), b = norm(subject);
  if (a === b) return true;
  if (/^[\d\s\-().+]+$/.test(subject) && digits(a) === digits(b) && digits(b).length >= 4) return true;
  return mode === "contains" && b.length >= 4 && a.includes(b);
}

async function subjectHash(env: Env, wsId: string, subject: string): Promise<string> {
  const k = await workspaceHmacKey(env.MASTER_KEY, wsId + ":subjects");
  return b64(await hmac(k, norm(subject))).replace(/[+/=]/g, "").slice(0, 32);
}

const MAX_SCAN = 20_000;

/** Walk every live vault in the workspace and decrypt record by record; only matching records are returned. */
async function findSubject(ctx: Ctx, subject: string, mode: "exact" | "contains") {
  const ws = ctx.principal!.ws;
  const vaults = await all<VaultRow>(ctx.env, "SELECT * FROM vaults WHERE workspace_id = ? AND deleted_at IS NULL", ws.id);
  const found: { vault: VaultRow; rid: string; fields: Record<string, string>; matched: string[] }[] = [];
  let scanned = 0, truncated = false;
  for (const v of vaults) {
    const store = storeFor(ctx.env, v.region, "vault:" + v.id);
    const key = await unwrapDataKey(ctx.env.MASTER_KEY, v.id, v.wrapped_key);
    let start: string | undefined;
    for (;;) {
      const { entries } = await store({ op: "list", prefix: "r:", limit: 500, start });
      if (!entries.length) break;
      for (const [k, rec] of entries as [string, any][]) {
        if (k === start) continue;
        scanned++;
        const rid = k.slice(2);
        const fields: Record<string, string> = {};
        const matched: string[] = [];
        for (const [name, enc] of Object.entries(rec.fields as Record<string, string>)) {
          const value = await aesOpen(key, enc, `${v.id}:${rid}:${name}`);
          fields[name] = value;
          if (matches(value, subject, mode)) matched.push(name);
        }
        if (matched.length) found.push({ vault: v, rid, fields, matched });
      }
      if (entries.length < 500) break;
      start = entries[entries.length - 1][0];
      if (scanned >= MAX_SCAN) { truncated = true; break; }
    }
    if (truncated) break;
  }
  return { found, scanned, vaults: vaults.length, truncated };
}

export async function subjectRequest(ctx: Ctx, body: any) {
  const kind = String(body.action || "find");
  if (!["find", "export", "erase"].includes(kind)) throw new HttpError(400, "bad_action", "action must be find, export or erase.");
  const p = require(ctx.principal, kind === "find" ? "vault.read" : "vault.admin");
  const subject = str(body.subject, "subject", { max: 500 });
  if (norm(subject).length < 3) throw new HttpError(400, "bad_subject", "Give at least three characters: an email, phone number, name or ID.");
  const mode = body.match === "contains" ? "contains" : "exact";
  const r = await findSubject(ctx, subject, mode);
  const reference = body.reference ? str(body.reference, "reference", { max: 120 }) : null;
  const id = newId("dsr", 14);
  let erased = 0;
  if (kind === "erase") {
    for (const f of r.found) {
      const store = storeFor(ctx.env, f.vault.region, "vault:" + f.vault.id);
      const idx = await Promise.all(Object.entries(f.fields).map(async ([name, value]) => "h:" + (await valueIndex(ctx, f.vault, name, value))));
      const refs = (await store({ op: "get", keys: idx })).values as Record<string, any>;
      const del = ["r:" + f.rid];
      for (const [k, ref] of Object.entries(refs)) if (ref?.rid === f.rid) del.push(k, "t:" + ref.token);
      await store({ op: "delete", keys: del });
      await run(ctx.env, "UPDATE vaults SET record_count = MAX(0, record_count - 1) WHERE id = ?", f.vault.id);
      erased++;
    }
    if (body.wipe_sessions === true) await storeFor(ctx.env, p.ws.region, "sessions:" + p.ws.id)({ op: "wipe" });
  }
  await run(ctx.env, "INSERT INTO subject_requests(id, workspace_id, kind, subject_hash, records, vaults, actor, reference, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
    id, p.ws.id, kind, await subjectHash(ctx.env, p.ws.id, subject), r.found.length, new Set(r.found.map((f) => f.vault.id)).size, p.label, reference, now());
  ctx.auditTarget = id;
  ctx.auditMeta = { kind, records: r.found.length, erased };
  const out: any = { id, action: kind, match: mode, records_found: r.found.length, vaults_searched: r.vaults, records_scanned: r.scanned, truncated: r.truncated,
    note: "Receipts and the audit log hold no personal values, so they need no change. Redaction sessions expire on their own " +
      `after ${p.ws.settings.session_ttl_hours || 24} hours${body.wipe_sessions === true ? "; you also wiped them now" : ""}.` };
  if (kind === "find") out.records = r.found.map((f) => ({ vault: f.vault.id, vault_name: f.vault.name, record: f.rid, matched_fields: f.matched }));
  if (kind === "export") out.records = r.found.map((f) => ({ vault: f.vault.id, vault_name: f.vault.name, region: f.vault.region, record: f.rid, fields: f.fields }));
  if (kind === "erase") out.erased = erased;
  return out;
}

export async function listSubjectRequests(ctx: Ctx) {
  const p = require(ctx.principal, "vault.read");
  return { data: await all(ctx.env, "SELECT id, kind, records, vaults, actor, reference, created_at FROM subject_requests WHERE workspace_id = ? ORDER BY created_at DESC LIMIT 200", p.ws.id) };
}

// ------------------------------------------------------------------ retention
export interface Retention { receipts_days: number; audit_days: number }
export function parseRetention(input: any): Retention {
  const r = { receipts_days: Math.round(Number(input?.receipts_days ?? 0)), audit_days: Math.round(Number(input?.audit_days ?? 0)) };
  if (!Number.isFinite(r.receipts_days) || (r.receipts_days !== 0 && (r.receipts_days < 30 || r.receipts_days > 3650))) throw new HttpError(400, "bad_retention", "Keep receipts for 30 to 3650 days, or 0 to keep them forever.");
  if (!Number.isFinite(r.audit_days) || (r.audit_days !== 0 && (r.audit_days < 90 || r.audit_days > 3650))) throw new HttpError(400, "bad_retention", "Keep the audit log for 90 to 3650 days, or 0 to keep it forever.");
  return r;
}

/** Delete what is past its retention. Receipts go from the oldest end; the hash of the last one removed is kept
 * as a checkpoint so the chain of the receipts that remain still verifies. */
export async function applyRetention(env: Env, wsId: string, at = now()) {
  const row = await one<any>(env, "SELECT settings FROM workspaces WHERE id = ?", wsId);
  if (!row) return { receipts: 0, audit: 0 };
  const settings = JSON.parse(row.settings || "{}");
  const r: Retention = settings.retention || { receipts_days: 0, audit_days: 0 };
  let receipts = 0, audit = 0;
  if (r.audit_days) audit = await run(env, "DELETE FROM audit WHERE workspace_id = ? AND ts < ?", wsId, at - r.audit_days * 86400);
  if (r.receipts_days) {
    const last = await one<any>(env, "SELECT seq, hash FROM receipts WHERE workspace_id = ? AND ts < ? ORDER BY seq DESC LIMIT 1", wsId, at - r.receipts_days * 86400);
    if (last) {
      settings.receipt_checkpoint = { seq: last.seq, hash: last.hash, at };
      await run(env, "UPDATE workspaces SET settings = ? WHERE id = ?", JSON.stringify(settings), wsId);
      receipts = await run(env, "DELETE FROM receipts WHERE workspace_id = ? AND seq <= ?", wsId, last.seq);
    }
  }
  return { receipts, audit };
}

export async function runRetention(ctx: Ctx) {
  const p = require(ctx.principal, "settings.write");
  const r = await applyRetention(ctx.env, p.ws.id);
  ctx.auditMeta = r;
  return { removed: r };
}

export async function retentionSweep(env: Env) {
  const rows = await all<any>(env, "SELECT id FROM workspaces WHERE settings LIKE '%\"retention\"%'");
  for (const w of rows) await applyRetention(env, w.id);
}

// ------------------------------------------------------------------ agreements
export const DPA_VERSION = "2026-12";
export const BAA_VERSION = "2026-12";

export async function listAgreements(ctx: Ctx) {
  const p = ctx.principal!;
  return { dpa_version: DPA_VERSION, baa_version: BAA_VERSION, dpa_url: "https://console.extratunnel.ai/legal/dpa.html",
    data: await all(ctx.env, "SELECT id, kind, status, version, company, signer_name, signer_title, signer_email, created_at, updated_at FROM agreements WHERE workspace_id = ? ORDER BY created_at DESC", p.ws.id) };
}

export async function agreement(ctx: Ctx, kind: string, body: any) {
  const p = require(ctx.principal, "settings.write");
  if (kind !== "dpa" && kind !== "baa") throw new HttpError(404, "not_found", "Agreements are dpa or baa.");
  const company = str(body.company, "company", { max: 120 });
  const signer = str(body.signer_name, "signer_name", { max: 120 });
  const title = body.signer_title ? str(body.signer_title, "signer_title", { max: 120 }) : null;
  const email = body.signer_email ? str(body.signer_email, "signer_email", { max: 200 }) : p.label.includes("@") ? p.label : null;
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new HttpError(400, "bad_email", "signer_email is not an email address.");
  if (kind === "dpa" && body.accept !== true) throw new HttpError(400, "not_accepted", "Read the DPA and send accept: true to sign it.");
  const notes = body.notes ? str(body.notes, "notes", { max: 2000 }) : null;
  const status = kind === "dpa" ? "signed" : "requested";
  const id = newId(kind, 14);
  await run(ctx.env, "INSERT INTO agreements(id, workspace_id, kind, status, version, company, signer_name, signer_title, signer_email, notes, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
    id, p.ws.id, kind, status, kind === "dpa" ? DPA_VERSION : BAA_VERSION, company, signer, title, email, notes, now(), now());
  ctx.auditTarget = id;
  if (mailConfigured(ctx.env)) {
    const team = ctx.env.SMTP_USER || "someet@extratunnel.ai";
    const what = kind === "dpa" ? `DPA ${DPA_VERSION} signed` : "BAA requested";
    const text = `${what}\nWorkspace: ${p.ws.name} (${p.ws.id})\nCompany: ${company}\nSigner: ${signer}${title ? ", " + title : ""}${email ? " <" + email + ">" : ""}\n${notes ? "Notes: " + notes + "\n" : ""}`;
    ctx.exec.waitUntil(sendMail(ctx.env, team, `${what}: ${company}`, text, `<pre>${escapeHtml(text)}</pre>`).catch(() => undefined));
  }
  return { id, kind, status, version: kind === "dpa" ? DPA_VERSION : BAA_VERSION,
    next: kind === "dpa" ? "Signed. The text you accepted is at console.extratunnel.ai/legal/dpa.html (version " + DPA_VERSION + "); this record is your proof of acceptance."
      : "Requested. We reply within two working days with a BAA for signature. A BAA is offered on paid plans." };
}
