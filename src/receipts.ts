// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Signed receipts. One per gateway, redact, file, guard and MCP call. A receipt never holds text: only
// counts by entity type, the model, the verdict and timings. Receipts are chained per workspace (each
// carries the hash of the one before it and a counter) and signed with Ed25519, so editing, removing or
// reordering one is detectable by anyone holding the public key (GET /v1/receipts/public-key).
import type { Env, Ctx } from "./env.ts";
import { canonical, sha256hex, signHex, verifyHex, receiptKeys } from "./crypto.ts";
import { one, all, run } from "./db.ts";
import { HttpError, newId, now } from "./util.ts";
import type { RedactedItem } from "./redact/redact.ts";

export const GENESIS = "0".repeat(64);

export interface ReceiptInput {
  id?: string;
  surface: "gateway" | "redact" | "files" | "guard" | "mcp";
  verdict: "sealed" | "clean" | "blocked" | "error" | "unprotected";
  actor?: string;
  provider?: string;
  model?: string;
  endpoint?: string;
  policy?: string;
  stream?: boolean;
  status?: number;
  latency_ms?: number;
  bytes_in?: number;
  items?: RedactedItem[];
  restored?: number;
  extra?: Record<string, unknown>;
}

export function countItems(items: RedactedItem[] = []) {
  const found: Record<string, number> = {}, sealed: Record<string, number> = {}, passed: Record<string, number> = {};
  const plain_by_category: Record<string, number> = { PII: 0, PHI: 0, PCI: 0, SECRET: 0 };
  const sealed_by_category: Record<string, number> = { PII: 0, PHI: 0, PCI: 0, SECRET: 0 };
  let blocked = 0;
  for (const it of items) {
    found[it.type] = (found[it.type] || 0) + 1;
    if (it.action === "allow") {
      passed[it.type] = (passed[it.type] || 0) + 1;
      for (const c of it.categories) plain_by_category[c] = (plain_by_category[c] || 0) + 1;
    } else {
      sealed[it.type] = (sealed[it.type] || 0) + 1;
      for (const c of it.categories) sealed_by_category[c] = (sealed_by_category[c] || 0) + 1;
      if (it.action === "block") blocked++;
    }
  }
  return { found, sealed, passed, plain_by_category, sealed_by_category, blocked };
}

export async function appendReceipt(env: Env, wsId: string, input: ReceiptInput): Promise<{ id: string; seq: number; hash: string }> {
  const keys = await receiptKeys(env.RECEIPT_SIGNING_KEY);
  const counts = countItems(input.items);
  const rid = input.id || newId("rcpt", 20);
  for (let attempt = 0; attempt < 6; attempt++) {
    const last = await one<{ seq: number; hash: string }>(env, "SELECT seq, hash FROM receipts WHERE workspace_id = ? ORDER BY seq DESC LIMIT 1", wsId);
    const body: Record<string, unknown> = {
      id: rid, workspace: wsId, n: (last?.seq ?? 0) + 1, ts: now(), prev: last?.hash ?? GENESIS, key_id: keys.keyId,
      surface: input.surface, verdict: input.verdict, actor: input.actor, provider: input.provider, model: input.model,
      endpoint: input.endpoint, policy: input.policy, stream: input.stream, status: input.status, latency_ms: input.latency_ms,
      bytes_in: input.bytes_in, restored: input.restored,
      found: counts.found, sealed: counts.sealed, passed: counts.passed,
      plain_by_category: counts.plain_by_category, sealed_by_category: counts.sealed_by_category, blocked: counts.blocked,
      ...(input.extra || {}),
    };
    const digest = await sha256hex(canonical(body));
    const sig = await signHex(env.RECEIPT_SIGNING_KEY, digest);
    try {
      await run(env, "INSERT INTO receipts(id, workspace_id, seq, ts, surface, verdict, body, hash, sig) VALUES(?,?,?,?,?,?,?,?,?)",
        body.id, wsId, body.n, body.ts, input.surface, input.verdict, canonical(body), digest, sig);
      return { id: body.id as string, seq: body.n as number, hash: digest };
    } catch (e) {
      if (!/UNIQUE|constraint/i.test(String((e as Error).message))) throw e;
      // another call took this sequence number: read the new head and try again
    }
  }
  throw new HttpError(503, "receipt_busy", "Could not write the receipt; please retry.");
}

export async function verifyReceipt(env: Env, wsId: string, id: string) {
  const r = await one<any>(env, "SELECT * FROM receipts WHERE id = ? AND workspace_id = ?", id, wsId);
  if (!r) throw new HttpError(404, "not_found", "No receipt with that id in this workspace.");
  const body = JSON.parse(r.body);
  const keys = await receiptKeys(env.RECEIPT_SIGNING_KEY);
  const hashOk = (await sha256hex(canonical(body))) === r.hash;
  const sigOk = await verifyHex(keys.pubB64, r.hash, r.sig);
  let chainOk = true, chainNote = "first receipt in this workspace";
  if (body.n > 1) {
    const prev = await one<any>(env, "SELECT hash FROM receipts WHERE workspace_id = ? AND seq = ?", wsId, body.n - 1);
    const cp = prev ? null : await checkpoint(env, wsId);
    if (!prev && cp && cp.seq === body.n - 1) {
      chainOk = cp.hash === body.prev;
      chainNote = chainOk ? `follows receipt #${body.n - 1}, removed by your retention setting (its hash is kept)` : "does not match the retention checkpoint";
    } else {
      chainOk = !!prev && prev.hash === body.prev;
      chainNote = chainOk ? "follows receipt #" + (body.n - 1) : "the receipt before it is missing or was changed";
    }
  }
  return {
    id, valid: hashOk && sigOk && chainOk,
    checks: { contents_match_hash: hashOk, signature_valid: sigOk, chain_intact: chainOk, chain: chainNote },
    receipt: body, hash: r.hash, signature: r.sig, public_key: keys.pubB64, algorithm: "Ed25519 over the hex SHA-256 of the canonical JSON body",
  };
}

async function checkpoint(env: Env, wsId: string): Promise<{ seq: number; hash: string } | null> {
  const w = await one<any>(env, "SELECT settings FROM workspaces WHERE id = ?", wsId);
  return w ? JSON.parse(w.settings || "{}").receipt_checkpoint || null : null;
}

/** Verify a whole stretch of the chain (used by the evidence report). */
export async function verifyChain(env: Env, wsId: string, sinceTs = 0, max = 5000) {
  const rows = await all<any>(env, "SELECT seq, body, hash, sig FROM receipts WHERE workspace_id = ? AND ts >= ? ORDER BY seq LIMIT ?", wsId, sinceTs, max);
  const keys = await receiptKeys(env.RECEIPT_SIGNING_KEY);
  const problems: string[] = [];
  let prevHash: string | null = null, prevSeq: number | null = null;
  const cp = rows.length ? await checkpoint(env, wsId) : null;
  if (cp && rows[0].seq === cp.seq + 1) { prevHash = cp.hash; prevSeq = cp.seq; }
  for (const r of rows) {
    const body = JSON.parse(r.body);
    if ((await sha256hex(canonical(body))) !== r.hash) problems.push(`#${r.seq}: contents do not match the hash`);
    else if (!(await verifyHex(keys.pubB64, r.hash, r.sig))) problems.push(`#${r.seq}: signature is not valid`);
    if (prevHash !== null && body.prev !== prevHash) problems.push(`#${r.seq}: does not follow #${prevSeq}`);
    if (prevSeq !== null && r.seq !== prevSeq + 1) problems.push(`#${r.seq}: counter jumps from ${prevSeq}`);
    prevHash = r.hash; prevSeq = r.seq;
  }
  return { checked: rows.length, ok: problems.length === 0, problems: problems.slice(0, 50) };
}

export async function listReceipts(ctx: Ctx) {
  const p = ctx.principal!;
  const q = ctx.url.searchParams;
  const limit = Math.min(200, Math.max(1, +(q.get("limit") || 50)));
  const args: unknown[] = [p.ws.id];
  let sql = "SELECT id, seq, ts, surface, verdict, body, hash FROM receipts WHERE workspace_id = ?";
  if (q.get("surface")) { sql += " AND surface = ?"; args.push(q.get("surface")); }
  if (q.get("before")) { sql += " AND seq < ?"; args.push(+q.get("before")!); }
  sql += " ORDER BY seq DESC LIMIT ?";
  args.push(limit);
  const rows = await all<any>(ctx.env, sql, ...args);
  return { data: rows.map((r) => ({ ...JSON.parse(r.body), hash: r.hash })) };
}
