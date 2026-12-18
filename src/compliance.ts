// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Compliance Center. For each framework: the controls ExtraTunnel helps with, and a live status computed
// from the workspace's real configuration and the last 30 days of receipts. This is evidence for the
// customer's own compliance work. It is not a certification and does not make anyone compliant.
import type { Ctx } from "./env.ts";
import { one, all } from "./db.ts";
import { HttpError, now, escapeHtml } from "./util.ts";
import { require } from "./auth.ts";
import { loadPolicy } from "./policies.ts";
import { verifyChain } from "./receipts.ts";
import { PRESETS } from "./policy.ts";
import { REGIONS } from "./vault.ts";
import { receiptKeys } from "./crypto.ts";

type Status = "pass" | "attention" | "info" | "planned";
interface Facts {
  days: number; gw: { total: number; pii: number; phi: number; pci: number; secret: number; blocked: number; sealed: number };
  phiSeen: number; pciSeen: number; secretSeen: number; piiSeen: number;
  chain: { checked: number; ok: boolean; problems: string[] };
  auditEvents: number; vaults: { region: string; n: number }[]; roles: Record<string, number>; oldKeys: number; activeKeys: number;
  policy: Awaited<ReturnType<typeof loadPolicy>>; sessionHours: number; receipts: number;
}
interface Control { id: string; title: string; check: (f: Facts) => { status: Status; evidence: string } }

const pct = (a: number, b: number) => (b ? `${a.toLocaleString("en-US")} of ${b.toLocaleString("en-US")}` : "no calls yet");

const CONTROLS: Record<string, Control> = {
  pii_sealed: { id: "pii_sealed", title: "Personal data sealed before model calls", check: (f) => {
    const clean = f.gw.total - f.gw.pii;
    return { status: !f.gw.total ? "info" : f.gw.pii ? "attention" : "pass",
      evidence: `Gateway calls in the last ${f.days} days with no personal data sent in plain text: ${pct(clean, f.gw.total)}.` }; } },
  phi_sealed: { id: "phi_sealed", title: "Health data not sent to a model in plain text", check: (f) => {
    const clean = f.gw.total - f.gw.phi;
    return { status: !f.gw.total ? "info" : f.gw.phi ? "attention" : "pass",
      evidence: `Gateway calls in the last ${f.days} days with no health data sent in plain text: ${pct(clean, f.gw.total)} calls. Health values sealed: ${f.phiSeen.toLocaleString("en-US")}.` }; } },
  pci_sealed: { id: "pci_sealed", title: "Card data unreadable to models", check: (f) => {
    const clean = f.gw.total - f.gw.pci;
    return { status: !f.gw.total ? "info" : f.gw.pci ? "attention" : "pass",
      evidence: `Calls with no card data in plain text: ${pct(clean, f.gw.total)}. Card values sealed or blocked: ${f.pciSeen.toLocaleString("en-US")}.` }; } },
  secrets_sealed: { id: "secrets_sealed", title: "Secrets and credentials kept out of prompts", check: (f) => {
    const clean = f.gw.total - f.gw.secret;
    return { status: !f.gw.total ? "info" : f.gw.secret ? "attention" : "pass",
      evidence: `Calls with no secret sent in plain text: ${pct(clean, f.gw.total)}. Secrets sealed or blocked: ${f.secretSeen.toLocaleString("en-US")}.` }; } },
  receipts_intact: { id: "receipts_intact", title: "Tamper-evident record of every model call", check: (f) => ({
    status: !f.chain.checked ? "info" : f.chain.ok ? "pass" : "attention",
    evidence: f.chain.checked ? `${f.chain.checked.toLocaleString("en-US")} signed receipts checked: ${f.chain.ok ? "hashes, signatures and chain all intact" : f.chain.problems.slice(0, 3).join("; ")}.` : "No receipts yet." }) },
  audit_log: { id: "audit_log", title: "Access and configuration changes are logged", check: (f) => ({
    status: "pass", evidence: `${f.auditEvents.toLocaleString("en-US")} audit events in the last ${f.days} days, exportable as CSV.` }) },
  residency: { id: "residency", title: "Stored values kept in the allowed regions", check: (f) => {
    const outside = f.vaults.filter((v) => !f.policy.body.regions_allowed.includes(v.region));
    const enforced = f.vaults.filter((v) => REGIONS[v.region]?.enforced).reduce((t, v) => t + v.n, 0);
    const total = f.vaults.reduce((t, v) => t + v.n, 0);
    return { status: outside.length ? "attention" : total ? "pass" : "info",
      evidence: total ? `${total} vault(s): ${f.vaults.map((v) => `${v.n} in ${REGIONS[v.region]?.name || v.region}`).join(", ")}. ${enforced} in an enforced jurisdiction (EU); the rest use a location hint.${outside.length ? " Some vaults are outside the policy's allowed regions." : ""}` : "No vaults yet." }; } },
  encryption: { id: "encryption", title: "Stored values encrypted field by field", check: () => ({
    status: "pass", evidence: "Each vault field is encrypted with AES-256-GCM under a per-vault data key, wrapped by a master key held as a Worker secret." }) },
  access_roles: { id: "access_roles", title: "Least-privilege roles for people and keys", check: (f) => {
    const owners = f.roles.owner || 0;
    return { status: owners > 3 ? "attention" : "pass",
      evidence: `Members by role: ${Object.entries(f.roles).map(([r, n]) => `${n} ${r}`).join(", ") || "none"}. Re-identification allowed for: ${f.policy.body.reidentify_roles.join(", ") || "nobody"}.` }; } },
  key_rotation: { id: "key_rotation", title: "API keys rotated", check: (f) => ({
    status: f.oldKeys ? "attention" : "pass",
    evidence: `${f.activeKeys} active key(s); ${f.oldKeys} older than 90 days.` }) },
  model_allowlist: { id: "model_allowlist", title: "Only approved providers and models", check: (f) => {
    const any = f.policy.body.models_allowed.includes("*");
    return { status: any ? "attention" : "pass",
      evidence: `Providers allowed: ${f.policy.body.providers_allowed.join(", ") || "none"}. Models allowed: ${any ? "any model (consider an allowlist)" : f.policy.body.models_allowed.join(", ")}.` }; } },
  retention: { id: "retention", title: "Real values not kept longer than needed", check: (f) => ({
    status: f.sessionHours <= 24 * 7 ? "pass" : "attention",
    evidence: `The gateway keeps real values in memory for the length of a call only. Reversible redaction sessions expire after ${f.sessionHours} hours.` }) },
  erasure: { id: "erasure", title: "Records can be erased on request", check: () => ({
    status: "pass", evidence: "Vault records can be deleted by id (DELETE /v1/vaults/:id/records/:record); deleting a vault destroys its data key." }) },
  model_logging: { id: "model_logging", title: "Model use is recorded for oversight", check: (f) => ({
    status: f.receipts ? "pass" : "info", evidence: `${f.receipts.toLocaleString("en-US")} model and redaction calls recorded with model, policy, counts by type and latency (no raw values).` }) },
  sso: { id: "sso", title: "Single sign-on and SCIM provisioning", check: () => ({ status: "planned", evidence: "Planned. Today: magic-link sign-in with work email." }) },
  processing_records: { id: "processing_records", title: "Records of processing and impact assessments", check: () => ({
    status: "info", evidence: "Your responsibility. The evidence report below can be attached as supporting material." }) },
};

const FRAMEWORKS: Record<string, { name: string; refs: Record<string, string> }> = {
  gdpr: { name: "GDPR", refs: { pii_sealed: "Art. 5(1)(c), Art. 25", phi_sealed: "Art. 9", secrets_sealed: "Art. 32", receipts_intact: "Art. 5(2), Art. 30", audit_log: "Art. 30, Art. 32", residency: "Chapter V (Art. 44-49)", encryption: "Art. 32(1)(a)", access_roles: "Art. 32(4)", retention: "Art. 5(1)(e)", erasure: "Art. 17", processing_records: "Art. 30, Art. 35", sso: "Art. 32" } },
  hipaa: { name: "HIPAA", refs: { phi_sealed: "45 CFR 164.502(b), 164.514(b)", pii_sealed: "45 CFR 164.514(b)(2)", receipts_intact: "45 CFR 164.312(c)(1)", audit_log: "45 CFR 164.312(b)", encryption: "45 CFR 164.312(a)(2)(iv)", access_roles: "45 CFR 164.312(a)(1)", key_rotation: "45 CFR 164.308(a)(5)(ii)(D)", model_allowlist: "45 CFR 164.308(b) (business associates)", retention: "45 CFR 164.530(j)", sso: "45 CFR 164.312(d)" } },
  pci: { name: "PCI DSS", refs: { pci_sealed: "Req. 3.4, 3.5", secrets_sealed: "Req. 8.3", encryption: "Req. 3.5", access_roles: "Req. 7", audit_log: "Req. 10.2", receipts_intact: "Req. 10.3", key_rotation: "Req. 8.3.9", retention: "Req. 3.2", sso: "Req. 8.4" } },
  dpdp: { name: "DPDP Act (India)", refs: { pii_sealed: "s. 8(4), 8(5)", secrets_sealed: "s. 8(5)", encryption: "s. 8(5)", audit_log: "s. 8(5)", receipts_intact: "s. 10 (significant data fiduciaries)", residency: "s. 16", erasure: "s. 8(7), 12", access_roles: "s. 8(5)", processing_records: "s. 10" } },
  ccpa: { name: "CCPA / CPRA", refs: { pii_sealed: "1798.100(e)", phi_sealed: "1798.121", pci_sealed: "1798.140(ae)", secrets_sealed: "1798.150", audit_log: "1798.185(a)(15)", encryption: "1798.150", erasure: "1798.105", retention: "1798.100(a)(3)" } },
  eu_ai_act: { name: "EU AI Act", refs: { pii_sealed: "Art. 10(5)", model_logging: "Art. 12, Art. 26(6)", receipts_intact: "Art. 12", model_allowlist: "Art. 26(1)", audit_log: "Art. 19", access_roles: "Art. 14", processing_records: "Art. 27" } },
  lgpd: { name: "LGPD (Brazil)", refs: { pii_sealed: "Art. 6 III, Art. 46", phi_sealed: "Art. 11", encryption: "Art. 46", audit_log: "Art. 37", residency: "Art. 33", erasure: "Art. 18 VI", access_roles: "Art. 46", processing_records: "Art. 37, 38" } },
  pipl: { name: "PIPL (China)", refs: { pii_sealed: "Art. 51", phi_sealed: "Art. 28", encryption: "Art. 51", residency: "Art. 38-40", audit_log: "Art. 51, 54", erasure: "Art. 47", access_roles: "Art. 51", processing_records: "Art. 55, 56" } },
  pdpa_sg: { name: "PDPA (Singapore)", refs: { pii_sealed: "s. 24", encryption: "s. 24", residency: "s. 26", retention: "s. 25", audit_log: "s. 24", access_roles: "s. 24", processing_records: "s. 12" } },
  appi: { name: "APPI (Japan)", refs: { pii_sealed: "Art. 23", encryption: "Art. 23", residency: "Art. 28", access_roles: "Art. 24", audit_log: "Art. 23", erasure: "Art. 35" } },
  pipeda: { name: "PIPEDA (Canada)", refs: { pii_sealed: "Principle 4.7", encryption: "Principle 4.7.3", residency: "Principle 4.1.3", retention: "Principle 4.5", access_roles: "Principle 4.7.3(b)", audit_log: "Principle 4.1" } },
  au_privacy: { name: "Privacy Act (Australia)", refs: { pii_sealed: "APP 11.1", encryption: "APP 11.1", residency: "APP 8", erasure: "APP 11.2", access_roles: "APP 11.1", audit_log: "APP 1.2" } },
  uae_pdpl: { name: "PDPL (UAE)", refs: { pii_sealed: "Art. 20", encryption: "Art. 20", residency: "Art. 22, 23", erasure: "Art. 15", audit_log: "Art. 20", access_roles: "Art. 20" } },
};
export const FRAMEWORK_IDS = Object.keys(FRAMEWORKS);

async function facts(ctx: Ctx, days = 30): Promise<Facts> {
  const ws = ctx.principal!.ws;
  const since = now() - days * 86400;
  const g = await one<any>(ctx.env, `SELECT COUNT(*) AS total,
      SUM(CASE WHEN json_extract(body, '$.plain_by_category.PII') > 0 THEN 1 ELSE 0 END) AS pii,
      SUM(CASE WHEN json_extract(body, '$.plain_by_category.PHI') > 0 THEN 1 ELSE 0 END) AS phi,
      SUM(CASE WHEN json_extract(body, '$.plain_by_category.PCI') > 0 THEN 1 ELSE 0 END) AS pci,
      SUM(CASE WHEN json_extract(body, '$.plain_by_category.SECRET') > 0 THEN 1 ELSE 0 END) AS secret,
      SUM(CASE WHEN verdict = 'blocked' THEN 1 ELSE 0 END) AS blocked,
      SUM(CASE WHEN verdict = 'sealed' THEN 1 ELSE 0 END) AS sealed,
      SUM(COALESCE(json_extract(body, '$.sealed_by_category.PHI'), 0)) AS phi_seen,
      SUM(COALESCE(json_extract(body, '$.sealed_by_category.PCI'), 0)) AS pci_seen,
      SUM(COALESCE(json_extract(body, '$.sealed_by_category.SECRET'), 0)) AS secret_seen,
      SUM(COALESCE(json_extract(body, '$.sealed_by_category.PII'), 0)) AS pii_seen
    FROM receipts WHERE workspace_id = ? AND surface = 'gateway' AND ts >= ?`, ws.id, since);
  const receipts = (await one<{ n: number }>(ctx.env, "SELECT COUNT(*) AS n FROM receipts WHERE workspace_id = ? AND ts >= ?", ws.id, since))!.n;
  const auditEvents = (await one<{ n: number }>(ctx.env, "SELECT COUNT(*) AS n FROM audit WHERE workspace_id = ? AND ts >= ?", ws.id, since))!.n;
  const vaults = await all<{ region: string; n: number }>(ctx.env, "SELECT region, COUNT(*) AS n FROM vaults WHERE workspace_id = ? AND deleted_at IS NULL GROUP BY region", ws.id);
  const roleRows = await all<{ role: string; n: number }>(ctx.env, "SELECT role, COUNT(*) AS n FROM members WHERE workspace_id = ? GROUP BY role", ws.id);
  const keys = await one<any>(ctx.env, "SELECT COUNT(*) AS active, SUM(CASE WHEN created_at < ? THEN 1 ELSE 0 END) AS old FROM api_keys WHERE workspace_id = ? AND revoked_at IS NULL", now() - 90 * 86400, ws.id);
  const n = (x: any) => Number(x || 0);
  return {
    days,
    gw: { total: n(g?.total), pii: n(g?.pii), phi: n(g?.phi), pci: n(g?.pci), secret: n(g?.secret), blocked: n(g?.blocked), sealed: n(g?.sealed) },
    phiSeen: n(g?.phi_seen), pciSeen: n(g?.pci_seen), secretSeen: n(g?.secret_seen), piiSeen: n(g?.pii_seen),
    chain: await verifyChain(ctx.env, ws.id, since),
    auditEvents, vaults, roles: Object.fromEntries(roleRows.map((r) => [r.role, r.n])), activeKeys: n(keys?.active), oldKeys: n(keys?.old),
    policy: await loadPolicy(ctx), sessionHours: Number(ws.settings.session_ttl_hours || 24), receipts,
  };
}

function evaluate(id: string, f: Facts) {
  const fw = FRAMEWORKS[id];
  const controls = Object.entries(fw.refs).map(([cid, ref]) => ({ id: cid, title: CONTROLS[cid].title, reference: ref, ...CONTROLS[cid].check(f) }));
  const counts = { pass: 0, attention: 0, info: 0, planned: 0 } as Record<Status, number>;
  for (const c of controls) counts[c.status]++;
  return { id, name: fw.name, preset: PRESETS.find((p) => p.id === id)?.summary, controls, counts };
}

export async function complianceOverview(ctx: Ctx) {
  require(ctx.principal, "compliance.read");
  const f = await facts(ctx);
  return {
    period_days: f.days, gateway: f.gw, receipts: f.receipts, chain: f.chain,
    frameworks: FRAMEWORK_IDS.map((id) => evaluate(id, f)),
    disclaimer: "ExtraTunnel provides technical controls and evidence that support your compliance program. It does not certify you or make you compliant; your obligations depend on your processing and your counsel's advice.",
  };
}

export async function complianceReport(ctx: Ctx, id: string): Promise<Response> {
  const p = require(ctx.principal, "compliance.read");
  if (!FRAMEWORKS[id]) throw new HttpError(404, "not_found", `No framework called ${id}.`);
  const f = await facts(ctx);
  const ev = evaluate(id, f);
  const latest = await all<any>(ctx.env, "SELECT id, seq, ts, surface, verdict, hash FROM receipts WHERE workspace_id = ? ORDER BY seq DESC LIMIT 25", p.ws.id);
  const keys = await receiptKeys(ctx.env.RECEIPT_SIGNING_KEY).catch(() => null);
  const report = {
    title: `${ev.name} evidence report`, workspace: { id: p.ws.id, name: p.ws.name, plan: p.ws.plan }, generated_at: new Date().toISOString(),
    generated_by: p.label, period: { days: f.days, from: new Date((now() - f.days * 86400) * 1000).toISOString(), to: new Date().toISOString() },
    controls: ev.controls, summary: ev.counts, gateway: f.gw, receipts: { total: f.receipts, chain: f.chain, latest, public_key: keys?.pubB64, key_id: keys?.keyId },
    policy: { id: f.policy.id, name: f.policy.name, body: f.policy.body }, vaults: f.vaults, roles: f.roles,
    disclaimer: "This report is evidence produced by ExtraTunnel from your workspace's configuration and signed receipts. It supports your own compliance assessment; it is not a certification, audit opinion or legal advice.",
  };
  ctx.auditTarget = id;
  if ((ctx.url.searchParams.get("format") || "json") === "json") {
    return new Response(JSON.stringify(report, null, 2), { headers: { "content-type": "application/json", "content-disposition": `attachment; filename="extratunnel-${id}-evidence.json"` } });
  }
  const badge = (s: string) => `<span class="b ${s}">${{ pass: "Passing", attention: "Needs attention", info: "For your review", planned: "Planned" }[s] || s}</span>`;
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>${escapeHtml(report.title)}</title>
<style>body{font-family:"Inter",system-ui,-apple-system,Segoe UI,sans-serif;color:#0f1222;max-width:880px;margin:40px auto;padding:0 24px;line-height:1.5}
h1{font-size:28px;margin:0}h2{font-size:18px;margin-top:32px}.muted{color:#565a6e}table{width:100%;border-collapse:collapse;font-size:14px}
td,th{text-align:left;padding:10px 8px;border-bottom:1px solid #e5e2da;vertical-align:top}.b{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;white-space:nowrap}
.pass{background:#dff5ea;color:#0b7a4c}.attention{background:#fff1d6;color:#8a5a00}.info{background:#e4ebff;color:#1d44d6}.planned{background:#efece5;color:#565a6e}
code{font-size:12px;word-break:break-all}.mark{display:flex;gap:10px;align-items:center;font-weight:600}@media print{body{margin:0}}</style></head><body>
<div class="mark"><svg width="28" height="20" viewBox="0 0 28 20"><path d="M8 1.5H2v17h6M20 1.5h6v17h-6" fill="none" stroke="#0f1222" stroke-width="3"/><rect x="11" y="7" width="6" height="6" fill="#ff5a1f"/></svg>ExtraTunnel Cloud</div>
<h1 style="margin-top:24px">${escapeHtml(report.title)}</h1>
<p class="muted">${escapeHtml(p.ws.name)} · ${report.period.from.slice(0, 10)} to ${report.period.to.slice(0, 10)} · generated ${report.generated_at.slice(0, 16).replace("T", " ")} UTC by ${escapeHtml(p.label)}</p>
<p>${ev.counts.pass} passing · ${ev.counts.attention} need attention · ${ev.counts.info} for your review · ${ev.counts.planned} planned</p>
<h2>Controls</h2><table><tr><th>Control</th><th>Reference</th><th>Status</th><th>Evidence</th></tr>
${ev.controls.map((c) => `<tr><td>${escapeHtml(c.title)}</td><td>${escapeHtml(c.reference)}</td><td>${badge(c.status)}</td><td>${escapeHtml(c.evidence)}</td></tr>`).join("")}</table>
<h2>Model traffic (last ${f.days} days)</h2><table><tr><td>Gateway calls</td><td>${f.gw.total}</td></tr><tr><td>Calls with values sealed</td><td>${f.gw.sealed}</td></tr><tr><td>Calls blocked by policy</td><td>${f.gw.blocked}</td></tr>
<tr><td>Calls with personal data in plain text</td><td>${f.gw.pii}</td></tr><tr><td>Calls with health data in plain text</td><td>${f.gw.phi}</td></tr><tr><td>Calls with card data in plain text</td><td>${f.gw.pci}</td></tr></table>
<h2>Receipt chain</h2><p>${f.chain.checked} receipts checked: ${f.chain.ok ? "all hashes, signatures and links intact." : escapeHtml(f.chain.problems.join("; "))}</p>
<p class="muted">Signing key ${escapeHtml(keys?.keyId || "")} (Ed25519). Public key: <code>${escapeHtml(keys?.pubB64 || "")}</code></p>
<table><tr><th>#</th><th>Receipt</th><th>Time (UTC)</th><th>Surface</th><th>Verdict</th><th>SHA-256</th></tr>
${latest.map((r) => `<tr><td>${r.seq}</td><td><code>${r.id}</code></td><td>${new Date(r.ts * 1000).toISOString().slice(0, 16).replace("T", " ")}</td><td>${r.surface}</td><td>${r.verdict}</td><td><code>${r.hash.slice(0, 16)}…</code></td></tr>`).join("")}</table>
<h2>Active policy</h2><p>${escapeHtml(f.policy.name)}${f.policy.preset ? ` (preset ${escapeHtml(f.policy.preset)})` : ""}. Regions allowed: ${f.policy.body.regions_allowed.join(", ")}. Providers: ${f.policy.body.providers_allowed.join(", ")}.</p>
<h2>About this report</h2><p class="muted">${escapeHtml(report.disclaimer)}</p>
<script>if(location.search.includes("print=1"))window.print()</script></body></html>`;
  return new Response(html, { headers: { "content-type": "text/html; charset=utf-8" } });
}
