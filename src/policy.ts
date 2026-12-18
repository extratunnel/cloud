// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Policies: which entity types are sealed and how, which regions, providers and models are allowed,
// who may see real values again, and how agent tool calls are treated. Presets for 13 frameworks.
import type { Entity } from "./detect/index.ts";
import { ENTITY_TYPES } from "./detect/index.ts";
import type { Rule, Mode, Action } from "./redact/redact.ts";
import { MODES } from "./redact/redact.ts";
import { HttpError, globMatch } from "./util.ts";

export interface PolicyBody {
  version: 1;
  min_confidence: number;
  detection: "smart" | "strict";                 // strict: every word outside public English vocabulary is sealed (prose)
  categories: Record<string, Rule>;              // PII, PHI, PCI, SECRET
  entities: Record<string, Rule>;                // per-type overrides
  providers_allowed: string[];                   // openai, anthropic
  models_allowed: string[];                      // globs: gpt-4o*, claude-*
  regions_allowed: string[];                     // vault regions
  reidentify: boolean;                           // put real values back into model answers
  reidentify_roles: string[];
  tools: Record<string, "inspect" | "allow" | "block">; // agent tools; "*" is the default
  block_message: string;
}

const R = (action: Action, mode: Mode = "synthetic"): Rule => ({ action, mode });
export const ALL_REGIONS = ["us", "eu", "uk", "in", "sg", "au", "jp", "ca", "br", "ae"];

export function defaultPolicyBody(): PolicyBody {
  return {
    version: 1,
    min_confidence: 0.6,
    detection: "smart",
    categories: { SECRET: R("redact"), PCI: R("redact"), PHI: R("redact"), PII: R("redact") },
    // places are common in ordinary questions ("weather in Paris"); packs that cover geography seal them
    entities: { DATE: R("allow"), SWIFT_BIC: R("allow"), ICD10_CODE: R("allow"), LOCATION: R("allow") },
    providers_allowed: ["openai", "anthropic"],
    models_allowed: ["*"],
    regions_allowed: [...ALL_REGIONS],
    reidentify: true,
    reidentify_roles: ["owner", "admin", "developer"],
    tools: { "*": "inspect" },
    block_message: "This request was blocked by your workspace policy because it contains data that may not leave.",
  };
}

export interface Preset {
  id: string; name: string; region: string; summary: string;
  body: Partial<PolicyBody>;
}

const base = defaultPolicyBody();
export const PRESETS: Preset[] = [
  { id: "gdpr", name: "GDPR", region: "European Union",
    summary: "Seals personal data and special-category (health) data before it reaches a model, keeps vaults in the EU jurisdiction.",
    body: { categories: { SECRET: R("block"), PCI: R("redact", "token"), PHI: R("redact"), PII: R("redact") },
      entities: { DATE: R("allow"), ICD10_CODE: R("redact", "token"), LOCATION: R("redact") }, regions_allowed: ["eu"] } },
  { id: "hipaa", name: "HIPAA", region: "United States",
    summary: "Seals the Safe Harbor identifiers (names, dates, contact details, record and plan numbers); diagnosis codes may pass.",
    body: { categories: { SECRET: R("block"), PCI: R("redact", "token"), PHI: R("redact"), PII: R("redact") },
      entities: { DATE: R("redact"), DATE_OF_BIRTH: R("redact"), ICD10_CODE: R("allow"), SWIFT_BIC: R("allow"), LOCATION: R("redact") }, regions_allowed: ["us"] } },
  { id: "pci", name: "PCI DSS", region: "Global",
    summary: "Replaces card numbers with tokens, blocks security codes, masks expiry dates.",
    body: { categories: { SECRET: R("block"), PCI: R("redact", "token"), PHI: R("redact"), PII: R("redact") },
      entities: { CARD_CVV: R("block"), CARD_EXPIRY: R("redact", "mask"), CREDIT_CARD: R("redact", "token"), DATE: R("allow"), SWIFT_BIC: R("allow") } } },
  { id: "dpdp", name: "DPDP Act", region: "India",
    summary: "Seals personal data including Aadhaar, PAN and UPI IDs; vaults in India.",
    body: { entities: { DATE: R("allow"), IN_AADHAAR: R("redact", "token"), IN_PAN: R("redact", "token"), SWIFT_BIC: R("allow") }, regions_allowed: ["in"] } },
  { id: "ccpa", name: "CCPA / CPRA", region: "California",
    summary: "Seals personal and sensitive personal information (SSN, account and card numbers, precise contact details).",
    body: { categories: { SECRET: R("block"), PCI: R("redact", "token"), PHI: R("redact"), PII: R("redact") }, regions_allowed: ["us"] } },
  { id: "eu_ai_act", name: "EU AI Act", region: "European Union",
    summary: "Seals personal data in prompts and keeps a signed record of every model call for transparency and logging duties.",
    body: { categories: { SECRET: R("block"), PCI: R("redact", "token"), PHI: R("redact"), PII: R("redact") }, regions_allowed: ["eu"] } },
  { id: "lgpd", name: "LGPD", region: "Brazil",
    summary: "Seals personal data including CPF numbers; vaults in Brazil (location hint).",
    body: { entities: { DATE: R("allow"), BR_CPF: R("redact", "token"), SWIFT_BIC: R("allow") }, regions_allowed: ["br"] } },
  { id: "pipl", name: "PIPL", region: "China",
    summary: "Seals all personal information as tokens before any cross-border model call. ExtraTunnel has no China region; vault storage in China is not offered.",
    body: { categories: { SECRET: R("block"), PCI: R("redact", "token"), PHI: R("redact", "token"), PII: R("redact", "token") }, regions_allowed: ["sg", "jp"] } },
  { id: "pdpa_sg", name: "PDPA", region: "Singapore",
    summary: "Seals personal data including NRIC and FIN numbers; vaults in Singapore (location hint).",
    body: { entities: { DATE: R("allow"), SG_NRIC: R("redact", "token"), SWIFT_BIC: R("allow") }, regions_allowed: ["sg"] } },
  { id: "appi", name: "APPI", region: "Japan",
    summary: "Seals personal information before a model call; vaults in Japan (location hint).",
    body: { regions_allowed: ["jp"] } },
  { id: "pipeda", name: "PIPEDA", region: "Canada",
    summary: "Seals personal information including SIN numbers; vaults in Canada (location hint).",
    body: { entities: { DATE: R("allow"), CA_SIN: R("redact", "token"), SWIFT_BIC: R("allow") }, regions_allowed: ["ca"] } },
  { id: "au_privacy", name: "Privacy Act", region: "Australia",
    summary: "Seals personal information including TFN and Medicare numbers; vaults in Australia (location hint).",
    body: { entities: { DATE: R("allow"), AU_TFN: R("redact", "token"), AU_MEDICARE: R("redact", "token"), SWIFT_BIC: R("allow") }, regions_allowed: ["au"] } },
  { id: "uae_pdpl", name: "PDPL", region: "United Arab Emirates",
    summary: "Seals personal data before a model call; vaults in the Middle East (location hint).",
    body: { regions_allowed: ["ae"] } },
];

export const presetById = (id: string) => PRESETS.find((p) => p.id === id);

export function presetBody(id: string): PolicyBody {
  const p = presetById(id);
  if (!p) throw new HttpError(400, "unknown_preset", `No preset called ${id}. Try one of: ${PRESETS.map((x) => x.id).join(", ")}.`);
  return normalizePolicy({ ...base, ...p.body, entities: { ...base.entities, ...(p.body.entities || {}) } });
}

function validRule(r: any, where: string): Rule {
  if (!r || !["redact", "block", "allow"].includes(r.action)) throw new HttpError(400, "bad_policy", `${where}: action must be redact, block or allow.`);
  const mode = r.mode ?? "synthetic";
  if (!MODES.includes(mode)) throw new HttpError(400, "bad_policy", `${where}: mode must be one of ${MODES.join(", ")}.`);
  return { action: r.action, mode };
}

/** Fill gaps from the default and check every field. */
export function normalizePolicy(input: any): PolicyBody {
  const d = defaultPolicyBody();
  const b = { ...d, ...(input || {}) };
  const out: PolicyBody = {
    version: 1,
    min_confidence: Math.max(0, Math.min(1, Number(b.min_confidence ?? d.min_confidence))),
    detection: b.detection === "strict" ? "strict" : "smart",
    categories: {}, entities: {},
    providers_allowed: (Array.isArray(b.providers_allowed) ? b.providers_allowed : d.providers_allowed).filter((x: string) => ["openai", "anthropic"].includes(x)),
    models_allowed: (Array.isArray(b.models_allowed) ? b.models_allowed : d.models_allowed).map(String).slice(0, 50),
    regions_allowed: (Array.isArray(b.regions_allowed) ? b.regions_allowed : d.regions_allowed).filter((x: string) => ALL_REGIONS.includes(x)),
    reidentify: b.reidentify !== false,
    reidentify_roles: (Array.isArray(b.reidentify_roles) ? b.reidentify_roles : d.reidentify_roles).filter((x: string) => ["owner", "admin", "developer", "auditor"].includes(x)),
    tools: {},
    block_message: String(b.block_message || d.block_message).slice(0, 300),
  };
  for (const c of ["SECRET", "PCI", "PHI", "PII"]) out.categories[c] = validRule((b.categories || {})[c] ?? d.categories[c], `categories.${c}`);
  for (const [t, r] of Object.entries(b.entities || {})) {
    if (!ENTITY_TYPES[t]) throw new HttpError(400, "bad_policy", `entities.${t}: unknown entity type.`);
    out.entities[t] = validRule(r, `entities.${t}`);
  }
  for (const [tool, v] of Object.entries(b.tools || { "*": "inspect" })) {
    if (!["inspect", "allow", "block"].includes(v as string)) throw new HttpError(400, "bad_policy", `tools.${tool}: must be inspect, allow or block.`);
    out.tools[tool.slice(0, 80)] = v as "inspect" | "allow" | "block";
  }
  if (!out.tools["*"]) out.tools["*"] = "inspect";
  return out;
}

const CAT_ORDER = ["SECRET", "PCI", "PHI", "PII"];

/** The rule for one entity: a type override wins, then the strictest matching category. */
export function ruleFor(policy: PolicyBody, e: { type: string; categories: string[] }): Rule {
  const own = policy.entities[e.type];
  if (own) return own;
  const rank = { block: 3, redact: 2, allow: 1 } as const;
  let best: Rule | null = null;
  for (const c of CAT_ORDER) {
    if (!e.categories.includes(c)) continue;
    const r = policy.categories[c];
    if (r && (!best || rank[r.action] > rank[best.action])) best = r;
  }
  return best || { action: "allow", mode: "synthetic" };
}

export const ruleFn = (policy: PolicyBody) => (e: Entity) => ruleFor(policy, e);

/** Override every redact rule's mode (the API's `mode` parameter). */
export function withMode(policy: PolicyBody, mode?: string): PolicyBody {
  if (!mode) return policy;
  if (!MODES.includes(mode as Mode)) throw new HttpError(400, "bad_mode", `mode must be one of ${MODES.join(", ")}.`);
  const fix = (r: Rule): Rule => (r.action === "redact" ? { action: "redact", mode: mode as Mode } : r);
  return {
    ...policy,
    categories: Object.fromEntries(Object.entries(policy.categories).map(([k, r]) => [k, fix(r)])),
    entities: Object.fromEntries(Object.entries(policy.entities).map(([k, r]) => [k, fix(r)])),
  };
}

export function checkModel(policy: PolicyBody, provider: string, model: string): void {
  if (!policy.providers_allowed.includes(provider)) {
    throw new HttpError(403, "provider_not_allowed", `Your workspace policy does not allow ${provider}.`);
  }
  if (model && !policy.models_allowed.some((g) => globMatch(g, model))) {
    throw new HttpError(403, "model_not_allowed", `Your workspace policy does not allow the model ${model}.`);
  }
}

/** Several law packs at once: every rule takes the strictest action of any pack (block > redact > allow; token mode
 * wins over others because it is reversible only through the vault). Regions: only those every pack allows; if the
 * packs share none, the vault regions of the first pack are kept and the conflict is reported. */
export function mergePacks(ids: string[]): { body: PolicyBody; conflicts: string[] } {
  const packs = [...new Set(ids)].map((id) => { if (!presetById(id)) throw new HttpError(400, "unknown_preset", `No law pack called ${id}.`); return id; });
  if (!packs.length) return { body: defaultPolicyBody(), conflicts: [] };
  const bodies = packs.map(presetBody);
  const rank = { allow: 1, redact: 2, block: 3 } as const;
  const stricter = (a: Rule | undefined, b: Rule | undefined): Rule | undefined => {
    if (!a) return b; if (!b) return a;
    if (rank[a.action] !== rank[b.action]) return rank[a.action] > rank[b.action] ? a : b;
    return a.mode === "token" ? a : b.mode === "token" ? b : a;
  };
  const out = defaultPolicyBody();
  for (const c of ["SECRET", "PCI", "PHI", "PII"]) out.categories[c] = bodies.map((b) => b.categories[c]).reduce((x, y) => stricter(x, y)!)!;
  const types = new Set(bodies.flatMap((b) => Object.keys(b.entities)));
  out.entities = {};
  for (const t of types) {
    // a pack that says nothing about a type falls back to its category rule, which can be stricter than another pack's allow
    const rules = bodies.map((b) => b.entities[t] ?? ruleFor(b, { type: t, categories: ENTITY_TYPES[t]?.categories || [] }));
    out.entities[t] = rules.reduce((x, y) => stricter(x, y)!)!;
  }
  const conflicts: string[] = [];
  let regions = bodies[0].regions_allowed.filter((r) => bodies.every((b) => b.regions_allowed.includes(r)));
  if (!regions.length) {
    regions = bodies[0].regions_allowed;
    conflicts.push(`${packs.map((p) => presetById(p)!.name).join(" and ")} ask for different storage regions; vaults stay in ${regions.join(", ")}.`);
  }
  out.regions_allowed = regions;
  out.min_confidence = Math.min(...bodies.map((b) => b.min_confidence));
  out.detection = bodies.some((b) => b.detection === "strict") ? "strict" : "smart";
  return { body: normalizePolicy(out), conflicts };
}
