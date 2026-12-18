// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, can, pageHead, field, select, modal, toast, fail, confirmBox, loading, fmtTime, empty } from "../lib.js";

const ACTIONS = [["redact", "Seal"], ["block", "Block the call"], ["allow", "Let through"]];
const MODES = [["synthetic", "Stand-in"], ["token", "Token"], ["mask", "Mask"], ["hash", "Hash"], ["label", "Type label"]];
const CAT_NAMES = { PII: "Personal data (PII)", PHI: "Health data (PHI)", PCI: "Card data (PCI)", SECRET: "Secrets and credentials" };
const ROLES = ["owner", "admin", "developer", "auditor"];

function ruleEditor(rule, onChange) {
  const a = select(ACTIONS, rule.action, { "aria-label": "Action" });
  const m = select(MODES, rule.mode, { "aria-label": "Replacement" });
  const sync = () => { m.disabled = a.value !== "redact"; onChange({ action: a.value, mode: m.value }); };
  a.addEventListener("change", sync); m.addEventListener("change", sync);
  m.disabled = a.value !== "redact";
  return [a, m];
}

function editor(page, data, pol) {
  const body = structuredClone(pol.body);
  const name = h("input.input", { value: pol.name, "aria-label": "Policy name" });
  const conf = h("input.input", { type: "number", min: 0.3, max: 0.99, step: 0.05, value: body.min_confidence, "aria-label": "Minimum confidence" });
  const models = h("input.input", { value: body.models_allowed.join(", "), "aria-label": "Allowed models" });
  const providers = Object.fromEntries(["openai", "anthropic"].map((p) => [p, h("input", { type: "checkbox", checked: body.providers_allowed.includes(p) })]));
  const regions = Object.fromEntries(data.regions.map((r) => [r.id, h("input", { type: "checkbox", checked: body.regions_allowed.includes(r.id) })]));
  const reid = h("input", { type: "checkbox", checked: body.reidentify });
  const reidRoles = Object.fromEntries(ROLES.map((r) => [r, h("input", { type: "checkbox", checked: body.reidentify_roles.includes(r) })]));
  const toolDefault = select([["inspect", "Inspect and seal"], ["allow", "Allow"], ["block", "Block"]], body.tools["*"] || "inspect");
  const overrides = h("tbody");
  const typeOpts = data.entity_types.map((t) => [t.id, t.label]);
  const addOverride = (type, rule) => {
    const t = select(typeOpts, type, { "aria-label": "Entity type" });
    let r = { ...rule };
    const tr = h("tr", h("td", t), ...ruleEditor(r, (x) => (r = x)).map((x) => h("td", x)), h("td", h("button.btn.sm.ghost", { onclick: () => tr.remove(), "aria-label": "Remove" }, "✕")));
    tr._get = () => [t.value, r];
    overrides.append(tr);
  };
  for (const [t, r] of Object.entries(body.entities)) addOverride(t, r);

  const save = async () => {
    body.min_confidence = +conf.value;
    body.models_allowed = models.value.split(",").map((s) => s.trim()).filter(Boolean);
    body.providers_allowed = Object.entries(providers).filter(([, c]) => c.checked).map(([p]) => p);
    body.regions_allowed = Object.entries(regions).filter(([, c]) => c.checked).map(([p]) => p);
    body.reidentify = reid.checked;
    body.reidentify_roles = Object.entries(reidRoles).filter(([, c]) => c.checked).map(([p]) => p);
    body.tools = { ...body.tools, "*": toolDefault.value };
    body.entities = Object.fromEntries([...overrides.children].map((tr) => tr._get()));
    try {
      if (pol.id && !pol.id.includes(":")) await api("PUT", `/v1/policies/${pol.id}`, { name: name.value, preset: pol.preset || undefined, body, is_default: pol.is_default });
      else await api("POST", "/v1/policies", { name: name.value, preset: pol.preset || undefined, body, is_default: !data.data.length });
      toast("Policy saved"); policies(page);
    } catch (e) { fail(e); }
  };

  const edit = can("policy.write");
  clear(page,
    h("p.small", h("a", { href: "/policies", "data-link": "", onclick: (e) => { e.preventDefault(); policies(page); } }, "← Policies")),
    pageHead(pol.name, pol.preset ? `Started from the ${pol.preset.toUpperCase()} preset.` : "Custom policy.", edit ? h("button.btn.primary", { onclick: save }, "Save policy") : null),
    h("section.card", h("div.grid.g2", field("Name", name), field("Minimum confidence", conf, "Matches below this are left alone. 0.6 is a good start."))),
    h("section.card.mt", h("h2", "What happens to each kind of data"),
      h("table.t.mt", h("thead", h("tr", h("th", "Kind"), h("th", "Action"), h("th", "Replace with"))),
        h("tbody", Object.keys(CAT_NAMES).map((c) => h("tr", h("td", CAT_NAMES[c]), ...ruleEditor(body.categories[c], (x) => (body.categories[c] = x)).map((x) => h("td", x)))))),
      h("h3.mt2", "Exceptions for single types"),
      h("p.small.muted", "A type rule wins over its kind. When a value belongs to two kinds, the stricter rule wins."),
      h("table.t.mt", overrides),
      h("button.btn.sm.mt", { onclick: () => addOverride("DATE", { action: "allow", mode: "synthetic" }) }, "Add exception")),
    h("div.grid.g2.mt",
      h("section.card", h("h2", "Models and providers"),
        h("div.row.mt", ...Object.entries(providers).map(([p, c]) => h("label.check", c, p === "openai" ? "OpenAI" : "Anthropic"))),
        h("div.mt", field("Allowed models", models, "Comma separated. * works as a wildcard, e.g. gpt-4o*, claude-*"))),
      h("section.card", h("h2", "Putting real values back"),
        h("label.check.mt", reid, "Put real values back into model answers"),
        h("p.small.muted.mt1", "Roles that may see real values again:"),
        h("div.row.mt1", ...ROLES.map((r) => h("label.check", reidRoles[r], r))))),
    h("div.grid.g2.mt",
      h("section.card", h("h2", "Vault regions allowed"), h("div.row.mt", ...data.regions.map((r) => h("label.check", regions[r.id], r.name)))),
      h("section.card", h("h2", "Agent tool calls"), h("p", "Default for tools not listed by name, used by /v1/guard/tool-call and MCP."), h("div.mt", toolDefault))));
}

export default async function policies(page) {
  clear(page, loading());
  const data = await api("GET", "/v1/policies");
  const edit = can("policy.write");
  const fromPreset = (p) => editor(page, data, { id: null, name: p.name, preset: p.id, body: p.body, is_default: false });
  clear(page,
    pageHead("Policies", "Decide what is sealed, how, which models may be used, and who may see real values again. The default policy applies when a call does not name one."),
    h("section.card",
      h("h2", "Your policies"),
      data.data.length ? h("table.t.mt", h("thead", h("tr", h("th", "Name"), h("th", "Based on"), h("th", "Updated"), h("th", ""))),
        h("tbody", data.data.map((p) => h("tr",
          h("td", h("a", { href: "#", onclick: (e) => { e.preventDefault(); editor(page, data, p); } }, h("strong", p.name)), p.is_default ? h("span.chip.blue", { style: { marginLeft: "8px" } }, "default") : null),
          h("td", p.preset ? p.preset.toUpperCase() : "Custom"), h("td", fmtTime(p.updated_at)),
          h("td", edit ? h("div.row.end",
            !p.is_default ? h("button.btn.sm", { onclick: async () => { try { await api("PUT", `/v1/policies/${p.id}`, { name: p.name, preset: p.preset || undefined, body: p.body, is_default: true }); policies(page); } catch (e) { fail(e); } } }, "Make default") : null,
            !p.is_default ? h("button.btn.sm.danger", { onclick: async () => {
              if (!(await confirmBox("Delete this policy?", "Calls that name it will fall back to the default policy.", "Delete"))) return;
              try { await api("DELETE", `/v1/policies/${p.id}`); policies(page); } catch (e) { fail(e); }
            } }, "Delete") : null) : null)))))
        : empty("Using the built-in default", "Every category is sealed with stand-ins. Start from a preset below to tune it.")),
    h("section.mt2",
      h("h2", "Start from a framework preset"),
      h("p.muted.mt1", "Presets are starting points written from each law's text. They help you apply technical controls; they do not make you compliant on their own."),
      h("div.grid.g3.mt", data.presets.map((p) => h("div.card.flat.stack", { style: { gap: "8px" } },
        h("div.row.between", h("h3", p.name), h("span.small.dim", p.region)),
        h("p.small.muted", { style: { flex: 1 } }, p.summary),
        edit ? h("div", h("button.btn.sm", { onclick: () => fromPreset(p) }, "Use this preset")) : null)))));
}
