// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, can, pageHead, field, select, modal, toast, fail, confirmBox, empty, loading, fmtTime, fmtN, codeBlock, API_BASE, entityTypes, typeLabel } from "../lib.js";
import { go } from "../app.js";

const VIEWS = [["plain", "Plain"], ["masked", "Masked"], ["last4", "Last 4"], ["redacted", "Hidden"]];
const ROLES = ["owner", "admin", "developer", "auditor"];

function residencyChip(v) {
  return v.residency === "enforced" ? h("span.chip.pass", { title: v.residency_note }, "Enforced in region") : h("span.chip.info", { title: v.residency_note }, "Location hint");
}

async function createVault(regions, types, done) {
  const name = h("input.input", { placeholder: "Patients" });
  const region = select(regions.map((r) => [r.id, r.name + (r.enforced ? " (enforced)" : "")]), "us");
  const note = h("p.small.muted");
  const showNote = () => { const r = regions.find((x) => x.id === region.value); note.textContent = r ? r.note : ""; };
  region.addEventListener("change", showNote); showNote();
  const typeOpts = [["TEXT", "Plain text"], ...Object.values(types).map((t) => [t.id, t.label])];
  const rows = h("div.stack");
  const addRow = (n = "", t = "TEXT", dev = "masked") => {
    const fname = h("input.input", { value: n, placeholder: "ssn", "aria-label": "Field name" });
    const ftype = select(typeOpts, t, { "aria-label": "Field type" });
    const fdev = select(VIEWS, dev, { "aria-label": "Developers see" });
    const faud = select(VIEWS, "redacted", { "aria-label": "Auditors see" });
    const row = h("div.grid", { style: { gridTemplateColumns: "1.2fr 1.4fr 1fr 1fr auto", alignItems: "center" } }, fname, ftype, fdev, faud,
      h("button.btn.sm.ghost", { onclick: () => row.remove(), "aria-label": "Remove field" }, "✕"));
    row._get = () => ({ name: fname.value.trim(), type: ftype.value, policy: { developer: fdev.value, auditor: faud.value } });
    rows.append(row);
  };
  addRow("full_name", "PERSON_NAME"); addRow("ssn", "US_SSN", "last4"); addRow("email", "EMAIL_ADDRESS");
  modal("New vault", [
    field("Name", name),
    field("Region", region), note,
    h("div", h("div.row.between", h("strong", "Fields"), h("button.btn.sm", { onclick: () => addRow() }, "Add field")),
      h("div.grid.small.muted.mt1", { style: { gridTemplateColumns: "1.2fr 1.4fr 1fr 1fr auto" } }, h("span", "Name"), h("span", "Type"), h("span", "Developers see"), h("span", "Auditors see"), h("span", "")),
      h("div.mt1", rows)),
    h("p.small.muted", "Owners and admins see plain values. Each field is encrypted on its own with this vault's key."),
  ], [{ label: "Cancel" }, { label: "Create vault", kind: "primary", run: async () => {
    try {
      const fields = [...rows.children].map((r) => r._get()).filter((f) => f.name);
      const v = await api("POST", "/v1/vaults", { name: name.value || "Vault", region: region.value, fields });
      toast("Vault created"); done(v);
    } catch (e) { fail(e); return false; }
  } }]);
}

async function detail(page, id, types) {
  clear(page, loading());
  const v = await api("GET", `/v1/vaults/${id}`);
  const out = h("div.mt");
  const inputs = Object.fromEntries(v.fields.map((f) => [f.name, h("input.input", { placeholder: types[f.type]?.example || "", "aria-label": f.name })]));
  const tokIn = h("textarea.input", { rows: 3, placeholder: "tok_… one per line", "aria-label": "Tokens" });
  const tokOut = h("div.mt");
  clear(page,
    h("p.small", h("a", { href: "/vaults", "data-link": "" }, "← Vaults")),
    pageHead(v.name, `${fmtN(v.record_count)} records · ${v.region_name} · created ${fmtTime(v.created_at)}`, residencyChip(v),
      can("vault.admin") ? h("button.btn.danger", { onclick: async () => {
        if (!(await confirmBox("Delete this vault?", "Every record is wiped and the vault's data key is destroyed. Tokens stop working. This cannot be undone.", "Delete vault"))) return;
        try { await api("DELETE", `/v1/vaults/${v.id}`); toast("Vault deleted"); go("/vaults"); } catch (e) { fail(e); }
      } }, "Delete vault") : null),
    h("div.banner" + (v.residency === "enforced" ? ".blue" : ""), v.residency_note),
    h("section.card.mt", h("h2", "Fields and who sees what"),
      v.fields.length ? h("table.t.mt", h("thead", h("tr", h("th", "Field"), h("th", "Type"), ...ROLES.map((r) => h("th", r[0].toUpperCase() + r.slice(1))))),
        h("tbody", v.fields.map((f) => h("tr", h("td", h("strong", f.name)), h("td", f.type === "TEXT" ? "Plain text" : typeLabel(types, f.type)),
          ...ROLES.map((r) => h("td", VIEWS.find((x) => x[0] === f.policy[r])?.[1] || f.policy[r]))))))
        : h("p.muted.mt", "No fields declared. Any field name works and uses the default view rules.")),
    h("div.grid.g2.mt",
      can("vault.write") && v.fields.length ? h("section.card", h("h2", "Store a record"), h("p", "Values are encrypted here and replaced by tokens you can keep in your own database."),
        h("div.stack.mt", v.fields.map((f) => field(f.name, inputs[f.name]))),
        h("div.row.mt", h("button.btn.primary", { onclick: async () => {
          const fields = Object.fromEntries(Object.entries(inputs).filter(([, i]) => i.value.trim()).map(([k, i]) => [k, i.value.trim()]));
          if (!Object.keys(fields).length) return toast("Fill at least one field.");
          try {
            const r = await api("POST", `/v1/vaults/${v.id}/records`, { records: [{ fields }] });
            Object.values(inputs).forEach((i) => (i.value = ""));
            const rec = r.records[0];
            clear(out, h("div.stack", h("strong", `Stored as ${rec.id}`), h("table.t", h("tbody", Object.entries(rec.tokens).map(([k, t]) => h("tr", h("td", k), h("td", h("mark.standin", t))))))));
            tokIn.value = Object.values(rec.tokens).join("\n");
          } catch (e) { fail(e); }
        } }, "Encrypt and store")), out) : null,
      h("section.card", h("h2", "Look up tokens"), h("p", "What you get back depends on your role and each field's rules."),
        h("div.mt", tokIn),
        h("div.row.mt", h("button.btn", { onclick: async () => {
          const tokens = tokIn.value.split(/\s+/).filter(Boolean);
          if (!tokens.length) return toast("Paste a token first.");
          try {
            const r = await api("POST", `/v1/vaults/${v.id}/detokenize`, { tokens });
            clear(tokOut, h("table.t", h("thead", h("tr", h("th", "Token"), h("th", "Field"), h("th", "Value"), h("th", "View"))),
              h("tbody", r.data.map((d) => h("tr", h("td.small", d.token), h("td", d.field || ""), h("td", d.value == null ? h("span.dim", "not found") : h("mark.real", d.value)), h("td.small.muted", d.view || ""))))));
          } catch (e) { fail(e); }
        } }, "Look up")), tokOut)),
    h("section.card.mt", h("h2", "From code"),
      h("div.mt", codeBlock(`curl ${API_BASE}/v1/vaults/${v.id}/tokenize \\
  -H "Authorization: Bearer et_live_..." -H "content-type: application/json" \\
  -d '{"values":[{"value":"536-22-8714","field":"ssn"}]}'

curl ${API_BASE}/v1/vaults/${v.id}/detokenize \\
  -H "Authorization: Bearer et_live_..." -H "content-type: application/json" \\
  -d '{"tokens":["tok_..."]}'`))));
}

export default async function vaults(page, { path }) {
  const types = await entityTypes();
  const id = path.split("/")[2];
  if (id) return detail(page, id, types);
  clear(page, loading());
  const r = await api("GET", "/v1/vaults");
  const newBtn = can("vault.admin") ? h("button.btn.primary", { onclick: () => createVault(r.regions, types, (v) => go(`/vaults/${v.id}`)) }, "New vault") : null;
  clear(page,
    pageHead("Vaults", "Keep sensitive fields encrypted, field by field, and hand out tokens instead. Pick a region when you create a vault; it cannot move later.", newBtn),
    h("div.banner", h("div", h("strong", "About regions. "), "EU vaults use Cloudflare's EU jurisdiction, so the stored data stays in the EU. Other regions are location hints: the data is placed near that region, but it is not legally pinned there.")),
    r.data.length ? h("section.card.mt", h("table.t", h("thead", h("tr", h("th", "Name"), h("th", "Region"), h("th", "Residency"), h("th", "Fields"), h("th", "Records"), h("th", "Created"))),
      h("tbody", r.data.map((v) => h("tr", h("td", h("a", { href: `/vaults/${v.id}`, "data-link": "" }, h("strong", v.name))), h("td", v.region_name), h("td", residencyChip(v)),
        h("td", v.fields.map((f) => f.name).join(", ") || h("span.dim", "any")), h("td", fmtN(v.record_count)), h("td", fmtTime(v.created_at)))))))
      : h("section.card.mt", empty("No vaults yet", "A vault stores values like SSNs, card numbers or patient IDs, encrypted, and gives you tokens to use instead.", newBtn)));
}
