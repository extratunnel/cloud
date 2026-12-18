// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, pageHead, loading, fmtN, fmtTime, can, state, toast, fail, field, select, modal, download, confirmBox } from "../lib.js";

const STATUS = { pass: "Passing", attention: "Needs attention", info: "For your review", planned: "Planned" };

export default async function compliance(page, { query }) {
  clear(page, loading());
  const c = await api("GET", "/v1/compliance");
  let current = query.get("framework") || c.frameworks[0].id;
  const detail = h("section.card");

  function show(id) {
    current = id;
    const fw = c.frameworks.find((f) => f.id === id);
    grid.querySelectorAll("[data-fw]").forEach((b) => b.classList.toggle("on", b.dataset.fw === id));
    clear(detail,
      h("div.row.between",
        h("div", h("h2", fw.name), fw.preset ? h("p.muted", fw.preset) : null),
        h("div.row",
          h("a.btn.sm", { href: `/v1/compliance/${fw.id}/report?format=html`, target: "_blank", rel: "noopener" }, "Open evidence report"),
          h("a.btn.sm", { href: `/v1/compliance/${fw.id}/report?format=json`, download: `extratunnel-${fw.id}-evidence.json` }, "Download JSON"))),
      h("div.tablewrap.mt", h("table.t",
        h("thead", h("tr", h("th", "Control"), h("th", "Status"), h("th", "Evidence from your workspace"), h("th", "Reference"))),
        h("tbody", fw.controls.map((ctl) => h("tr",
          h("td", h("strong", ctl.title)),
          h("td", h("span.chip." + ctl.status, STATUS[ctl.status] || ctl.status)),
          h("td.small", ctl.evidence),
          h("td.small.muted", ctl.reference)))))));
  }

  const grid = h("div.grid.g4.mt", c.frameworks.map((f) => h("button.card.flat", {
    "data-fw": f.id, style: { textAlign: "left", cursor: "pointer" }, onclick: () => show(f.id),
  }, h("h3", f.name),
    h("div.chips.mt1",
      f.counts.pass ? h("span.chip.pass", `${f.counts.pass} passing`) : null,
      f.counts.attention ? h("span.chip.attention", `${f.counts.attention} to check`) : null,
      f.counts.planned ? h("span.chip.planned", `${f.counts.planned} planned`) : null))));

  clear(page,
    pageHead("Law readiness", `Controls mapped to 13 frameworks, checked against what actually happened in this workspace over the last ${c.period_days} days.`),
    h("div.banner", c.disclaimer),
    h("div.grid.g3.mt",
      h("div.card.stat", h("span.label", "Gateway calls checked"), h("span.value", fmtN(c.gateway.total)), h("span.sub", `${fmtN(c.gateway.blocked)} blocked by policy`)),
      h("div.card.stat", h("span.label", "Receipts"), h("span.value", fmtN(c.receipts)), h("span.sub", "Signed, one per protected call")),
      h("div.card.stat", h("span.label", "Receipt chain"), h("span.value", c.chain.ok ? "Intact" : "Broken"), h("span.sub", c.chain.ok ? `${fmtN(c.chain.checked)} receipts checked` : `${c.chain.problems.length} problem(s) found`))),
    grid,
    h("div.mt", detail),
    await privacyPanel());
  show(current);
}

// ------------------------------------------------------------------ the auditor's tools
async function privacyPanel() {
  const edit = can("settings.write");
  const me = state.me || await api("GET", "/v1/me");
  const ws = me.workspace;
  const [reqs, agr] = await Promise.all([api("GET", "/v1/privacy/requests").catch(() => ({ data: [] })), api("GET", "/v1/agreements").catch(() => ({ data: [] }))]);
  const ret = ws.settings.retention || { receipts_days: 0, audit_days: 0 };

  // data subject requests
  const subject = h("input.input", { placeholder: "jane.doe@example.com, a name, a card number…" });
  const match = select([["exact", "Exact value"], ["contains", "Contains"]], "exact");
  const ref = h("input.input", { placeholder: "Ticket or request number (optional)" });
  const out = h("div.mt");
  async function dsr(action) {
    try {
      if (action === "erase" && !(await confirmBox("Erase this person's records?", "Every matching vault record is deleted, with its lookup entries. This cannot be undone.", "Erase"))) return;
      const r = await api("POST", "/v1/privacy/requests", { action, subject: subject.value, match: match.value, reference: ref.value || undefined });
      if (action === "export") download(`subject-export-${r.id}.json`, JSON.stringify(r, null, 2), "application/json");
      clear(out, h("div.banner", `${r.records_found} record(s) in ${r.vaults_searched} vault(s). ${action === "erase" ? `${r.erased} erased. ` : ""}${r.note}`));
      toast(action === "find" ? "Search done" : action === "export" ? "Export downloaded" : "Erased");
    } catch (e) { fail(e); }
  }
  const dsrCard = h("section.card.mt",
    h("h2", "Privacy requests"),
    h("p.muted", "Answer a person's access, portability or deletion request across every vault. Only a keyed hash of what you search for is logged."),
    h("div.grid.g3.mt", field("Who", subject), field("Match", match), field("Reference", ref)),
    h("div.row.mt",
      h("button.btn", { onclick: () => dsr("find") }, "Find"),
      can("vault.admin") ? h("button.btn", { onclick: () => dsr("export") }, "Export (JSON)") : null,
      can("vault.admin") ? h("button.btn.danger", { onclick: () => dsr("erase") }, "Erase") : null),
    out,
    reqs.data.length ? h("div.tablewrap.mt", h("table.t",
      h("thead", h("tr", h("th", "When"), h("th", "Action"), h("th", "Records"), h("th", "By"), h("th", "Reference"))),
      h("tbody", reqs.data.slice(0, 10).map((r) => h("tr", h("td", fmtTime(r.created_at)), h("td", r.kind), h("td", fmtN(r.records)), h("td.small", r.actor), h("td.small", r.reference || "—")))))) : null);

  // retention and residency
  const rDays = h("input.input", { type: "number", min: 0, max: 3650, value: ret.receipts_days || 0, disabled: !edit });
  const aDays = h("input.input", { type: "number", min: 0, max: 3650, value: ret.audit_days || 0, disabled: !edit });
  const pin = h("input", { type: "checkbox", checked: !!ws.settings.region_pinned, disabled: !edit });
  const keepCard = h("section.card.mt",
    h("h2", "Retention and residency"),
    h("p.muted", "0 keeps records forever. Old receipts are removed from the oldest end; a checkpoint keeps the remaining chain verifiable."),
    h("div.grid.g3.mt",
      field("Keep receipts (days)", rDays, "30 to 3650, or 0"),
      field("Keep the audit log (days)", aDays, "90 to 3650, or 0"),
      field("Pin vaults to the workspace region", h("label.row", pin, h("span", ` Only ${ws.region.toUpperCase()} vaults may be created`)))),
    edit ? h("div.row.mt",
      h("button.btn.primary", { onclick: async () => {
        try { await api("PATCH", "/v1/workspace", { retention: { receipts_days: +rDays.value, audit_days: +aDays.value }, region_pinned: pin.checked }); toast("Saved"); }
        catch (e) { fail(e); }
      } }, "Save"),
      h("button.btn", { onclick: async () => {
        try { const r = await api("POST", "/v1/privacy/retention/run"); toast(`Removed ${r.removed.receipts} receipts and ${r.removed.audit} audit entries`); }
        catch (e) { fail(e); }
      } }, "Apply now"),
      h("a.btn", { href: "/v1/audit/export", download: "extratunnel-audit.csv" }, "Export audit log (CSV)")) : h("p.small.muted.mt", "Owners and admins can change these."));

  // agreements
  const signed = (k) => agr.data.find((a) => a.kind === k);
  function sign(kind) {
    const company = h("input.input", { placeholder: "Company legal name" });
    const name = h("input.input", { placeholder: "Your full name" });
    const title = h("input.input", { placeholder: "Your title" });
    const accept = h("input", { type: "checkbox" });
    const notes = h("textarea.input", { rows: 3, placeholder: "Anything we should know (optional)" });
    modal(kind === "dpa" ? "Accept the Data Processing Agreement" : "Request a Business Associate Agreement",
      h("div.stack",
        kind === "dpa" ? h("p", "Read the ", h("a", { href: "/legal/dpa.html", target: "_blank", rel: "noopener" }, `DPA, version ${agr.dpa_version}`), ". Accepting records your name, company and the time.") :
          h("p", "HIPAA covered entities and business associates need a BAA before sending PHI. We reply within two working days with one for signature. A BAA is offered on paid plans."),
        field("Company", company), field("Name", name), field("Title", title),
        kind === "dpa" ? h("label.row", accept, h("span", " I have authority to bind the company and accept the DPA")) : field("Notes", notes)),
      [{ label: "Cancel" }, { label: kind === "dpa" ? "Accept" : "Send request", kind: "primary", run: async () => {
        try {
          const r = await api("POST", `/v1/agreements/${kind}`, { company: company.value, signer_name: name.value, signer_title: title.value || undefined, accept: accept.checked, notes: notes.value || undefined });
          toast(r.next); setTimeout(() => location.reload(), 1200);
        } catch (e) { fail(e); return false; }
      } }]);
  }
  const row = (kind, label, a) => h("div.row.between.mt",
    h("div", h("strong", label), h("p.small.muted", a ? `${a.status === "signed" ? "Accepted" : "Requested"} by ${a.signer_name} for ${a.company}, ${fmtTime(a.created_at)} (version ${a.version})` : kind === "dpa" ? "Not accepted yet" : "Not requested yet")),
    edit && !a ? h("button.btn", { onclick: () => sign(kind) }, kind === "dpa" ? "Review and accept" : "Request a BAA") : a ? h("span.chip.pass", a.status === "signed" ? "Accepted" : "Requested") : null);
  const agrCard = h("section.card.mt",
    h("h2", "Agreements"),
    row("dpa", "Data Processing Agreement (GDPR Art. 28)", signed("dpa")),
    row("baa", "Business Associate Agreement (HIPAA)", signed("baa")));

  return h("div", h("h2.mt2", "Auditor tools"), dsrCard, keepCard, agrCard);
}
