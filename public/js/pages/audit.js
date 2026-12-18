// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, pageHead, select, field, loading, fmtTime, fail, empty } from "../lib.js";

function auditTab(box) {
  const action = h("select.input", { "aria-label": "Action" });
  const actor = h("input.input", { placeholder: "Key name or email", "aria-label": "Actor" });
  const status = select([["", "Any result"], ["ok", "Succeeded"], ["error", "Failed"]], "", { "aria-label": "Result" });
  const from = h("input.input", { type: "date", "aria-label": "From" });
  const to = h("input.input", { type: "date", "aria-label": "To" });
  const table = h("div.mt");
  const params = () => {
    const q = new URLSearchParams();
    if (action.value) q.set("action", action.value);
    if (actor.value.trim()) q.set("actor", actor.value.trim());
    if (status.value) q.set("status", status.value);
    if (from.value) q.set("from", from.value);
    if (to.value) q.set("to", to.value);
    return q;
  };
  const exportLink = h("a.btn.sm", { href: "/v1/audit/export" }, "Export CSV");
  async function load() {
    const q = params();
    exportLink.href = "/v1/audit/export?" + q;
    clear(table, loading());
    try {
      const r = await api("GET", "/v1/audit?limit=200&" + q);
      if (!action.options.length) {
        action.append(h("option", { value: "" }, "All actions"), ...r.actions.map((a) => h("option", { value: a.action }, `${a.action} (${a.n})`)));
      }
      clear(table, r.data.length ? h("div.tablewrap", h("table.t",
        h("thead", h("tr", h("th", "When"), h("th", "Who"), h("th", "Action"), h("th", "Target"), h("th", "Result"), h("th", "Details"))),
        h("tbody", r.data.map((e) => h("tr",
          h("td.nowrap", fmtTime(e.ts)), h("td", e.actor_label, h("div.small.dim", e.actor_type === "key" ? "API key" : "person")),
          h("td", h("code", e.action)), h("td.small", e.target || ""),
          h("td", h("span.chip." + (e.status < 400 ? "pass" : "err"), String(e.status))),
          h("td.small.muted", e.meta ? Object.entries(e.meta).map(([k, v]) => `${k}: ${typeof v === "object" ? JSON.stringify(v) : v}`).join(" · ") : ""))))))
        : empty("No events match", "Try a wider date range or clear the filters."));
    } catch (e) { fail(e); }
  }
  [action, status, from, to].forEach((x) => x.addEventListener("change", load));
  actor.addEventListener("keydown", (e) => { if (e.key === "Enter") load(); });
  clear(box,
    h("div.grid", { style: { gridTemplateColumns: "1.3fr 1.2fr 1fr 1fr 1fr auto", alignItems: "end" } },
      field("Action", action), field("Who", actor), field("Result", status), field("From", from), field("To", to), exportLink),
    table);
  load();
}

async function receiptsTab(box) {
  clear(box, loading());
  const [r, pk] = await Promise.all([api("GET", "/v1/receipts?limit=50"), api("GET", "/v1/receipts/public-key")]);
  const verify = async (id, cell) => {
    try {
      const v = await api("GET", `/v1/receipts/${id}/verify`);
      clear(cell, h("span.chip." + (v.valid ? "pass" : "err"), v.valid ? "Verified" : "Failed"),
        v.valid ? null : h("div.small.muted", Object.entries(v.checks).filter(([, ok]) => !ok).map(([k]) => k.replace(/_/g, " ")).join(", ")));
    } catch (e) { fail(e); }
  };
  clear(box,
    h("p.muted", "Every protected call writes a receipt: what kinds of data were found and sealed, without the values themselves. Receipts are signed with Ed25519 and chained, so a changed, removed or reordered receipt shows up when you verify."),
    h("p.small.muted.mt1", `Signing key ${pk.key_id} · public key `, h("code", pk.public_key)),
    r.data.length ? h("div.tablewrap.mt", h("table.t",
      h("thead", h("tr", h("th", "#"), h("th", "When"), h("th", "Surface"), h("th", "Result"), h("th", "Sealed"), h("th", "Receipt"), h("th", "Check"))),
      h("tbody", r.data.map((x) => {
        const cell = h("td");
        cell.append(h("button.btn.sm", { onclick: () => verify(x.id, cell) }, "Verify"));
        return h("tr", h("td", x.n), h("td.nowrap", fmtTime(x.ts)), h("td", x.surface, x.model ? h("div.small.dim", x.model) : null),
          h("td", h("span.chip." + (x.verdict === "blocked" || x.verdict === "error" ? "err" : x.verdict === "sealed" ? "blue" : "pass"), x.verdict)),
          h("td", Object.entries(x.sealed || {}).map(([t, n]) => `${t} ${n}`).join(", ") || h("span.dim", "none")),
          h("td.small", h("code", x.id)), cell);
      }))))
      : empty("No receipts yet", "Receipts appear when you redact text, redact a file or call a model through the gateway."));
}

export default async function audit(page, { query }) {
  const tabs = [["events", "Audit log"], ["receipts", "Receipts"]];
  let tab = query.get("tab") === "receipts" ? "receipts" : "events";
  const box = h("div");
  const bar = h("div.tabs", tabs.map(([id, label]) => h("button" + (id === tab ? ".on" : ""), { onclick: (e) => {
    bar.querySelectorAll("button").forEach((b) => b.classList.remove("on")); e.target.classList.add("on");
    tab = id; history.replaceState({}, "", id === "receipts" ? "/audit?tab=receipts" : "/audit");
    id === "events" ? auditTab(box) : receiptsTab(box);
  } }, label)));
  clear(page, pageHead("Audit log", "Who did what, when, from which key. The log records actions, not the private values."), h("section.card", bar, box));
  tab === "events" ? auditTab(box) : receiptsTab(box);
}
