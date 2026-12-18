// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, pageHead, loading, fmtN, fmtLimit, usageBar } from "../lib.js";

export default async function usage(page) {
  clear(page, loading());
  const u = await api("GET", "/v1/usage");
  const L = u.plan.limits;
  const rows = [
    ["API calls", (u.usage.api_calls || 0), L.api_calls, "Detect, redact, re-identify, files, vault calls"],
    ["Gateway calls", (u.usage.gateway_calls || 0), L.gateway_calls, "Calls to OpenAI or Anthropic through ExtraTunnel"],
    ["Vaults", u.current.vaults, L.vaults, ""],
    ["Vault records", u.current.vault_records, L.vault_records, ""],
    ["Members and invites", u.current.members, L.members, ""],
    ["Active API keys", u.current.api_keys, L.api_keys, ""],
  ];
  clear(page,
    pageHead("Usage & plan", `You are on ${u.plan.name}. Usage for ${u.month}, in UTC.`),
    h("section.card",
      h("div.stack", rows.map(([label, used, limit, note]) => h("div",
        h("div.row.between", h("span", h("strong", label), note ? h("span.small.dim", "  " + note) : null), h("span.muted", `${fmtN(used)} of ${fmtLimit(limit)}`)),
        h("div.mt1", usageBar(used, limit))))),
      h("p.small.muted.mt", u.plan.enforced
        ? "The free sandbox stops at these limits (you get a 402 with a plain message). Values sealed this month: " + fmtN(u.usage.values_sealed || 0) + "."
        : `Paid plans are not stopped at the included volume. Above it: ${u.overage}. Values sealed this month: ${fmtN(u.usage.values_sealed || 0)}.`)),
    h("h2.mt2", "Plans"),
    h("div.grid.g4.mt", u.plans.map((p) => h("div.card" + (p.id === u.plan.id ? "" : ".flat"), { style: p.id === u.plan.id ? { borderColor: "var(--orange)" } : {} },
      h("div.row.between", h("h3", p.name), p.id === u.plan.id ? h("span.chip.orange", "current") : null),
      h("div.stat.mt1", h("span.value", { style: { fontSize: "22px" } }, p.price)),
      h("ul.small.muted", { style: { paddingLeft: "18px", margin: "10px 0 0" } }, p.features.map((f) => h("li", f)))))),
    h("div.banner.mt", h("div", `Overage: ${u.overage}. `, u.billing)));
}
