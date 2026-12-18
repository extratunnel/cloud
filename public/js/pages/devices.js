// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, can, pageHead, loading, fmtTime, modal, secretBox, fail } from "../lib.js";

export default async function devices(page) {
  clear(page, loading());
  const d = await api("GET", "/v1/devices");
  const statusChip = (s) => h("span.chip." + (s === "pilot" ? "blue" : "planned"), s === "pilot" ? "In pilot" : "Prototype");
  clear(page,
    pageHead("Devices", "ExtraTunnel also runs on laptops, phones and a small hardware key. This page will list them once they connect to your workspace."),
    h("div.banner.blue", d.note),
    h("section.card.mt", h("h2", "Connected devices"),
      h("div.empty", h("h3", "No devices connected"), h("p", "Device enrolment is planned. Nothing here is simulated."))),
    h("div.grid.g3.mt", d.products.map((p) => h("div.card.stack", { style: { gap: "8px" } },
      h("div.row.between", h("h3", p.name), statusChip(p.status)), h("p.small.muted", p.note)))),
    h("section.card.mt",
      h("h2", "Enrolment token"),
      h("p", "Create a token now so it is ready when device enrolment ships. It is shown once and stored hashed. Creating a new one replaces the old one."),
      h("p.small.muted.mt1", d.enrollment.token_created_at ? `Current token created ${fmtTime(d.enrollment.token_created_at)}.` : "No token yet."),
      can("devices.manage") ? h("button.btn.mt", { onclick: async () => {
        try {
          const t = await api("POST", "/v1/devices/enrollment-token");
          modal("Enrolment token", [h("p.muted", t.note), secretBox(t.token)], [{ label: "Done", kind: "primary", run: () => devices(page) }]);
        } catch (e) { fail(e); }
      } }, d.enrollment.token_created_at ? "Replace token" : "Create token") : null));
}
