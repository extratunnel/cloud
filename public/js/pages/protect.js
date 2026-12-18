// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, state, can, pageHead, loading, fmtN, ago, toast, fail, confirmBox } from "../lib.js";
import { TOOLS, logo, flag, connectModal, infoButton } from "../tools.js";

export default async function protect(page) {
  clear(page, loading());
  const pr = await api("GET", "/v1/protection");
  const edit = can("settings.write");
  const seen = Object.fromEntries(pr.clients.map((c) => [c.client, c]));

  const sw = h("button.bigswitch" + (pr.on ? ".on" : ""), { role: "switch", "aria-checked": String(pr.on), "aria-label": "Protection", disabled: !edit, onclick: async () => {
    if (pr.on && !(await confirmBox("Turn protection off?", "AI calls through ExtraTunnel will go to the model unchanged, with real values. Each one is still logged with a receipt that says protection was off.", "Turn off"))) return;
    try { await api("PUT", "/v1/protection", { on: !pr.on }); toast(pr.on ? "Protection is off" : "Protection is on"); protect(page); } catch (e) { fail(e); }
  } }, h("span.knob"));

  const hero = h("section.switch-hero" + (pr.on ? ".on" : ".off"),
    h("div.sh-text",
      h("span.sh-k", pr.on ? "Protected" : "Not protected"),
      h("h1", pr.on ? "Protection is on" : "Protection is off"),
      h("p", pr.on
        ? `Every AI call from ${state.me.workspace.name} is sealed before it leaves: names, cards, health data and secrets become stand-ins, and real values come back in the answer.`
        : "AI calls through ExtraTunnel are passing through unchanged. Turn the switch on to seal private data again."),
      h("p.sh-note", "No VPN, no certificates, nothing to install on servers. ", pr.changed_at ? `Last changed ${ago(pr.changed_at)} by ${pr.changed_by}.` : "")),
    h("div.sh-switch", sw, h("span.small", edit ? (pr.on ? "On for everyone" : "Off for everyone") : "Admins can change this")),
    h("div.sh-stats",
      [["AI calls, last 24 h", pr.last_24h.calls], ["Sealed", pr.last_24h.sealed], ["Blocked by policy", pr.last_24h.blocked], ["Sent unprotected", pr.last_24h.unprotected]]
        .map(([l, v]) => h("div", h("b", fmtN(v)), h("span", l)))));

  const chosen = new Set(pr.packs);
  const save = async () => { try { await api("PUT", "/v1/protection", { packs: [...chosen] }); toast("Law packs saved"); protect(page); } catch (e) { fail(e); } };
  const laws = h("section.card.mt",
    h("div.row.between", h("div", h("h2", "Which laws?"), h("p.muted", chosen.size ? `Your default policy is "${pr.policy?.name}". The strictest rule of every pack you pick applies.` : "Pick the laws your customers live under. With none picked, the default seals every kind of private data.")),
      h("a.btn.sm.ghost", { href: "/policies", "data-link": "" }, "Fine-tune in Policies")),
    pr.conflicts.length ? h("div.banner.orange.mt", pr.conflicts.join(" ")) : null,
    h("div.laws.mt", pr.available.map((p) => h("button.law" + (chosen.has(p.id) ? ".on" : ""), { disabled: !edit, title: p.summary, "aria-pressed": String(chosen.has(p.id)), onclick: () => { chosen.has(p.id) ? chosen.delete(p.id) : chosen.add(p.id); save(); } },
      flag(p.flag), h("span", h("b", p.name), h("small", p.region)), h("i.tick", chosen.has(p.id) ? "✓" : "")))));

  const tiles = TOOLS.map((t) => {
    const hit = t.clients.map((c) => seen[c]).filter(Boolean).sort((a, b) => b.last_seen - a.last_seen)[0];
    const calls = t.clients.reduce((a, c) => a + (seen[c]?.calls || 0), 0);
    return h("button.tool" + (hit ? ".live" : ""), { onclick: () => connectModal(t) },
      h("span.tl", logo(t.logo, 26)),
      h("span.tn", h("b", t.name), h("small", t.kind)),
      hit ? h("span.ts.ok", h("i"), `${fmtN(calls)} calls · ${ago(hit.last_seen)}`) : t.planned ? h("span.ts.pl", "Via the app") : h("span.ts", "Connect →"));
  });
  const tools = h("section.card.mt",
    h("div.row.between", h("div", h("h2", "Your AI tools"), h("p.muted", "Click a tool to connect it in under a minute. Tiles turn green on the first protected call.")), infoButton("switch")),
    h("div.tools.mt", tiles));

  clear(page, hero, laws, tools);
}
