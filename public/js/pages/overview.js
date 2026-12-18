// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, state, can, pageHead, fmtN, fmtLimit, usageBar, entityTypes, typeLabel, loading, empty, fail } from "../lib.js";

function chart(days, rows) {
  const byDay = Object.fromEntries(rows.map((r) => [r.day, r]));
  const list = [];
  for (let i = days - 1; i >= 0; i--) {
    const d = new Date(Date.now() - i * 86400000).toISOString().slice(0, 10);
    list.push({ day: d, n: byDay[d]?.receipts || 0, sealed: byDay[d]?.sealed_calls || 0 });
  }
  const W = 720, H = 150, pad = 22, bw = (W - pad) / list.length;
  const max = Math.max(1, ...list.map((x) => x.n));
  const svg = h("svg.chart", { viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: "none", role: "img", "aria-label": "Protected calls per day" });
  list.forEach((x, i) => {
    const bh = (x.n / max) * (H - 30), sh = (x.sealed / max) * (H - 30);
    const g = h("g", h("title", `${x.day}: ${x.n} calls, ${x.sealed} with values sealed`));
    if (x.n) g.append(h("rect.b1", { x: pad + i * bw + 2, y: H - 18 - bh, width: Math.max(2, bw - 4), height: bh, rx: 2, opacity: 0.35 }));
    if (x.sealed) g.append(h("rect.b1", { x: pad + i * bw + 2, y: H - 18 - sh, width: Math.max(2, bw - 4), height: sh, rx: 2 }));
    svg.append(g);
  });
  svg.append(h("line.axis", { x1: pad, x2: W, y1: H - 18, y2: H - 18 }));
  svg.append(h("text", { x: pad, y: H - 4 }, list[0].day.slice(5)), h("text", { x: W - 30, y: H - 4 }, "today"), h("text", { x: 0, y: 12 }, String(max)));
  return svg;
}

function checklist(ob, refresh) {
  const steps = [
    ["create_key", "Create an API key", "Keys let your code call ExtraTunnel. Shown once, stored hashed.", "/keys", "Create key"],
    ["try_playground", "Try the playground", "Paste something private and see what would leave.", "/playground", "Open playground"],
    ["point_base_url", "Point your base_url here", "One line change in the OpenAI or Anthropic SDK.", "/gateway", "See how"],
    ["invite_team", "Invite your team", "Owners, admins, developers and auditors.", "/team", "Invite"],
  ];
  const done = steps.filter((s) => ob[s[0]]).length;
  if (ob.dismissed || done === steps.length) return null;
  return h("section.card.mt", { "aria-label": "Getting started" },
    h("div.row.between", h("div", h("h2", "Getting started"), h("p.muted", `${done} of ${steps.length} done`)),
      can("settings.write") ? h("button.btn.sm.ghost", { onclick: async () => { try { await api("PATCH", "/v1/workspace", { onboarding: { dismissed: true } }); refresh(); } catch (e) { fail(e); } } }, "Hide") : null),
    h("div.checklist.mt", steps.map(([k, t, p, href, cta]) => h("div.step" + (ob[k] ? ".done" : ""),
      h("span.tick", ob[k] ? "✓" : ""), h("h3", t), h("p", p),
      ob[k] ? h("span.small.dim", "Done") : h("a.btn.sm", { href, "data-link": "" }, cta)))));
}

export default async function overview(page) {
  clear(page, loading());
  const [s, types] = await Promise.all([api("GET", "/v1/stats?days=30"), entityTypes()]);
  const sealed = s.sealed_by_type.reduce((a, r) => a + r.n, 0);
  const receipts = s.receipts_by_day.reduce((a, r) => a + r.receipts, 0);
  const blocked = s.receipts_by_day.reduce((a, r) => a + (r.blocked || 0), 0);
  const limit = s.plan.limits.api_calls;
  const used = (s.usage.api_calls || 0) + (s.usage.gateway_calls || 0);
  const maxType = Math.max(1, ...s.sealed_by_type.map((r) => r.n));
  const refresh = () => overview(page);
  clear(page,
    pageHead("Overview", `The last 30 days in ${state.me.workspace.name}.`),
    checklist(s.onboarding, refresh),
    h("div.grid.g4.mt",
      h("div.card.stat", h("span.label", "Protected calls"), h("span.value", fmtN(receipts)), h("span.sub", "Each one has a signed receipt")),
      h("div.card.stat", h("span.label", "Values sealed"), h("span.value", fmtN(sealed)), h("span.sub", "Replaced before leaving")),
      h("div.card.stat", h("span.label", "Blocked by policy"), h("span.value", fmtN(blocked)), h("span.sub", "Stopped before any model saw them")),
      h("div.card.stat", h("span.label", "Calls this month"), h("span.value", fmtN(used)), h("span.sub", `of ${fmtLimit(limit)} on ${s.plan.name}`), usageBar(used, limit))),
    h("section.card.mt",
      h("div.row.between", h("h2", "Calls per day"), h("div.legend", h("span", h("i.b"), "with values sealed"), h("span", h("i.b", { style: { opacity: 0.35 } }), "all protected calls"))),
      receipts ? chart(30, s.receipts_by_day) : empty("No calls yet", "Send something through the playground, the API or the gateway and it shows up here.", h("a.btn", { href: "/playground", "data-link": "" }, "Open playground"))),
    h("div.grid.g2.mt",
      h("section.card",
        h("h2", "What was sealed"),
        s.sealed_by_type.length ? h("div.stack.mt", s.sealed_by_type.slice(0, 8).map((r) => h("div",
          h("div.row.between.small", h("span", typeLabel(types, r.type)), h("span.muted", fmtN(r.n))),
          h("div.bar.mt1", h("i", { style: { width: (r.n / maxType) * 100 + "%" } })))))
          : h("p.muted.mt", "Nothing sealed yet.")),
      h("section.card",
        h("h2", "Models through the gateway"),
        s.models.length ? h("table.t.mt", h("thead", h("tr", h("th", "Model"), h("th", "Provider"), h("th", "Calls"), h("th", "Avg time"))),
          h("tbody", s.models.map((m) => h("tr", h("td", m.model || "unknown"), h("td", m.provider), h("td", fmtN(m.calls)), h("td", m.avg_ms ? m.avg_ms + " ms" : "")))))
          : h("div.stack.mt", h("p.muted", "No gateway calls yet. Change one line, your SDK's base_url, and every call is sealed on the way out."), h("div", h("a.btn.sm", { href: "/gateway", "data-link": "" }, "Set up the gateway"))))));
}
