// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, can, state, pageHead, field, select, modal, fail, toast, confirmBox, loading, fmtTime, ago, roleName } from "../lib.js";

const ROLE_HELP = [
  ["owner", "Everything, including deleting the workspace and naming other owners."],
  ["admin", "Keys, team, policies, vaults and settings."],
  ["developer", "Detect, redact, gateway and vaults. Sees masked vault values by default."],
  ["auditor", "Read-only: audit log, receipts, compliance and usage."],
];

export default async function team(page) {
  clear(page, loading());
  const r = await api("GET", "/v1/members");
  const manage = can("team.manage");
  const invite = () => {
    const email = h("input.input", { type: "email", placeholder: "colleague@example.com" });
    const role = select(ROLE_HELP.filter(([x]) => x !== "owner").map(([x]) => [x, roleName[x]]), "developer");
    modal("Invite someone", [field("Work email", email), field("Role", role)], [{ label: "Cancel" }, { label: "Send invite", kind: "primary", run: async () => {
      try {
        const x = await api("POST", "/v1/members/invite", { email: email.value, role: role.value });
        if (x.sent) toast(`Invite sent to ${x.email}`);
        else if (x.dev_link) setTimeout(() => modal("Invite link (local development)", [h("p.muted", "Email is not set up here, so share this link yourself."), h("a", { href: x.dev_link }, x.dev_link)], [{ label: "Done", kind: "primary" }]), 0);
        else toast(x.note || "Invite saved");
        team(page);
      } catch (e) { fail(e); return false; }
    } }]);
  };
  const roleSel = (m) => {
    const s = select(ROLE_HELP.map(([x]) => [x, roleName[x]]), m.role, { "aria-label": `Role for ${m.email}` });
    s.addEventListener("change", async () => {
      try { await api("PATCH", `/v1/members/${m.id}`, { role: s.value }); toast("Role updated"); } catch (e) { s.value = m.role; fail(e); }
    });
    return s;
  };
  clear(page,
    pageHead("Team", "Everyone signs in with a link sent to their work email. SSO and SCIM are planned.", manage ? h("button.btn.primary", { onclick: invite }, "Invite") : null),
    h("section.card", h("table.t",
      h("thead", h("tr", h("th", "Person"), h("th", "Role"), h("th", "Joined"), h("th", "Last sign-in"), h("th", ""))),
      h("tbody", r.data.map((m) => {
        const me = m.id === state.me.id;
        return h("tr", h("td", h("strong", m.email), me ? h("span.chip", { style: { marginLeft: "8px" } }, "you") : null),
          h("td", manage && !me ? roleSel(m) : roleName[m.role]),
          h("td.nowrap", fmtTime(m.created_at)), h("td.nowrap", ago(m.last_login_at)),
          h("td", manage && !me ? h("button.btn.sm.danger", { onclick: async () => {
            if (!(await confirmBox(`Remove ${m.email}?`, "They lose access to this workspace at once. Their API keys keep working until you revoke them.", "Remove"))) return;
            try { await api("DELETE", `/v1/members/${m.id}`); team(page); } catch (e) { fail(e); }
          } }, "Remove") : null));
      })))),
    r.invites.length ? h("section.card.mt", h("h2", "Pending invites"), h("table.t.mt", h("tbody", r.invites.map((i) => h("tr",
      h("td", i.email), h("td", roleName[i.role]), h("td.small.muted", `expires ${fmtTime(i.expires_at)}`),
      h("td", h("button.btn.sm", { onclick: async () => { try { await api("DELETE", `/v1/invites/${i.id}`); team(page); } catch (e) { fail(e); } } }, "Cancel"))))))) : null,
    h("section.card.mt", h("h2", "Roles"), h("table.t.mt", h("tbody", ROLE_HELP.map(([x, t]) => h("tr", h("td", h("strong", roleName[x])), h("td.muted", t)))))));
}
