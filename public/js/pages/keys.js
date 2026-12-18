// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { infoButton } from "../tools.js";
import { h, clear, api, can, pageHead, field, select, modal, secretBox, fail, confirmBox, loading, fmtTime, ago, empty, roleName, codeBlock, API_BASE } from "../lib.js";

export default async function keys(page) {
  if (!can("keys.manage")) {
    return clear(page, pageHead("API keys"), h("section.card", h("div.empty", h("h3", "Owners and admins manage keys"), h("p", "Ask an owner or admin of this workspace for a key."))));
  }
  clear(page, loading());
  const r = await api("GET", "/v1/keys");
  const create = () => {
    const name = h("input.input", { placeholder: "backend-prod" });
    const role = select([["developer", "Developer: detect, redact, gateway, vault read and write"], ["admin", "Admin: everything except deleting the workspace"], ["auditor", "Auditor: read-only, audit log and compliance"]], "developer");
    modal("New API key", [field("Name", name, "So you can tell keys apart in the audit log."), field("Role", role)],
      [{ label: "Cancel" }, { label: "Create key", kind: "primary", run: async () => {
        try {
          const k = await api("POST", "/v1/keys", { name: name.value || "API key", role: role.value });
          setTimeout(() => modal("Copy your key now", [h("p.muted", "This is the only time the full key is shown. We store a hash of it, so it cannot be shown again."), secretBox(k.key),
            codeBlock(`curl ${API_BASE}/v1/detect \\\n  -H "Authorization: Bearer ${k.key.slice(0, 12)}..." \\\n  -H "content-type: application/json" \\\n  -d '{"text":"Email priya.raman@acme.example"}'`)],
            [{ label: "I copied it", kind: "primary", run: () => keys(page) }]), 0);
        } catch (e) { fail(e); return false; }
      } }]);
  };
  const active = r.data.filter((k) => !k.revoked_at);
  const revoked = r.data.filter((k) => k.revoked_at);
  clear(page,
    pageHead("API keys", "Keys start with et_live_. Send them as Authorization: Bearer et_live_… (or an x-et-key header). Revoking a key stops it at once.", infoButton("keys"), h("button.btn.primary", { onclick: create }, "New key")),
    h("section.card", active.length ? h("table.t",
      h("thead", h("tr", h("th", "Name"), h("th", "Key"), h("th", "Role"), h("th", "Created"), h("th", "Last used"), h("th", ""))),
      h("tbody", active.map((k) => h("tr", h("td", h("strong", k.name), h("div.small.dim", k.created_by || "")), h("td", h("code", k.prefix + "…")), h("td", roleName[k.role] || k.role),
        h("td.nowrap", fmtTime(k.created_at)), h("td.nowrap", ago(k.last_used_at)),
        h("td", h("button.btn.sm.danger", { onclick: async () => {
          if (!(await confirmBox(`Revoke ${k.name}?`, "Anything using this key gets a 401 from the next request on. This cannot be undone.", "Revoke key"))) return;
          try { await api("DELETE", `/v1/keys/${k.id}`); keys(page); } catch (e) { fail(e); }
        } }, "Revoke"))))))
      : empty("No keys yet", "Create a key to call the API, the gateway or the MCP server from your code.", h("button.btn.primary", { onclick: create }, "Create your first key"))),
    revoked.length ? h("details.card.flat.mt", h("summary", { style: { cursor: "pointer" } }, `Revoked keys (${revoked.length})`),
      h("table.t.mt", h("tbody", revoked.map((k) => h("tr", h("td", k.name), h("td", h("code", k.prefix + "…")), h("td.small.muted", `revoked ${fmtTime(k.revoked_at)}`)))))) : null);
}
