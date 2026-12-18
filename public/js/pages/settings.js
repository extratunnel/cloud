// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, can, state, pageHead, field, select, toast, fail, loading, codeBlock, API_BASE } from "../lib.js";
import { setTheme } from "../app.js";
import { infoButton } from "../tools.js";

const REGIONS = [["us", "United States"], ["eu", "European Union"], ["uk", "United Kingdom"], ["in", "India"], ["sg", "Singapore"], ["au", "Australia"], ["jp", "Japan"], ["ca", "Canada"], ["br", "Brazil"], ["ae", "United Arab Emirates"]];

export default async function settings(page) {
  clear(page, loading());
  const me = await api("GET", "/v1/me");
  state.me = me;
  const ws = me.workspace;
  const edit = can("settings.write");
  const name = h("input.input", { value: ws.name, disabled: !edit });
  const region = select(REGIONS, ws.region, { disabled: !edit });
  const ttl = h("input.input", { type: "number", min: 1, value: ws.settings.session_ttl_hours || 24, disabled: !edit });
  const origins = h("textarea.input", { rows: 3, placeholder: "https://app.yourcompany.com", disabled: !edit, style: { minHeight: "80px" } }, (ws.settings.allowed_origins || []).join("\n"));
  const theme = select([["light", "Light"], ["dark", "Dark"]], document.documentElement.getAttribute("data-theme") === "dark" ? "dark" : "light");
  theme.addEventListener("change", () => setTheme(theme.value));
  const mcp = JSON.stringify({ mcpServers: { extratunnel: { url: `${API_BASE}/mcp`, headers: { Authorization: "Bearer et_live_..." } } } }, null, 2);
  clear(page,
    pageHead("Settings"),
    h("section.card",
      h("h2", "Workspace"),
      h("div.grid.g2.mt",
        field("Name", name),
        field("Default region", region, "Used for new vaults and redaction sessions. Existing vaults do not move."),
        field("Redaction session length (hours)", ttl, "How long real values are kept so answers can be re-identified. Shorter is safer."),
        field("Allowed browser origins", origins, "One https origin per line. Lets your own web app call the API from the browser.")),
      edit ? h("div.row.mt", h("button.btn.primary", { onclick: async () => {
        try {
          await api("PATCH", "/v1/workspace", { name: name.value, region: region.value, session_ttl_hours: +ttl.value,
            allowed_origins: origins.value.split(/\s+/).filter(Boolean) });
          toast("Saved"); settings(page);
        } catch (e) { fail(e); }
      } }, "Save")) : h("p.small.muted.mt", "Owners and admins can change these.")),
    h("section.card.mt",
      h("h2", "Appearance"), h("div.mt", { style: { maxWidth: "240px" } }, field("Theme", theme))),
    h("section.card.mt",
      h("div.row.between", h("h2", "MCP server"), infoButton("mcp")),
      h("p", "Give Claude Desktop, Cursor or any MCP client four tools: detect, redact, reidentify and vault_lookup."),
      h("div.mt", codeBlock(mcp))),
    h("section.card.mt",
      h("h2", "About this workspace"),
      h("dl.kv.mt",
        h("dt", "Workspace id"), h("dd", h("code", ws.id)),
        h("dt", "Plan"), h("dd", ws.plan),
        h("dt", "Your role"), h("dd", me.role),
        h("dt", "Sign-in email"), h("dd", me.email_enabled ? "Switched on" : "Not switched on yet (links are shown only in local development)"),
        h("dt", "Control plane"), h("dd", "Accounts, keys, policies, receipts and the audit log live in one database. They hold no raw private values."),
        h("dt", "Single sign-on"), h("dd", "SAML/OIDC SSO and SCIM are planned."))));
}
