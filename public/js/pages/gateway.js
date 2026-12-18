// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { infoButton } from "../tools.js";
import { h, clear, api, can, pageHead, codeBlock, fmtTime, toast, fail, confirmBox, loading, API_BASE, empty } from "../lib.js";

const PROVIDERS = [["openai", "OpenAI", "sk-…"], ["anthropic", "Anthropic", "sk-ant-…"]];

function snippets() {
  const base = API_BASE;
  return {
    "OpenAI · Python": `from openai import OpenAI

client = OpenAI(
    base_url="${base}/v1/gateway/openai",
    api_key="sk-...",                                   # your OpenAI key (or save it on this page)
    default_headers={"x-et-key": "et_live_..."},        # your ExtraTunnel key
)
reply = client.chat.completions.create(
    model="gpt-4o-mini",
    messages=[{"role": "user", "content": "Summarise: Maria Gonzalez, card 4111 1111 1111 1111"}],
)
print(reply.choices[0].message.content)  # real values are back in the answer`,
    "OpenAI · TypeScript": `import OpenAI from "openai";

const client = new OpenAI({
  baseURL: "${base}/v1/gateway/openai",
  apiKey: process.env.OPENAI_API_KEY,                  // your OpenAI key
  defaultHeaders: { "x-et-key": process.env.EXTRATUNNEL_KEY! },
});
const reply = await client.chat.completions.create({
  model: "gpt-4o-mini",
  messages: [{ role: "user", content: "Draft a reply to hannah.schmidt@contoso.example" }],
});`,
    "Anthropic · Python": `import anthropic

client = anthropic.Anthropic(
    base_url="${base}/v1/gateway/anthropic",
    api_key="sk-ant-...",                               # your Anthropic key
    default_headers={"x-et-key": "et_live_..."},
)
message = client.messages.create(
    model="claude-opus-5-5",
    max_tokens=2048,
    messages=[{"role": "user", "content": "Rewrite this discharge note for the patient: ..."}],
)`,
    "Claude Code": `# Route Claude Code through ExtraTunnel. Claude Code keeps sending your Anthropic key as x-api-key.
export ANTHROPIC_BASE_URL="${base}/v1/gateway/anthropic"
export ANTHROPIC_CUSTOM_HEADERS="x-et-key: et_live_..."
claude`,
    "curl": `curl ${base}/v1/gateway/openai/chat/completions \\
  -H "Authorization: Bearer et_live_..." \\
  -H "x-provider-key: sk-..." \\
  -H "content-type: application/json" \\
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Call Priya on +44 20 7946 0958"}]}'`,
  };
}

export default async function gateway(page) {
  clear(page, loading());
  const [keys, receipts] = await Promise.all([api("GET", "/v1/provider-keys"), api("GET", "/v1/receipts?surface=gateway&limit=10")]);
  const S = snippets();
  const tabs = Object.keys(S);
  const code = h("div");
  const tabBar = h("div.tabs", tabs.map((t, i) => h("button" + (i === 0 ? ".on" : ""), { onclick: (e) => {
    tabBar.querySelectorAll("button").forEach((b) => b.classList.remove("on")); e.target.classList.add("on"); clear(code, codeBlock(S[t]));
  } }, t)));
  clear(code, codeBlock(S[tabs[0]]));

  const saved = Object.fromEntries(keys.data.map((k) => [k.provider, k]));
  const keyRows = PROVIDERS.map(([id, name, ph]) => {
    const k = saved[id];
    const input = h("input.input", { type: "password", placeholder: ph, autocomplete: "off", "aria-label": `${name} key` });
    return h("tr",
      h("td", h("strong", name)),
      h("td", k ? h("span", "•••• ", k.last4, h("span.small.dim", `  saved ${fmtTime(k.updated_at)}`)) : h("span.dim", "Not saved")),
      h("td", can("settings.write") ? h("div.row", { style: { flexWrap: "nowrap" } }, input,
        h("button.btn.sm", { onclick: async () => {
          if (!input.value.trim()) return toast("Paste a key first.");
          try { await api("PUT", `/v1/provider-keys/${id}`, { key: input.value.trim() }); toast(`${name} key saved, encrypted`); gateway(page); } catch (e) { fail(e); }
        } }, k ? "Replace" : "Save"),
        k ? h("button.btn.sm.danger", { onclick: async () => {
          if (!(await confirmBox(`Remove the ${name} key?`, "Gateway calls without their own provider key will fail until you add one again.", "Remove"))) return;
          try { await api("DELETE", `/v1/provider-keys/${id}`); gateway(page); } catch (e) { fail(e); }
        } }, "Remove") : null) : h("span.small.dim", "Admins manage keys")));
  });

  clear(page,
    pageHead("Gateway", "Change one line, your SDK's base_url, and every prompt is sealed on the way to OpenAI or Anthropic. Answers come back with real values put back in. Streaming works.", infoButton("gateway")),
    h("div.grid.g2",
      h("section.card", h("h3", "OpenAI base URL"), h("p", "Chat Completions and Responses"), h("div.mt", codeBlock(`${API_BASE}/v1/gateway/openai`))),
      h("section.card", h("h3", "Anthropic base URL"), h("p", "Messages, including Claude Code"), h("div.mt", codeBlock(`${API_BASE}/v1/gateway/anthropic`)))),
    h("section.card.mt",
      h("h2", "Set it up"),
      h("p", "Send your ExtraTunnel key as Authorization: Bearer et_live_… or as an x-et-key header. Send the provider key as x-provider-key, as the SDK's normal key, or save it below."),
      h("div.mt", tabBar, code)),
    h("section.card.mt",
      h("h2", "Provider keys"),
      h("p", "Saved keys are encrypted with your workspace key and used when a call does not bring its own. Only the last four characters are shown."),
      h("table.t.mt", h("tbody", keyRows))),
    h("section.card.mt",
      h("h2", "Headers you can send"),
      h("table.t.mt", h("tbody",
        [["x-et-policy", "A policy id or preset (gdpr, hipaa, pci, …) for this call."],
         ["x-et-mode", "synthetic, token, mask, hash or label."],
         ["x-et-reidentify", "false to get the answer with stand-ins left in."],
         ["x-provider-key", "The OpenAI or Anthropic key for this call only. Not stored."]].map(([k, v]) => h("tr", h("td", h("code", k)), h("td", v)))))),
    h("section.card.mt",
      h("div.row.between", h("h2", "Recent gateway calls"), h("a.btn.sm", { href: "/audit?tab=receipts", "data-link": "" }, "All receipts")),
      receipts.data.length ? h("table.t.mt", h("thead", h("tr", h("th", "When"), h("th", "Model"), h("th", "Result"), h("th", "Sealed"), h("th", "Time"))),
        h("tbody", receipts.data.map((r) => h("tr", h("td", fmtTime(r.ts)), h("td", r.model || ""), h("td", h("span.chip." + (r.verdict === "blocked" ? "err" : r.verdict === "sealed" ? "blue" : "pass"), r.verdict)),
          h("td", Object.values(r.sealed || {}).reduce((a, b) => a + b, 0)), h("td", r.latency_ms ? r.latency_ms + " ms" : "")))))
        : empty("No gateway calls yet", "Point an SDK at the base URL above and your first call shows here with its receipt.")));
}
