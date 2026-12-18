// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// The AI tools a team connects, how each one connects, and the help panels ("i") with annotated screenshots.
import { h, clear, api, state, can, modal, codeBlock, secretBox, toast, fail, API_BASE, icon } from "./lib.js";

const KEY = "et_live_…";
export const TOOLS = [
  { id: "claude_code", name: "Claude Code", logo: "claude", clients: ["claude_code"], kind: "Coding agent", how: "env",
    steps: ["Paste these two lines into your terminal, or into your shell profile so every session uses them.", "Run claude as usual. Your Anthropic key is used from the console, so nothing else changes."],
    snippet: (k) => `export ANTHROPIC_BASE_URL="${API_BASE}/v1/gateway/anthropic"\nexport ANTHROPIC_AUTH_TOKEN="${k}"\nclaude` },
  { id: "cursor", name: "Cursor", logo: "cursor", clients: ["cursor"], kind: "Code editor", how: "settings",
    steps: ["Open Cursor Settings → Models → API Keys.", "Turn on OpenAI API Key and paste your ExtraTunnel key.", "Turn on Override OpenAI Base URL and paste the address below. Click Verify."],
    snippet: (k) => `OpenAI API Key:          ${k}\nOverride OpenAI Base URL: ${API_BASE}/v1/gateway/openai` },
  { id: "codex", name: "Codex CLI", logo: "openai", clients: ["codex"], kind: "Coding agent", how: "config",
    steps: ["Add this provider to ~/.codex/config.toml.", "Export your ExtraTunnel key, then run codex."],
    snippet: (k) => `# ~/.codex/config.toml\nmodel_provider = "extratunnel"\n\n[model_providers.extratunnel]\nname = "ExtraTunnel"\nbase_url = "${API_BASE}/v1/gateway/openai"\nenv_key = "EXTRATUNNEL_KEY"\nwire_api = "responses"\n\n# then in your shell\nexport EXTRATUNNEL_KEY="${k}"\ncodex` },
  { id: "openai_sdk", name: "OpenAI SDK", logo: "openai", clients: ["openai_python", "openai_node"], kind: "Your apps", how: "code",
    steps: ["Change base_url and api_key where you create the client.", "Every call, streaming included, is sealed on the way out and restored on the way back."],
    snippet: (k) => `from openai import OpenAI\n\nclient = OpenAI(\n    base_url="${API_BASE}/v1/gateway/openai",\n    api_key="${k}",\n)` },
  { id: "anthropic_sdk", name: "Anthropic SDK", logo: "anthropic", clients: ["anthropic_python", "anthropic_node"], kind: "Your apps", how: "code",
    steps: ["Change base_url and api_key where you create the client.", "Tool use and streaming work unchanged."],
    snippet: (k) => `import anthropic\n\nclient = anthropic.Anthropic(\n    base_url="${API_BASE}/v1/gateway/anthropic",\n    api_key="${k}",\n)` },
  { id: "langchain", name: "LangChain", logo: "langchain", clients: ["langchain"], kind: "Agent framework", how: "code",
    steps: ["Point the chat model at ExtraTunnel.", "Chains, agents and tools keep working; prompts are sealed before the model."],
    snippet: (k) => `from langchain_openai import ChatOpenAI\n\nllm = ChatOpenAI(\n    model="gpt-4o-mini",\n    base_url="${API_BASE}/v1/gateway/openai",\n    api_key="${k}",\n)` },
  { id: "mcp", name: "MCP clients", logo: "modelcontextprotocol", clients: ["mcp_client", "claude_desktop", "vscode", "windsurf"], kind: "Claude Desktop, Cursor, VS Code", how: "mcp",
    steps: ["Add ExtraTunnel as an MCP server in your client's MCP settings.", "Your agent gets four tools: detect, redact, reidentify and vault_lookup."],
    snippet: (k) => JSON.stringify({ mcpServers: { extratunnel: { url: `${API_BASE}/mcp`, headers: { Authorization: `Bearer ${k}` } } } }, null, 2) },
  { id: "curl", name: "Any HTTP client", logo: "terminal", clients: ["curl", "other", "browser", "litellm", "aider"], kind: "curl, LiteLLM, Aider…", how: "code",
    steps: ["Anything that speaks the OpenAI or Anthropic API works: change the address and the key."],
    snippet: (k) => `curl ${API_BASE}/v1/gateway/openai/chat/completions \\\n  -H "Authorization: Bearer ${k}" \\\n  -H "content-type: application/json" \\\n  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Call Priya on +44 20 7946 0958"}]}'` },
  { id: "copilot", name: "GitHub Copilot", logo: "githubcopilot", clients: [], kind: "Through the ExtraTunnel app", how: "app", planned: true,
    steps: ["Copilot does not let you change its address, so it is covered by the ExtraTunnel desktop app on each laptop.", "Console sign-in for the desktop app is planned; today the app is set up on the laptop itself."],
    snippet: () => "Download: https://extratunnel.ai/download" },
  { id: "chatgpt", name: "ChatGPT and Gemini in the browser", logo: "chatgpt", clients: [], kind: "Through the browser extension", how: "app", planned: true,
    steps: ["The ExtraTunnel browser extension seals what people paste into ChatGPT, Claude and Gemini on the web.", "Managed roll-out from this console is planned."],
    snippet: () => "Download: https://extratunnel.ai/download" },
];

export const logo = (name, size = 22) => h("img.logo", { src: `/logos/${name}.svg`, alt: "", width: size, height: size, onerror: (e) => { e.target.style.visibility = "hidden"; } });
export const flag = (code) => code === "pci"
  ? h("span.flag.tile", { "aria-hidden": "true" }, h("svg", { viewBox: "0 0 24 24" }, h("rect", { width: 24, height: 24, rx: 6, fill: "#0f6468" }), h("rect", { x: 5, y: 7.5, width: 14, height: 9.5, rx: 1.6, fill: "none", stroke: "#fff", "stroke-width": 1.6 }), h("path", { d: "M5 11h14", stroke: "#fff", "stroke-width": 1.6 })))
  : h("img.flag", { src: `/flags/${code}.svg`, alt: "", width: 22, height: 22 });

/** Make a key on the spot for a person who just wants to connect a tool. */
async function quickKey(tool) {
  const r = await api("POST", "/v1/keys", { name: tool.name, role: "developer" });
  return r.key;
}

export function connectModal(tool) {
  let key = null;
  const codeWrap = h("div", codeBlock(tool.snippet(KEY)));
  const keyArea = h("div");
  const canKeys = can("keys.manage");
  if (tool.how !== "app") {
    clear(keyArea, canKeys
      ? h("div.row", h("button.btn.primary.sm", { onclick: async (e) => {
          e.target.disabled = true;
          try { key = await quickKey(tool); clear(keyArea, h("p.small.muted", "Your key, shown once. It is already filled in below."), secretBox(key)); clear(codeWrap, codeBlock(tool.snippet(key))); }
          catch (err) { fail(err); e.target.disabled = false; }
        } }, "Make a key for me"), h("span.small.muted", "or use one from API keys"))
      : h("p.small.muted", "Ask an admin for a key, or use one you already have."));
  }
  modal(`Connect ${tool.name}`, [
    h("div.row", logo(tool.logo, 34), h("div", h("strong", tool.name), h("div.small.muted", tool.kind)), tool.planned ? h("span.chip.planned", "Planned in the console") : null),
    h("ol.steps", tool.steps.map((s) => h("li", s))),
    keyArea, codeWrap,
    tool.how !== "app" ? h("p.small.muted", "After your first call, this tool shows as connected on the Protection page with a live count.") : null,
    helpLink(tool.how === "mcp" ? "mcp" : "gateway"),
  ], [{ label: "Done", kind: "primary" }]);
}

// ------------------------------------------------------------------ the "i" panels
export const HELP = {
  switch: { title: "The switch, in plain words", intro: "ExtraTunnel sits between your team's AI tools and the AI companies. When the switch is on, private values are swapped for realistic stand-ins before anything leaves, and the real values are put back into the answer.",
    steps: [
      { t: "Turn it on", d: "One switch for the whole workspace. Nothing to install on servers, no VPN and no certificates.", img: "/help/switch-1.png" },
      { t: "Pick your laws", d: "Each flag is a law pack. Turn on the ones your customers live under; ExtraTunnel applies the strictest rule of all of them.", img: "/help/switch-2.png" },
      { t: "Connect a tool", d: "Click a tile, press Make a key for me, paste two lines. The tile turns green after the first call.", img: "/help/switch-3.png" },
    ] },
  gateway: { title: "What the gateway is", intro: "The gateway is an address that behaves exactly like OpenAI's or Anthropic's. Your tools talk to it instead; it seals the prompt, calls the real model with your key, and restores the answer.",
    steps: [
      { t: "1 · The address", d: "Use the OpenAI address for OpenAI-style tools and the Anthropic one for Claude tools. That is the only line that changes.", img: "/help/gateway-1.png" },
      { t: "2 · Two keys, two jobs", d: "Your ExtraTunnel key says who is calling. Your OpenAI or Anthropic key pays for the model; save it once here so nobody pastes it into tools.", img: "/help/gateway-2.png" },
      { t: "3 · Proof per call", d: "Every call gets a signed receipt: what was sealed, which model, how long. Nothing in a receipt is a real value.", img: "/help/gateway-3.png" },
    ] },
  mcp: { title: "What MCP is and when to use it", intro: "MCP (Model Context Protocol) lets an AI agent call tools. Adding ExtraTunnel as an MCP server gives the agent tools to seal text itself, which is useful when the agent sends data to other tools, not only to the model.",
    steps: [
      { t: "1 · Copy the server settings", d: "One JSON block with the address and your key. Claude Desktop, Cursor, VS Code and Windsurf all accept it.", img: "/help/mcp-1.png" },
      { t: "2 · Paste into your client", d: "In Claude Desktop: Settings → Developer → Edit config. In Cursor: Settings → MCP → Add server.", img: null },
      { t: "3 · The four tools", d: "detect finds private values, redact seals them, reidentify puts them back for people allowed to see them, vault_lookup reads stored tokens.", img: "/help/mcp-3.png" },
    ] },
  keys: { title: "API keys, explained", intro: "An ExtraTunnel key identifies a person, an app or a laptop. It never pays for models; your OpenAI or Anthropic key does that.",
    steps: [
      { t: "1 · Make one per app or person", d: "So you can turn one off without touching the others. The role decides what the key may do.", img: "/help/keys-1.png" },
      { t: "2 · Shown once", d: "Copy it when it appears. We keep only a hash, so we cannot show it again.", img: null },
      { t: "3 · Where it goes", d: "As the API key in your tool (Authorization: Bearer et_live_…), or as an x-et-key header when the tool already sends a provider key.", img: null },
    ] },
};

export function helpLink(topic) {
  return h("button.linkbtn", { onclick: () => showHelp(topic) }, h("span.ibtn", "i"), " How this works");
}
export function infoButton(topic) {
  return h("button.ibtn.big", { title: "How this works", "aria-label": "How this works", onclick: () => showHelp(topic) }, "i");
}

export function showHelp(topic) {
  const t = HELP[topic];
  document.querySelector(".drawer-back")?.remove();
  const back = h("div.drawer-back");
  const close = () => back.remove();
  const box = h("aside.drawer", { role: "dialog", "aria-modal": "true", "aria-label": t.title },
    h("div.row.between", h("h2", t.title), h("button.iconbtn", { "aria-label": "Close", onclick: close }, "✕")),
    h("p.muted.mt", t.intro),
    h("div.stack.mt2", t.steps.map((s) => h("div.hstep", h("h3", s.t), h("p.muted", s.d), s.img ? h("img.shot", { src: s.img, alt: s.t, loading: "lazy", onerror: (e) => e.target.remove() }) : null))),
    h("p.small.muted.mt2", "Full guides: ", h("a", { href: "https://extratunnel.ai/docs", target: "_blank", rel: "noopener" }, "extratunnel.ai/docs")));
  back.append(box);
  back.addEventListener("click", (e) => { if (e.target === back) close(); });
  document.addEventListener("keydown", function esc(e) { if (e.key === "Escape") { close(); document.removeEventListener("keydown", esc); } });
  document.body.append(back);
}
