// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Playground: paste or drop text, see real values (orange) and the stand-ins that leave (blue), then optionally
// send it through the gateway to a model and get the answer back with real values put back in.
import { h, clear, api, state, pageHead, select, field, toast, fail, ApiError, entityTypes, typeLabel } from "../lib.js";
import { SAMPLES } from "../samples.js";

const MODES = [["", "Policy default"], ["synthetic", "Stand-ins (same shape)"], ["token", "Tokens (tok_…)"], ["mask", "Mask (••••)"], ["hash", "Hash"], ["label", "Type label"]];

function marked(text, items, which) {
  // which = "real": show the original with orange marks; "out": rebuild the output with blue marks
  const out = [];
  let last = 0;
  for (const it of [...items].sort((a, b) => a.start - b.start)) {
    out.push(text.slice(last, it.start));
    const real = text.slice(it.start, it.end);
    const tip = `${it.label} · ${Math.round(it.confidence * 100)}%`;
    if (which === "real") out.push(h("mark." + (it.action === "allow" ? "allowed" : it.action === "block" ? "blocked" : "real"), { title: tip + (it.action === "allow" ? " · allowed by policy" : "") }, real));
    else if (it.action === "allow") out.push(real);
    else out.push(h("mark." + (it.action === "block" ? "blocked" : "standin"), { title: tip }, it.replacement));
    last = it.end;
  }
  out.push(text.slice(last));
  return out;
}

function highlightAll(text, needles, cls) {
  const list = [...new Set(needles.filter((n) => n && n.length >= 2))].sort((a, b) => b.length - a.length);
  if (!list.length) return [text];
  const rx = new RegExp(list.map((n) => n.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join("|"), "g");
  const out = [];
  let last = 0;
  for (let m; (m = rx.exec(text)); ) { out.push(text.slice(last, m.index), h("mark." + cls, m[0])); last = m.index + m[0].length; }
  out.push(text.slice(last));
  return out;
}

export default async function playground(page, { demo } = {}) {
  const types = await entityTypes();
  const presets = (await api("GET", "/v1/policies/presets")).data;
  let policies = [];
  if (!demo) policies = (await api("GET", "/v1/policies")).data;
  const policyOpts = [["", demo ? "Default rules" : "Workspace default"], ...policies.map((p) => [p.id, p.name + (p.is_default ? " (default)" : "")]), ...presets.map((p) => [p.id, `${p.name} preset`])];

  const input = h("textarea.input", { rows: 12, placeholder: "Paste an email, a note, a CSV or some code. Or drop a .txt, .md, .csv, .json or .eml file here.", "aria-label": "Text to check", style: { minHeight: "220px" } });
  const policySel = select(policyOpts, "", { "aria-label": "Policy" });
  const modeSel = select(MODES, "", { "aria-label": "Replacement style" });
  const runBtn = h("button.btn.orange", { onclick: () => run() }, "Seal it");
  const results = h("div.mt2");
  let last = null;

  const chips = h("div.chips", SAMPLES.map((s) => h("button.chip", { onclick: () => {
    input.value = s.text;
    if (s.preset !== undefined) policySel.value = s.preset;
    chips.querySelectorAll(".chip").forEach((c) => c.classList.remove("on"));
    chips.querySelector(`[data-id="${s.id}"]`).classList.add("on");
    run();
  }, "data-id": s.id }, s.name)));

  input.addEventListener("dragover", (e) => { e.preventDefault(); input.style.borderColor = "var(--blue)"; });
  input.addEventListener("dragleave", () => { input.style.borderColor = ""; });
  input.addEventListener("drop", async (e) => {
    e.preventDefault(); input.style.borderColor = "";
    const f = e.dataTransfer.files[0];
    if (!f) return;
    if (f.size > 200_000) return toast("That file is large. Use the Files page for files up to 10 MB.", "err");
    input.value = await f.text();
    run();
  });
  input.addEventListener("keydown", (e) => { if (e.key === "Enter" && (e.metaKey || e.ctrlKey)) run(); });

  async function run() {
    const text = input.value;
    if (!text.trim()) return toast("Paste some text first.");
    runBtn.disabled = true;
    try {
      const body = { text, mode: modeSel.value || undefined };
      let r;
      if (demo) r = await api("POST", "/v1/demo/redact", { ...body, preset: presets.some((p) => p.id === policySel.value) ? policySel.value : undefined });
      else r = await api("POST", "/v1/redact", { ...body, policy: policySel.value || undefined });
      for (const it of r.entities) it.label = typeLabel(types, it.type);
      last = { text, r };
      showResult();
      if (!demo && !state.me.workspace.settings?.onboarding?.playground) api("PATCH", "/v1/workspace", { onboarding: { playground: true } }).catch(() => {});
    } catch (e) { fail(e); } finally { runBtn.disabled = false; }
  }

  function showResult() {
    const { text, r } = last;
    const sealed = r.entities.filter((i) => i.action !== "allow");
    const allowed = r.entities.filter((i) => i.action === "allow");
    clear(results,
      r.blocked.length ? h("div.banner.red", h("div", h("strong", "This would be blocked. "), `Your policy blocks ${r.blocked.map((t) => typeLabel(types, t)).join(", ")}. Through the gateway, the request stops here and no model sees it.`)) : null,
      h("div.grid.g2" + (r.blocked.length ? ".mt" : ""),
        h("section",
          h("div.pane-head", h("h3", h("span.sw", { style: { background: "var(--orange)" } }), "What you wrote"), h("span.small.muted", `${sealed.length} private value${sealed.length === 1 ? "" : "s"}`)),
          h("div.textview", { tabindex: 0, "aria-label": "Original text with private values marked" }, marked(text, r.entities, "real"))),
        h("section",
          h("div.pane-head", h("h3", h("span.sw", { style: { background: "var(--blue)" } }), "What leaves"), h("span.small.muted", "Same shape, not real")),
          h("div.textview", { tabindex: 0, "aria-label": "Text as sent, with stand-ins marked" }, marked(text, r.entities, "out")))),
      h("div.row.between.mt",
        h("div.legend", h("span", h("i.o"), "real value, stays with you"), h("span", h("i.b"), "stand-in, what the model sees"), allowed.length ? h("span", `${allowed.length} allowed by policy (dotted)`) : null),
        h("span.small.muted", r.policy ? `Policy: ${r.policy.name}` : "", r.receipt ? ` · receipt ${r.receipt}` : "", r.demo ? "Demo: nothing stored" : "")),
      sealed.length ? h("details.card.flat.mt", h("summary", { style: { cursor: "pointer", fontWeight: 500 } }, `What was found (${r.entities.length})`),
        h("div.tablewrap.mt", h("table.t", h("thead", h("tr", h("th", "Type"), h("th", "Group"), h("th", "Confidence"), h("th", "Action"), h("th", "Sent as"))),
          h("tbody", r.entities.map((it) => h("tr", h("td", it.label), h("td", it.categories.join(", ")), h("td", Math.round(it.confidence * 100) + "%"),
            h("td", it.action === "allow" ? "allowed" : it.action === "block" ? h("span.chip.err", "blocked") : it.mode), h("td", it.replacement ? h("mark.standin", it.replacement) : h("span.dim", "unchanged")))))))) : null,
      demo ? h("div.banner.blue.mt", h("div", "Sign in to send this through the gateway to OpenAI or Anthropic and get the answer back with your real values. ", h("a", { href: "/signin", "data-link": "" }, "Sign in"))) : askModel());
  }

  function askModel() {
    const provider = select([["anthropic", "Anthropic"], ["openai", "OpenAI"]], "anthropic", { "aria-label": "Provider" });
    const model = h("input.input", { value: "claude-opus-5-5", "aria-label": "Model" });
    provider.addEventListener("change", () => { model.value = provider.value === "openai" ? "gpt-4o-mini" : "claude-opus-5-5"; });
    const key = h("input.input", { type: "password", placeholder: "Uses the key saved on the Gateway page", autocomplete: "off", "aria-label": "Provider key" });
    const out = h("div");
    const btn = h("button.btn.blue", { onclick: async () => {
      btn.disabled = true;
      clear(out, h("p.muted.mt", "Asking the model…"));
      try {
        const { text, r } = last;
        const headers = { "x-et-reidentify": "false" };
        if (policySel.value) headers["x-et-policy"] = policySel.value;
        if (modeSel.value) headers["x-et-mode"] = modeSel.value;
        if (key.value) headers["x-provider-key"] = key.value;
        const prov = provider.value;
        const body = prov === "openai"
          ? { model: model.value, messages: [{ role: "user", content: text }] }
          : { model: model.value, max_tokens: 2048, messages: [{ role: "user", content: text }] };
        const res = await api("POST", prov === "openai" ? "/v1/gateway/openai/chat/completions" : "/v1/gateway/anthropic/v1/messages", body, { headers, raw: true });
        const data = await res.json();
        if (!res.ok) throw new ApiError(res.status, "provider", data?.error?.message || `The provider answered ${res.status}.`);
        const answer = prov === "openai" ? data.choices?.[0]?.message?.content || "" : (data.content || []).filter((b) => b.type === "text").map((b) => b.text).join("");
        const back = r.session ? await api("POST", "/v1/reidentify", { text: answer, session: r.session.id }) : { text: answer, restored: 0 };
        const reals = r.entities.filter((i) => i.action === "redact").map((i) => text.slice(i.start, i.end));
        const stands = r.entities.filter((i) => i.replacement).map((i) => i.replacement);
        clear(out, h("div.grid.g2.mt",
          h("section", h("div.pane-head", h("h3", h("span.sw", { style: { background: "var(--blue)" } }), "What the model answered"), h("span.small.muted", "It only saw stand-ins")),
            h("div.textview", highlightAll(answer, stands, "standin"))),
          h("section", h("div.pane-head", h("h3", h("span.sw", { style: { background: "var(--orange)" } }), "What you get back"), h("span.small.muted", `${back.restored} value${back.restored === 1 ? "" : "s"} put back`)),
            h("div.textview", highlightAll(back.text, reals, "real")))),
          h("p.small.muted.mt", `Receipt ${res.headers.get("x-extratunnel-receipt") || ""} · ${res.headers.get("x-extratunnel-sealed") || 0} values sealed on the way out. Real values were put back here in your browser session, not by the model.`));
      } catch (e) {
        clear(out, h("div.banner.red.mt", e.message || "The call failed."));
        if (e instanceof ApiError && /key/i.test(e.message)) out.append(h("p.small.mt", h("a", { href: "/gateway", "data-link": "" }, "Save a provider key on the Gateway page")));
      } finally { btn.disabled = false; }
    } }, "Send through the gateway");
    return h("section.card.mt2",
      h("h2", "Ask a model"), h("p", "Sends the text through the ExtraTunnel gateway. The model sees only the blue stand-ins; the answer comes back with your real values."),
      h("div.grid.g3.mt", field("Provider", provider), field("Model", model), field("Provider key (optional)", key, "Not stored. Sent once as x-provider-key.")),
      h("div.row.mt", btn), out);
  }

  clear(page,
    pageHead("Playground", "Paste anything private. Orange marks the real values that stay with you; blue marks the same-shape stand-ins that leave."),
    h("section.card",
      h("div.row.between", h("div.stack", { style: { gap: "8px" } }, h("span.small.muted", "Try a sample"), chips)),
      h("div.mt", input),
      h("div.row.mt", h("div", { style: { minWidth: "220px" } }, policySel), h("div", { style: { minWidth: "210px" } }, modeSel), h("div", { style: { flex: 1 } }), h("span.small.dim", "⌘ Enter"), runBtn)),
    results);
}
