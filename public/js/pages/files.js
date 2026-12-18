// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { h, clear, api, state, pageHead, select, toast, fail, download, entityTypes, typeLabel, codeBlock, API_BASE } from "../lib.js";

const KINDS = [".txt", ".md", ".csv", ".tsv", ".json", ".eml", ".pdf"];

export default async function files(page) {
  const types = await entityTypes();
  const presets = (await api("GET", "/v1/policies/presets")).data;
  const policySel = select([["", "Workspace default policy"], ...presets.map((p) => [p.id, `${p.name} preset`])], "", { "aria-label": "Policy" });
  const fileIn = h("input", { type: "file", accept: KINDS.join(","), style: { display: "none" } });
  const out = h("div.mt");
  const maxMb = state.me.workspace.plan === "free" ? 2 : 10;

  async function send(file) {
    if (!file) return;
    if (file.size > maxMb * 1e6) return toast(`Files up to ${maxMb} MB on your plan.`, "err");
    const form = new FormData();
    form.append("file", file);
    if (policySel.value) form.append("policy", policySel.value);
    clear(out, h("p.muted", `Redacting ${file.name}…`));
    try {
      const r = await api("POST", "/v1/files/redact", form);
      const preview = r.content.length > 6000 ? r.content.slice(0, 6000) + "\n…" : r.content;
      clear(out, h("section.card",
        h("div.row.between", h("div", h("h2", r.filename), h("p.muted", `${r.sealed} value${r.sealed === 1 ? "" : "s"} sealed · receipt ${r.receipt}`)),
          h("button.btn.primary", { onclick: () => download(r.filename, r.content, r.content_type) }, "Download redacted file")),
        r.note ? h("div.banner.mt", r.note) : null,
        r.blocked.length ? h("div.banner.red.mt", `Your policy marks ${r.blocked.map((t) => typeLabel(types, t)).join(", ")} as blocked. Those values were replaced by a label.`) : null,
        Object.keys(r.by_type).length ? h("div.chips.mt", Object.entries(r.by_type).map(([t, n]) => h("span.chip.blue", `${typeLabel(types, t)} · ${n}`))) : null,
        h("pre.mt", { style: { whiteSpace: "pre-wrap", maxHeight: "420px" } }, preview),
        r.session ? h("p.small.muted.mt", `Reversible: send text that contains these stand-ins to /v1/reidentify with session ${r.session.id} to get real values back.`) : null));
    } catch (e) { clear(out); fail(e); }
  }
  fileIn.addEventListener("change", () => send(fileIn.files[0]));
  const drop = h("div.drop", { tabindex: 0, role: "button", "aria-label": "Choose a file", onclick: () => fileIn.click(), onkeydown: (e) => { if (e.key === "Enter") fileIn.click(); } },
    h("h3", "Drop a file here, or click to choose"),
    h("p.mt1", `${KINDS.join(" ")} · up to ${maxMb} MB`),
    h("p.small.dim.mt1", "CSV and JSON keep their structure: a column or key that holds names or emails is sealed cell by cell, and the same value gets the same stand-in in every row."));
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); send(e.dataTransfer.files[0]); });

  clear(page,
    pageHead("Files", "Redact a file before it goes into a model, a ticket or a shared drive. Nothing in the file is stored."),
    h("section.card", h("div.row", h("div", { style: { minWidth: "260px" } }, policySel)), h("div.mt", drop), fileIn),
    out,
    h("section.card.mt", h("h2", "Good to know"),
      h("ul.muted", { style: { margin: "8px 0 0", paddingLeft: "18px" } },
        h("li", "PDF: the text layer of simple PDFs is extracted and returned as redacted text, not as a new PDF. Scanned PDFs need OCR, which is planned."),
        h("li", "Email (.eml): headers and text parts are redacted. Attachments pass through unchanged for now; attachment redaction is planned."),
        h("li", "Word, Excel and images are planned.")),
      h("div.mt", codeBlock(`curl ${API_BASE}/v1/files/redact \\
  -H "Authorization: Bearer et_live_..." \\
  -F "file=@customers.csv" -F "policy=gdpr"`))));
}
