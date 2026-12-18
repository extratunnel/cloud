// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// A stand-in for OpenAI and Anthropic, for local development and screenshots only. It answers by quoting the
// prompt it received, so you can see that only stand-ins reach a model and that real values come back.
//   node scripts/mock-provider.mjs 8798
//   then in .dev.vars: OPENAI_BASE=http://localhost:8798/v1 and ANTHROPIC_BASE=http://localhost:8798/v1
import { createServer } from "node:http";

const port = +(process.argv[2] || 8798);

function answer(prompt) {
  const lines = prompt.split("\n").map((l) => l.trim()).filter(Boolean);
  const names = [...new Set(prompt.match(/\b[A-Z][a-z]+ [A-Z][a-z]+\b/g) || [])].slice(0, 2);
  const quote = lines.find((l) => /\d/.test(l) && l.length < 140) || lines[0] || "";
  return `Here is a short version.\n\n${names.length ? `This is about ${names.join(" and ")}. ` : ""}Key line from your text: "${quote}"\n\n` +
    "Next steps: confirm the details above, reply within two working days, and keep this record on file.";
}

createServer((req, res) => {
  let body = "";
  req.on("data", (c) => (body += c));
  req.on("end", () => {
    const send = (obj, status = 200) => { res.writeHead(status, { "content-type": "application/json" }); res.end(JSON.stringify(obj)); };
    if (req.method === "GET" && req.url.endsWith("/models")) {
      return send({ data: [{ id: "gpt-4o-mini", object: "model" }, { id: "claude-opus-5-5", type: "model", display_name: "Claude Opus 5.5" }] });
    }
    let j = {};
    try { j = JSON.parse(body || "{}"); } catch {}
    const msgs = j.messages || [];
    const text = msgs.map((m) => (typeof m.content === "string" ? m.content : (m.content || []).map((b) => b.text || "").join(" "))).join("\n");
    const reply = answer(text);
    if (req.url.endsWith("/chat/completions")) {
      return send({ id: "chatcmpl-mock", object: "chat.completion", model: j.model, choices: [{ index: 0, message: { role: "assistant", content: reply }, finish_reason: "stop" }],
        usage: { prompt_tokens: 100, completion_tokens: 60, total_tokens: 160 } });
    }
    if (req.url.endsWith("/messages")) {
      return send({ id: "msg_mock", type: "message", role: "assistant", model: j.model, content: [{ type: "text", text: reply }], stop_reason: "end_turn",
        usage: { input_tokens: 100, output_tokens: 60 } });
    }
    send({ error: { message: "not found" } }, 404);
  });
}).listen(port, () => console.log(`mock provider on http://localhost:${port}`));
