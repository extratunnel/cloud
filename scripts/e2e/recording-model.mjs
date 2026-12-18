// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// A fake OpenAI + Anthropic for end-to-end runs with real clients. It records every request body to a JSONL file
// (so a test can prove what a model would have seen) and behaves like an agent model: when the prompt names a
// file and a Read tool is offered, it asks to read it first, then answers by quoting what it received.
//   node scripts/e2e/recording-model.mjs 8797 /tmp/seen.jsonl
import { createServer } from "node:http";
import { appendFileSync } from "node:fs";

const port = +(process.argv[2] || 8797), log = process.argv[3] || "seen.jsonl";
const textOf = (c) => typeof c === "string" ? c : (c || []).map((b) => b.text || (b.type === "tool_result" ? textOf(b.content) : "")).join(" ");

function decide(body) {
  const msgs = body.messages || [];
  const last = msgs[msgs.length - 1] || {};
  const hasResult = Array.isArray(last.content) && last.content.some((b) => b.type === "tool_result");
  const tools = (body.tools || []).map((t) => t.name);
  const all = msgs.filter((m) => m.role === "user").map((m) => textOf(m.content)).join("\n");
  const file = /([\w.-]+\.csv)\b/.exec(all)?.[1];
  if (!hasResult && file && tools.includes("Read")) return { tool: { name: "Read", input: { file_path: process.env.E2E_DIR ? process.env.E2E_DIR + "/" + file.replace(/^.*\//, "") : file } } };
  const seen = hasResult ? textOf(last.content.filter((b) => b.type === "tool_result")) : textOf(last.content);
  const firstLines = seen.split("\n").map((l) => l.trim()).filter(Boolean).slice(0, 3).join(" | ");
  return { text: `I read it. First rows: ${firstLines.slice(0, 400)}` };
}

function anthropicSSE(res, body, d) {
  res.writeHead(200, { "content-type": "text/event-stream" });
  const ev = (type, data) => res.write(`event: ${type}\ndata: ${JSON.stringify({ type, ...data })}\n\n`);
  ev("message_start", { message: { id: "msg_e2e", type: "message", role: "assistant", model: body.model, content: [], stop_reason: null, usage: { input_tokens: 10, output_tokens: 1 } } });
  if (d.tool) {
    ev("content_block_start", { index: 0, content_block: { type: "tool_use", id: "toolu_e2e" + Date.now(), name: d.tool.name, input: {} } });
    const js = JSON.stringify(d.tool.input);
    for (let i = 0; i < js.length; i += 9) ev("content_block_delta", { index: 0, delta: { type: "input_json_delta", partial_json: js.slice(i, i + 9) } });
  } else {
    ev("content_block_start", { index: 0, content_block: { type: "text", text: "" } });
    for (let i = 0; i < d.text.length; i += 7) ev("content_block_delta", { index: 0, delta: { type: "text_delta", text: d.text.slice(i, i + 7) } });
  }
  ev("content_block_stop", { index: 0 });
  ev("message_delta", { delta: { stop_reason: d.tool ? "tool_use" : "end_turn", stop_sequence: null }, usage: { output_tokens: 20 } });
  ev("message_stop", {});
  res.end();
}

createServer((req, res) => {
  let raw = "";
  req.on("data", (c) => (raw += c));
  req.on("end", () => {
    const send = (o, s = 200) => { res.writeHead(s, { "content-type": "application/json" }); res.end(JSON.stringify(o)); };
    if (req.method === "GET") return send({ data: [{ id: "gpt-4o-mini", object: "model" }, { id: "claude-opus-5-5", type: "model", display_name: "Claude Opus 5.5" }] });
    let body = {};
    try { body = JSON.parse(raw || "{}"); } catch {}
    req.url = req.url.split("?")[0];
    appendFileSync(log, JSON.stringify({ t: Date.now(), url: req.url, ua: req.headers["user-agent"], body }) + "\n");
    if (req.url.endsWith("/count_tokens")) return send({ input_tokens: 123 });
    const d = decide(body);
    if (req.url.endsWith("/messages")) {
      if (body.stream) return anthropicSSE(res, body, d);
      const content = d.tool ? [{ type: "tool_use", id: "toolu_e2e", name: d.tool.name, input: d.tool.input }] : [{ type: "text", text: d.text }];
      return send({ id: "msg_e2e", type: "message", role: "assistant", model: body.model, content, stop_reason: d.tool ? "tool_use" : "end_turn", usage: { input_tokens: 10, output_tokens: 20 } });
    }
    if (req.url.endsWith("/chat/completions")) {
      const text = d.text || "ok";
      if (body.stream) {
        res.writeHead(200, { "content-type": "text/event-stream" });
        for (let i = 0; i < text.length; i += 6) res.write(`data: ${JSON.stringify({ id: "c", object: "chat.completion.chunk", model: body.model, choices: [{ index: 0, delta: { content: text.slice(i, i + 6) }, finish_reason: null }] })}\n\n`);
        res.write(`data: ${JSON.stringify({ id: "c", object: "chat.completion.chunk", model: body.model, choices: [{ index: 0, delta: {}, finish_reason: "stop" }] })}\n\ndata: [DONE]\n\n`);
        return res.end();
      }
      return send({ id: "c", object: "chat.completion", model: body.model, choices: [{ index: 0, message: { role: "assistant", content: text }, finish_reason: "stop" }], usage: { prompt_tokens: 1, completion_tokens: 1, total_tokens: 2 } });
    }
    send({ error: { message: "not mocked: " + req.url } }, 404);
  });
}).listen(port, () => console.log("recording model on", port, "->", log));
