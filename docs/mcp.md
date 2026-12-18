---
title: MCP and agents
order: 5
---

# MCP and agents

ExtraTunnel runs a remote MCP server at:

```
https://api.extratunnel.ai/mcp
```

Transport: streamable HTTP (JSON-RPC over `POST`). Authenticate with `Authorization: Bearer et_live_...`. Tools:

| Tool | Arguments | Returns |
|---|---|---|
| `detect` | `text` | entities found |
| `redact` | `text`, `mode?`, `policy?` | sealed text and a `session` id |
| `reidentify` | `text`, `session` | text with real values back |
| `vault_lookup` | `vault`, `tokens[]` | values, shown as your role's view allows |

Each tool call is written to the audit log; redact calls also get a receipt.

## Claude Code

```bash
claude mcp add --transport http extratunnel https://api.extratunnel.ai/mcp \
  --header "Authorization: Bearer et_live_..."
```

## Cursor

`~/.cursor/mcp.json`:

```json
{
  "mcpServers": {
    "extratunnel": {
      "url": "https://api.extratunnel.ai/mcp",
      "headers": { "Authorization": "Bearer et_live_..." }
    }
  }
}
```

## Claude Desktop

Claude Desktop's config file starts local servers, so bridge to the remote server with `mcp-remote`:

```json
{
  "mcpServers": {
    "extratunnel": {
      "command": "npx",
      "args": ["-y", "mcp-remote", "https://api.extratunnel.ai/mcp", "--header", "Authorization: Bearer et_live_..."]
    }
  }
}
```

## Guarding agent tool calls

Before your agent runs a tool, pass the arguments the model wrote, with the session from the call that sealed the prompt:

```bash
curl https://api.extratunnel.ai/v1/guard/tool-call -H "Authorization: Bearer $EXTRATUNNEL_KEY" -H "content-type: application/json" -d '{
  "tool": "send_email",
  "session": "ses_…",
  "arguments": {"to": "jasper.jansen@example.com", "body": "Your booking is confirmed"}
}'
```

The model only ever saw stand-ins, so `jasper.jansen@example.com` is one. The tool runs on your side and needs the real
address: the answer is `restore` with `arguments.to` set to the real recipient. Other answers: `allow` (nothing to change)
and `block` (the policy blocks something in the arguments; do not run the tool). For a tool that sends data to a third
party, add `"mode": "seal"`: private values in the arguments are sealed instead and the answer is `redact`. `findings` lists the argument paths that held private data. Per-tool rules live in the policy under `tools`: `inspect` (default), `allow` or `block`, with `*` as the fallback.
