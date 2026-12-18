---
title: AI gateway
order: 2
---

# AI gateway

The gateway sits between your code and OpenAI or Anthropic. It seals private values in the request, forwards it with your provider key, puts real values back into the answer (streaming included) and writes a signed receipt. Your code changes one line: the base URL.

| Provider | Base URL | Endpoints |
|---|---|---|
| OpenAI | `https://api.extratunnel.ai/v1/gateway/openai` | `POST /chat/completions`, `POST /responses`, `GET /models` |
| Anthropic | `https://api.extratunnel.ai/v1/gateway/anthropic` | `POST /v1/messages` (also `/messages`), `GET /v1/models` |

`GET /v1/gateway/models` lists models from both providers that your policy allows.

## Keys

- **ExtraTunnel key**: `Authorization: Bearer et_live_...` or `x-et-key: et_live_...`.
- **Provider key**, first match wins:
  1. `x-provider-key: sk-...`
  2. `Authorization: Bearer sk-...` when it is not an ExtraTunnel key (the OpenAI SDK default)
  3. `x-api-key: sk-ant-...` when it is not an ExtraTunnel key (the Anthropic SDK default)
  4. the key saved in the console under **Gateway → Provider keys** (stored encrypted)

## OpenAI SDK

```python
from openai import OpenAI

client = OpenAI(
    base_url="https://api.extratunnel.ai/v1/gateway/openai",
    api_key=os.environ["OPENAI_API_KEY"],
    default_headers={"x-et-key": os.environ["EXTRATUNNEL_KEY"]},
)
reply = client.chat.completions.create(model="gpt-4o-mini", messages=[{"role": "user", "content": "..."}])
```

```ts
import OpenAI from "openai";
const client = new OpenAI({
  baseURL: "https://api.extratunnel.ai/v1/gateway/openai",
  apiKey: process.env.OPENAI_API_KEY,
  defaultHeaders: { "x-et-key": process.env.EXTRATUNNEL_KEY! },
});
```

## Anthropic SDK

```python
import anthropic

client = anthropic.Anthropic(
    base_url="https://api.extratunnel.ai/v1/gateway/anthropic",
    api_key=os.environ["ANTHROPIC_API_KEY"],
    default_headers={"x-et-key": os.environ["EXTRATUNNEL_KEY"]},
)
message = client.messages.create(model="claude-opus-5-5", max_tokens=2048, messages=[{"role": "user", "content": "..."}])
```

## Claude Code

Claude Code sends your Anthropic key as `x-api-key`. Add the ExtraTunnel key as a custom header:

```bash
export ANTHROPIC_BASE_URL="https://api.extratunnel.ai/v1/gateway/anthropic"
export ANTHROPIC_CUSTOM_HEADERS="x-et-key: et_live_..."
claude
```

## Per-call headers

| Header | Meaning |
|---|---|
| `x-et-policy` | Policy id or preset (`gdpr`, `hipaa`, `pci`, …). Defaults to the workspace default. |
| `x-et-mode` | `synthetic`, `token`, `mask`, `hash` or `label` for this call. |
| `x-et-reidentify` | `false` returns the answer with stand-ins left in. |

Response headers: `x-extratunnel-receipt` (receipt id) and `x-extratunnel-sealed` (how many values were sealed).

## What happens on a call

1. The policy is loaded. Provider and model must be on its allow-lists, or the call gets `403`.
2. Text in messages, system prompts and tool results is scanned and sealed. If a value's rule is **block**, the call stops with `403 blocked_by_policy` before any provider is contacted, and a receipt records it.
3. The sealed request goes to the provider. Real values are held in memory for the length of the call.
4. The answer is re-identified. For streams, a small amount of text is held back so a stand-in split across two chunks is still replaced.
5. A receipt is signed. Errors come back in the provider's own error format, so SDK error handling keeps working.

Not built yet: Gemini, Azure OpenAI and Bedrock routes, image inputs.
