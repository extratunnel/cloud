---
title: Quickstart
order: 1
---

# Quickstart

ExtraTunnel Cloud finds private values in text (names, emails, card numbers, health record numbers, API keys and about 50 other types), replaces them with realistic stand-ins of the same shape, and puts the real values back into answers. Five minutes from here to your first sealed call.

## 1. Get a key

1. Go to [console.extratunnel.ai](https://console.extratunnel.ai) and sign in with your work email. The link creates a free sandbox workspace.
2. Open **API keys** and create a key. It looks like `et_live_` followed by 32 letters and digits. It is shown once; we keep only a hash.

Send it on every call:

```
Authorization: Bearer et_live_...
```

`x-et-key: et_live_...` works too, which is handy when the `Authorization` header is already taken (for example by an OpenAI SDK).

## 2. Find private data

```bash
curl https://api.extratunnel.ai/v1/detect \
  -H "Authorization: Bearer $EXTRATUNNEL_KEY" \
  -H "content-type: application/json" \
  -d '{"text":"Refund card 4111 1111 1111 1111 for hannah.schmidt@contoso.example"}'
```

Each entity has `type`, `start`, `end`, `text`, `confidence` and `categories` (PII, PHI, PCI, SECRET).

## 3. Seal it, then put it back

```python
import os, requests

API = "https://api.extratunnel.ai"
H = {"Authorization": f"Bearer {os.environ['EXTRATUNNEL_KEY']}"}

sealed = requests.post(f"{API}/v1/redact", headers=H, json={
    "text": "Patient Maria Gonzalez, MRN 00482211, call +1 (415) 555-0172",
}).json()
print(sealed["text"])        # Patient Elena Brooks, MRN 00731906, call +1 (512) 555-0143

answer = f"Summary for {sealed['text']}"   # pretend a model wrote this
back = requests.post(f"{API}/v1/reidentify", headers=H, json={
    "text": answer, "session": sealed["session"]["id"],
}).json()
print(back["text"])          # real values are back
```

```ts
const API = "https://api.extratunnel.ai";
const headers = { authorization: `Bearer ${process.env.EXTRATUNNEL_KEY}`, "content-type": "application/json" };

const sealed = await fetch(`${API}/v1/redact`, {
  method: "POST", headers,
  body: JSON.stringify({ text: "Email priya.raman@acme.example about invoice 4471", mode: "token" }),
}).then((r) => r.json());
// sealed.text: "Email tok_email_k3m9x2q7ab about invoice 4471"
```

Modes: `synthetic` (default, same-shape stand-ins), `token` (`tok_<type>_<10 chars>`), `mask` (`•••• 1111`), `hash` and `label` (`[EMAIL_ADDRESS]`). Synthetic and token modes are reversible within a session; the others are one-way.

## 4. Or change one line

Point your OpenAI or Anthropic SDK at the gateway and every prompt is sealed on the way out. See [Gateway](gateway.md).

## Limits on the free sandbox

10,000 API calls and 10,000 gateway calls a month, 60 calls a minute, 1 vault, 3 members, files up to 2 MB, texts up to 200,000 characters. Past a limit you get `402 plan_limit` with a plain message. See [Plans and limits](plans.md).
