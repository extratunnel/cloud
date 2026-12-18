---
title: Receipts and audit log
order: 7
---

# Receipts and audit log

Every protected call (redact, files, guard, MCP and gateway) writes a **receipt**. A receipt records what kinds of data were found, sealed, let through or blocked, the policy, the model and timing. It does not contain the values.

```json
{
  "id": "rcpt_...", "workspace": "ws_...", "n": 42, "ts": 1765700000,
  "prev": "<hash of receipt 41>", "key_id": "rk_...",
  "surface": "gateway", "verdict": "sealed", "provider": "anthropic", "model": "claude-opus-5-5",
  "found": {"PERSON_NAME": 2, "CREDIT_CARD": 1}, "sealed": {"PERSON_NAME": 2, "CREDIT_CARD": 1},
  "sealed_by_category": {"PII": 2, "PCI": 1}, "plain_by_category": {}, "latency_ms": 812
}
```

## How to verify one

1. Canonical JSON: keys sorted, no spaces, keys without a value left out. Hash it with SHA-256 and hex-encode.
2. The hash must equal the stored `hash`.
3. The Ed25519 signature over that hex string must verify against the public key from `GET /v1/receipts/public-key`.
4. `prev` must equal the hash of receipt `n - 1`. A changed, removed or reordered receipt breaks the chain.

`GET /v1/receipts/:id/verify` runs all of this and returns each check. The compliance evidence report checks the whole chain for the period.

## Audit log

Every API call made with a key, and every change made in the console (keys, members, policies, vaults, settings), is logged with who, what, when and the result. Filter by action, actor, result and date; export to CSV with `GET /v1/audit/export`. Cells that start with `=`, `+`, `-` or `@` get a leading apostrophe so spreadsheets do not run them as formulas.
