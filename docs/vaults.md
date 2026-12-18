---
title: Vaults and residency
order: 4
---

# Vaults and residency

A vault keeps sensitive fields encrypted and hands you tokens to store instead.

```bash
curl https://api.extratunnel.ai/v1/vaults -H "Authorization: Bearer $EXTRATUNNEL_KEY" -H "content-type: application/json" -d '{
  "name": "Patients", "region": "eu",
  "fields": [
    {"name": "full_name", "type": "PERSON_NAME"},
    {"name": "ssn", "type": "US_SSN", "policy": {"developer": "last4", "auditor": "redacted"}}
  ]}'

curl https://api.extratunnel.ai/v1/vaults/$VAULT/tokenize -H "Authorization: Bearer $EXTRATUNNEL_KEY" -H "content-type: application/json" \
  -d '{"values":[{"value":"536-22-8714","field":"ssn"}]}'
# {"vault":"vlt_...","tokens":[{"token":"tok_...","field":"ssn","record":"rec_..."}]}

curl https://api.extratunnel.ai/v1/vaults/$VAULT/detokenize -H "Authorization: Bearer $EXTRATUNNEL_KEY" -H "content-type: application/json" \
  -d '{"tokens":["tok_..."]}'
```

## Encryption

- Every vault has its own 256-bit data key. It is stored only wrapped (AES-GCM) by a master key held as a Worker secret.
- Every field of every record is encrypted on its own with AES-256-GCM, bound to the vault, record and field, so a ciphertext cannot be moved to another record.
- Equal values are found through an HMAC index, so the same value gets the same token without storing it in the clear.
- Deleting a vault wipes its storage and destroys its wrapped key.

## Who sees what

Each field has a view per role: `plain`, `masked` (`•••••8714`), `last4` or `redacted`. Defaults: owners and admins plain, developers masked, auditors redacted. A caller may ask for a weaker view with `view`, but not a stronger one.

## Regions: what they mean

Pick a region when you create a vault. It cannot move afterwards.

| Region | What it means |
|---|---|
| `eu` | **Enforced.** The vault lives in a Cloudflare Durable Object created in the EU jurisdiction, so the stored data stays inside the EU. |
| `us`, `ca` | Location hint: eastern North America. |
| `uk` | Location hint: western Europe. Cloudflare has no UK-only jurisdiction. |
| `in`, `sg`, `jp` | Location hint: Asia-Pacific. There is no India-only or Japan-only jurisdiction. |
| `au` | Location hint: Oceania. |
| `br` | Location hint: South America. |
| `ae` | Location hint: Middle East. |

A location hint places the data near that region when it is first created; it is not a legal commitment that it stays there. Your workspace policy can restrict which regions vaults may use (the GDPR preset allows only `eu`).

What is not in a vault: the control plane (accounts, keys, policies, receipts, audit log, usage) lives in one Cloudflare D1 database in the Asia-Pacific region. It holds no raw private values: receipts and logs hold counts and types, not the values. Redaction sessions are stored, encrypted, near the workspace's default region and expire (1 day on the free sandbox).
