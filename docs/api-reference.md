---
title: API reference
order: 3
---

# API reference

Base URL `https://api.extratunnel.ai`. JSON in and out. Authenticate with `Authorization: Bearer et_live_...` (or `x-et-key`). The machine-readable version is [openapi.yaml](openapi.yaml).

Errors look like `{"error": {"code": "plan_limit", "message": "..."}}`. Gateway routes return errors in the provider's own format instead.

| Status | Meaning |
|---|---|
| 400 | Bad input (`bad_request`, `bad_fields`, …) |
| 401 | Missing, unknown or revoked key (`unauthorized`, `key_revoked`) |
| 402 | Free sandbox limit reached (`plan_limit`) |
| 403 | Your role or policy does not allow this |
| 404 | Not found in this workspace |
| 413 | Body or file too large (1 MB JSON, 200,000 characters of text, 10 MB files) |
| 429 | Rate limited |

## Detection and redaction

| Method | Path | Body | Role |
|---|---|---|---|
| POST | `/v1/detect` | `{text, types?, min_confidence?}` | any |
| POST | `/v1/redact` | `{text, mode?, policy?, types?, session?: false, ttl_seconds?}` | developer+ |
| POST | `/v1/reidentify` | `{text, session, policy?}` | roles allowed by the policy |
| POST | `/v1/files/redact` | multipart `file` (+ `policy`, `mode`) or `{filename, content}` / `{filename, content_base64}` | developer+ |
| POST | `/v1/guard/tool-call` | `{tool, arguments, session?, mode?: "execute" \| "seal", policy?, agent?}` | developer+ |
| GET | `/v1/entity-types` | | public |

`/v1/redact` returns `{text, entities, summary, blocked, session: {id, expires_at} | null, policy, receipt}`. Each entry in `entities` has `type, start, end, categories, confidence, action` and, when replaced, `mode` and `replacement`. Raw values are not echoed back.

`/v1/guard/tool-call` returns `{decision: "allow" | "restore" | "redact" | "block", mode, arguments, restored, findings: [{path, type, ...}], reasons, receipt}`. With `block`, `arguments` is `null`. Mode `execute` (default) is for tools that run on your side: stand-ins the model wrote are replaced with real values from `session`, so an email reaches the real recipient; only types the policy blocks stop the call. Mode `seal` is for tools that send data to a third party: private values in the arguments are sealed.

Files: `.txt .md .csv .tsv .json .eml .pdf`. CSV and JSON keep their structure; PDF returns the redacted text layer as `.redacted.txt`. Word, Excel, images and OCR are planned.

## Vaults

| Method | Path | Body |
|---|---|---|
| GET | `/v1/vaults` | |
| POST | `/v1/vaults` | `{name, region, fields: [{name, type, policy?}]}` |
| GET / DELETE | `/v1/vaults/:id` | delete wipes all records and destroys the vault key |
| POST | `/v1/vaults/:id/records` | `{records: [{fields: {name: value}}]}` |
| GET / DELETE | `/v1/vaults/:id/records/:record` | |
| POST | `/v1/vaults/:id/tokenize` | `{values: [{value, field?}]}` or `{value, field?}` |
| POST | `/v1/vaults/:id/detokenize` | `{tokens: ["tok_..."], view?}` |

Tokenize returns `{vault, tokens: [{token, field, record}]}`. Vault tokens are `tok_` plus 20 characters; the same value in the same field always gets the same token. See [Vaults and residency](vaults.md).

## Gateway

See [AI gateway](gateway.md). `POST /v1/gateway/openai/chat/completions`, `POST /v1/gateway/openai/responses`, `POST /v1/gateway/anthropic/v1/messages`, `GET /v1/gateway/models`, `GET/PUT/DELETE /v1/provider-keys/:provider` (`{key}`).

## MCP

`POST /mcp` (streamable HTTP, JSON-RPC). See [MCP](mcp.md).

## Governance

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/policies` | your policies, presets, entity types, regions |
| GET | `/v1/policies/presets` | public |
| POST | `/v1/policies` | `{name, preset?, body?, is_default?}` |
| PUT / DELETE | `/v1/policies/:id` | |
| GET | `/v1/compliance` | controls per framework with live status |
| GET | `/v1/compliance/:framework/report?format=html\|json` | evidence report |
| GET | `/v1/audit?action=&actor=&status=ok\|error&from=&to=&limit=` | auditor+ |
| GET | `/v1/audit/export` | CSV, same filters |
| GET | `/v1/receipts?surface=&limit=&before=` | |
| GET | `/v1/receipts/:id/verify` | hash, signature and chain checks |
| GET | `/v1/receipts/public-key` | public, Ed25519 |

## Account

| Method | Path | Notes |
|---|---|---|
| GET | `/v1/me` | who you are, role, permissions, workspace |
| GET / POST / DELETE | `/v1/keys`, `/v1/keys/:id` | `{name, role}`; the full key is returned once |
| GET | `/v1/members` | |
| POST | `/v1/members/invite` | `{email, role}` |
| PATCH / DELETE | `/v1/members/:user_id` | `{role}` |
| PATCH | `/v1/workspace` | `{name?, region?, allowed_origins?, session_ttl_hours?}` |
| GET | `/v1/usage`, `/v1/stats?days=30` | |
| GET | `/v1/devices` | read-only; device enrolment is planned |

## Roles

| Role | Can |
|---|---|
| owner | everything |
| admin | everything except deleting the workspace |
| developer | detect, redact, re-identify, gateway, files, vault read and write; vault values masked by default |
| auditor | detect, read-only vaults (values hidden by default), policies, audit log, receipts, compliance, usage |
