---
title: Policies and presets
order: 6
---

# Policies and presets

A policy decides what is sealed and how, which providers and models may be used, which vault regions are allowed, and who may see real values again. The workspace default applies when a call does not name one. Pick another per call with `"policy": "<id or preset>"` in the body or the `x-et-policy` header.

```json
{
  "min_confidence": 0.6,
  "categories": {
    "SECRET": {"action": "block", "mode": "synthetic"},
    "PCI":    {"action": "redact", "mode": "token"},
    "PHI":    {"action": "redact", "mode": "synthetic"},
    "PII":    {"action": "redact", "mode": "synthetic"}
  },
  "entities": {"DATE": {"action": "allow", "mode": "synthetic"}},
  "providers_allowed": ["openai", "anthropic"],
  "models_allowed": ["gpt-4o*", "claude-*"],
  "regions_allowed": ["eu"],
  "reidentify": true,
  "reidentify_roles": ["owner", "admin", "developer"],
  "tools": {"*": "inspect", "shell": "block"}
}
```

- `action`: `redact` (replace), `block` (stop the call; on `/v1/redact` the value becomes a type label) or `allow`.
- A rule for a single type wins over its category. When a value is in two categories, the stricter rule wins.
- `min_confidence`: matches below this are left alone.

## Presets

Presets are starting points written from each framework's text. They help you apply technical controls; they do not make you compliant by themselves.

| id | Framework | Region |
|---|---|---|
| `gdpr` | GDPR | European Union |
| `hipaa` | HIPAA (Safe Harbor identifiers) | United States |
| `pci` | PCI DSS | Global |
| `dpdp` | DPDP Act | India |
| `ccpa` | CCPA / CPRA | California |
| `eu_ai_act` | EU AI Act | European Union |
| `lgpd` | LGPD | Brazil |
| `pipl` | PIPL | China |
| `pdpa_sg` | PDPA | Singapore |
| `appi` | APPI | Japan |
| `pipeda` | PIPEDA | Canada |
| `au_privacy` | Privacy Act | Australia |
| `uae_pdpl` | PDPL | United Arab Emirates |

## Compliance center

The console's **Compliance** page maps controls to each framework and checks them against what actually happened in your workspace (for example: how many gateway calls in the last 30 days carried health data in plain text, whether the receipt chain is intact, which vault regions are in use). Each framework has an evidence report you can print or download as JSON. These are evidence for your program, not a certification.
