---
title: Plans and limits
order: 8
---

# Plans and limits

| | Free sandbox | Team | Business | Enterprise |
|---|---|---|---|---|
| Price | $0 | $7 per user / month | $12 per user / month | Custom |
| API calls / month | 10,000 | 250,000 | 2,000,000 | Custom |
| Gateway calls / month | 10,000 | 250,000 | 2,000,000 | Custom |
| Vaults | 1 | 10 | Unlimited | Unlimited |
| Members | 3 | Unlimited | Unlimited | Unlimited |
| Redaction sessions kept | 1 day | 7 days | 30 days | 30 days |
| SSO and SCIM | | | Planned | Planned |

Overage above the included calls: $0.50 per 1,000 calls. Billing is not switched on yet: nothing is charged, and plan changes go through someet@extratunnel.ai. Card payments are a later step.

The free sandbox is stopped at its limits with `402 plan_limit`. Paid plans are metered, not stopped.

## Security notes

- API keys are stored as SHA-256 hashes and compared in constant time. Revoking a key takes effect on the next request.
- Console sessions use an HttpOnly, SameSite cookie; state-changing console requests also need an `x-et-csrf` header. Cookies are not accepted on `api.extratunnel.ai`.
- Sign-in and the public demo are rate limited per address and per IP.
- Logs and receipts hold types and counts, not private values.
