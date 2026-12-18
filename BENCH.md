# Detection benchmark

Generated 2026-12-14 by `node scripts/bench.ts` (Node v22.23.2). Minimum confidence 0.6 (the default policy).

A prediction counts as right when it has the same entity type as a label and covers at least half of it.
Both sets were written by the ExtraTunnel team with fictional people and published test numbers. They are
small and in-house, so read them as a regression check, not as an independent accuracy claim.

## Held-out set (40 snippets, `test/holdout.ts`)

Written after the detector was tuned and kept out of tuning.

- **First run, before any change:** precision 95.7%, recall 91.8% (45 right, 2 extra, 4 missed). Misses were two
  ICD-10 codes in shorthand clinical notes ("Hx of COPD (J44.9)"), a sign-off name ("Signed, Grace …") and a
  French street address; the extras were "Austin" in "the Austin office" and an invoice date.
- **After general fixes** (clinical shorthand as medical context, "Signed" as a sign-off, number-first
  Romance addresses, no lone given name after "the/in/at"): precision 98.1%, recall 100.0%
  (51 right, 1 extra, 0 missed). The set was then used for tuning, so
  this second number is no longer a held-out result.

| Entity type | Labelled | Found right | Missed | Extra | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| API_KEY | 3 | 3 | 0 | 0 | 100.0% | 100.0% |
| BR_CPF | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| CARD_CVV | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| CREDENTIAL | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| CREDIT_CARD | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| CRYPTO_ADDRESS | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| DATE | 2 | 2 | 0 | 1 | 66.7% | 100.0% |
| DATE_OF_BIRTH | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| EMAIL_ADDRESS | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| HEALTH_PLAN_ID | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| IBAN | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| ICD10_CODE | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| IN_AADHAAR | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| IN_PAN | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| IP_ADDRESS | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| MAC_ADDRESS | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| MEDICAL_RECORD_NUMBER | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| ORGANIZATION | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| PASSPORT_NUMBER | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| PASSWORD | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| PERSON_NAME | 11 | 11 | 0 | 0 | 100.0% | 100.0% |
| PHONE_NUMBER | 4 | 4 | 0 | 0 | 100.0% | 100.0% |
| STREET_ADDRESS | 3 | 3 | 0 | 0 | 100.0% | 100.0% |
| SWIFT_BIC | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| UK_NINO | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| US_SSN | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| USERNAME | 1 | 1 | 0 | 0 | 100.0% | 100.0% |

## Tuning set (84 snippets, `test/corpus.ts`, includes 18 hard negatives)

Precision 100.0%, recall 100.0% (92 right, 0 extra, 0 missed). The detector
was tuned on this set, so these numbers are optimistic by construction.

| Entity type | Labelled | Found right | Missed | Extra | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|
| API_KEY | 6 | 6 | 0 | 0 | 100.0% | 100.0% |
| AU_MEDICARE | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| AU_TFN | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| BANK_ACCOUNT | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| BR_CPF | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| CA_SIN | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| CARD_CVV | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| CARD_EXPIRY | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| CREDENTIAL | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| CREDIT_CARD | 3 | 3 | 0 | 0 | 100.0% | 100.0% |
| CRYPTO_ADDRESS | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| CUSTOMER_ID | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| DATE | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| DATE_OF_BIRTH | 3 | 3 | 0 | 0 | 100.0% | 100.0% |
| DE_TAX_ID | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| DRIVER_LICENSE | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| EMAIL_ADDRESS | 3 | 3 | 0 | 0 | 100.0% | 100.0% |
| ES_DNI | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| ES_NIE | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| HEALTH_PLAN_ID | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| IBAN | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| ICD10_CODE | 3 | 3 | 0 | 0 | 100.0% | 100.0% |
| IN_AADHAAR | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| IN_PAN | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| IN_UPI_ID | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| IP_ADDRESS | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| IT_FISCAL_CODE | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| JWT | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| MAC_ADDRESS | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| MEDICAL_RECORD_NUMBER | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| NL_BSN | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| PASSPORT_NUMBER | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| PASSWORD | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| PERSON_NAME | 13 | 13 | 0 | 0 | 100.0% | 100.0% |
| PHONE_NUMBER | 5 | 5 | 0 | 0 | 100.0% | 100.0% |
| PL_PESEL | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| POSTAL_CODE | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| PRIVATE_KEY | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| REFERENCE_NUMBER | 3 | 3 | 0 | 0 | 100.0% | 100.0% |
| ROUTING_NUMBER | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| SE_PERSONNUMMER | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| SG_NRIC | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| STREET_ADDRESS | 3 | 3 | 0 | 0 | 100.0% | 100.0% |
| SWIFT_BIC | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| TAX_ID | 2 | 2 | 0 | 0 | 100.0% | 100.0% |
| UK_NHS_NUMBER | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| UK_NINO | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| US_ITIN | 1 | 1 | 0 | 0 | 100.0% | 100.0% |
| US_SSN | 2 | 2 | 0 | 0 | 100.0% | 100.0% |

## Speed

103 KB of mixed text in 29.2 ms on this machine (3.53 MB/s), single thread.

## Known limits

- Names come from word lists and context (titles, labels, greetings, sign-offs), not a language model.
  Unusual names with no cue can be missed; the desktop app's on-device model is not in the cloud build.
- A date is reported as DATE wherever it appears; the default policy lets DATE through, the HIPAA preset seals it.
- Numbers without a checksum (bank accounts, passports, member IDs) need a cue word nearby.
