// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Labelled detection set. Each line marks real private values as [[TYPE|value]]; everything else must be
// left alone. Written for ExtraTunnel (not an independent benchmark): fictional people and test numbers
// only (Luhn-valid test cards, documentation IP ranges, published example IBANs).

export const CORPUS: string[] = [
  // ---------------- clinical
  "DISCHARGE SUMMARY\nPatient: [[PERSON_NAME|Maria Gonzalez]]   MRN: [[MEDICAL_RECORD_NUMBER|00482211]]   DOB: [[DATE_OF_BIRTH|03/14/1961]]",
  "Admitted [[DATE|2026-11-02]], discharged [[DATE|2026-11-06]]. Diagnosis: type 2 diabetes ([[ICD10_CODE|E11.9]]) and hypertension ([[ICD10_CODE|I10]]).",
  "Attending physician: Dr. [[PERSON_NAME|Samuel Okafor]]. Follow-up in clinic in two weeks.",
  "Contact daughter [[PERSON_NAME|Elena]] at [[PHONE_NUMBER|(415) 555-0132]] or [[EMAIL_ADDRESS|elena.gonzalez@example.com]].",
  "Home address: [[STREET_ADDRESS|1458 Mission Street, San Francisco, CA 94103]].",
  "Patient ID [[MEDICAL_RECORD_NUMBER|PT-7781203]] was seen in the emergency department for chest pain.",
  "Member ID: [[HEALTH_PLAN_ID|XKF449102]] (Blue Shield PPO). Prescribed metformin 500 mg twice daily.",
  "NHS number [[UK_NHS_NUMBER|943 476 5919]], date of birth [[DATE_OF_BIRTH|12 March 1984]], allergies: penicillin.",
  "Medicare number [[AU_MEDICARE|2123 45670 1]] for patient [[PERSON_NAME|Liam O'Connor]], diagnosis code [[ICD10_CODE|J45.909]].",
  "Medicare beneficiary [[HEALTH_PLAN_ID|1EG4TE5MK73]] was discharged home with oxygen.",
  // ---------------- payments
  "Hi team, customer [[PERSON_NAME|Priya Raman]] disputes a charge on card [[CREDIT_CARD|4111 1111 1111 1111]] exp [[CARD_EXPIRY|09/28]] CVV [[CARD_CVV|381]].",
  "Refund to IBAN [[IBAN|DE89 3704 0044 0532 0130 00]], SWIFT [[SWIFT_BIC|DEUTDEFF]].",
  "Card on file: [[CREDIT_CARD|5555555555554444]]. Billing ZIP [[POSTAL_CODE|94107]].",
  "Amex [[CREDIT_CARD|3782 822463 10005]] was declined twice yesterday.",
  "Please wire to account [[BANK_ACCOUNT|004812339]] routing [[ROUTING_NUMBER|021000021]].",
  "GB IBAN for the supplier: [[IBAN|GB82WEST12345698765432]].",
  "Pay to [[IN_UPI_ID|priya.r@okaxis]] before Friday.",
  "Send the deposit to [[CRYPTO_ADDRESS|0x52908400098527886E0F7030069857D2E4169EE7]] once signed.",
  "Old wallet: [[CRYPTO_ADDRESS|1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2]].",
  "Total due is $4,120.55 on invoice [[REFERENCE_NUMBER|INV-2026-00123]], payable within 30 days.",
  // ---------------- government IDs
  "SSN [[US_SSN|536-22-8714]] on the W-2 does not match payroll.",
  "Her social security number is [[US_SSN|219-09-9999]].",
  "ITIN [[US_ITIN|912-71-1234]] was issued last year.",
  "Employer EIN [[TAX_ID|12-3456789]] appears on the 1099.",
  "UK National Insurance number [[UK_NINO|AB 12 34 56 C]] for the new hire.",
  "Aadhaar [[IN_AADHAAR|2345 6789 0124]] and PAN [[IN_PAN|ABCPE1234F]] were submitted for KYC.",
  "DNI [[ES_DNI|12345678Z]], NIE [[ES_NIE|X1234567L]].",
  "Codice fiscale: [[IT_FISCAL_CODE|RSSMRA85T10A562S]].",
  "Steuer-ID [[DE_TAX_ID|65929970489]] laut Lohnsteuerbescheinigung.",
  "BSN [[NL_BSN|111222333]] staat op het formulier.",
  "PESEL [[PL_PESEL|44051401359]] wpisany w umowie.",
  "Personnummer [[SE_PERSONNUMMER|811228-9874]] saknas i ansökan.",
  "CPF [[BR_CPF|111.444.777-35]] do cliente.",
  "SIN [[CA_SIN|046 454 286]] for the T4 slip.",
  "TFN [[AU_TFN|123 456 782]] for the payroll setup.",
  "NRIC [[SG_NRIC|S1234567D]] on the tenancy agreement.",
  "Passport number [[PASSPORT_NUMBER|X1234567]], expires 2031.",
  "Driver's licence [[DRIVER_LICENSE|D1234-56789-01234]] was scanned at check-in.",
  "VAT number [[TAX_ID|DE123456789]] for the German entity.",
  // ---------------- contact and identity
  "Call me on [[PHONE_NUMBER|+44 20 7946 0958]] or WhatsApp [[PHONE_NUMBER|+91 98765 43210]].",
  "My name is [[PERSON_NAME|Daniel Weber]] and I live at [[STREET_ADDRESS|22 Baker Street, London, NW1 6XE]].",
  "From: [[PERSON_NAME|Hannah Schmidt]] <[[EMAIL_ADDRESS|hannah.schmidt@contoso.de]]>",
  "Dear [[PERSON_NAME|Mr. Tanaka]], thank you for your order.",
  "Regards,\n[[PERSON_NAME|Olivia Bennett]]\nHead of Claims",
  "Ms. [[PERSON_NAME|Chioma Okeke]] will join the call from Lagos.",
  "Reach [[PERSON_NAME|Arjun Mehta]] at [[EMAIL_ADDRESS|arjun@finch.io]] about the renewal.",
  "Tel. [[PHONE_NUMBER|030 1234567]], Fax [[PHONE_NUMBER|030 1234568]].",
  "Ship to [[STREET_ADDRESS|500 Oracle Parkway, Redwood City, CA 94065]].",
  "Customer number [[CUSTOMER_ID|88120034]] asked to close the account.",
  "Server [[IP_ADDRESS|203.0.113.42]] and device [[MAC_ADDRESS|3C:22:FB:9A:10:7E]] were flagged.",
  "Login from [[IP_ADDRESS|2001:db8:85a3::8a2e:370:7334]] at 02:14 UTC.",
  "Applicant: [[PERSON_NAME|Sofia Rossi]], born on [[DATE_OF_BIRTH|1990-07-21]].",
  "HR note: [[PERSON_NAME|James Whitaker]] (employee no [[CUSTOMER_ID|E-20931]]) starts Monday.",
  // ---------------- secrets
  "OPENAI_API_KEY=[[API_KEY|sk-proj-abc123DEF456ghi789JKL012mno345PQR]]",
  "aws_access_key_id = [[API_KEY|AKIAIOSFODNN7EXAMPLE]]",
  "DATABASE_URL=postgres://admin:[[PASSWORD|S3cr3tPa55]]@db.internal.acme.io:5432/prod",
  "export GITHUB_TOKEN=[[API_KEY|ghp_16C7e42F292c6912E7710c838347Ae178B4a]]",
  "stripe.api_key = '[[API_KEY|sk_live_51H8xYzAbCdEfGhIjKlMnOpQr]]'",
  "ANTHROPIC_API_KEY=[[API_KEY|sk-ant-api03-Xy7Kp2Lm9Qr4St6Uv8Wx0Yz1Ab3Cd5Ef]]",
  "SLACK_BOT_TOKEN=[[API_KEY|xoxb-2048-4096-AbCdEfGhIjKlMnOp]]",
  "Authorization: Bearer [[JWT|eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U]]",
  "[[PRIVATE_KEY|-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7\n-----END PRIVATE KEY-----]]",
  "The wifi password is [[PASSWORD|Tr0ub4dor&3]] for guests.",
  "client_secret: \"[[CREDENTIAL|9f8e7d6c5b4a39281706f5e4d3c2b1a0Zx]]\"",
  // ---------------- hard negatives (nothing to find)
  "Order #[[REFERENCE_NUMBER|48213]] shipped on time and the SKU 4011 is back in stock.",
  "Version 4.2.1 fixes the crash; see build 20261201 for details.",
  "Mark the task as done. Will you send the draft? May I help with anything else?",
  "Meeting moved to room 204 at 3pm; bring the Q3 numbers.",
  "The service listens on port 8080 and logs to /var/log/app.log.",
  "Commit 9fceb02d0ae598e95dc970b74767f19372d61af8 added the migration.",
  "Request id 7d9f3c1e-2b4a-4c6d-8e0f-1a2b3c4d5e6f returned HTTP 503.",
  "We grew revenue 18% to 2.4 million in 2025 across 14 countries.",
  "Use the Python SDK with FastAPI and deploy on Kubernetes behind Nginx.",
  "The sample size was 1200 and the p-value was 0.031.",
  "Grace period ends after 14 days; Hope Street office stays closed.",
  "Our London and Paris teams will meet in Berlin next spring.",
  "Tracking number [[REFERENCE_NUMBER|1Z999AA10123456784]] shows the parcel in transit.",
  "Pi is roughly 3.14159 and e is about 2.71828.",
  "Call the API with limit=50 and offset=100 to page through results.",
  "The model scored 87.5 on the benchmark, up from 82.1.",
  "Apple, Google and Microsoft announced new AI features this week.",
  "Set temperature to 0.2 and max_tokens to 1024 for this prompt.",
  "ISBN 978-0-306-40615-7 is the second edition.",
  "Flight BA 117 departs at 18:25 from gate 22.",
];

export interface Label { type: string; start: number; end: number; text: string }

export function parseLine(line: string): { text: string; labels: Label[] } {
  let text = "";
  const labels: Label[] = [];
  const rx = /\[\[([A-Z0-9_]+)\|([\s\S]*?)\]\]/g;
  let last = 0;
  for (let m; (m = rx.exec(line)); ) {
    text += line.slice(last, m.index);
    const start = text.length;
    text += m[2];
    labels.push({ type: m[1], start, end: text.length, text: m[2] });
    last = m.index + m[0].length;
  }
  text += line.slice(last);
  return { text, labels };
}

export interface Score { tp: number; fp: number; fn: number }

/** A prediction counts when it overlaps a label of the same type by at least half of the label. */
export function evaluate(detectFn: (t: string) => { type: string; start: number; end: number }[]) {
  const per: Record<string, Score> = {};
  const misses: string[] = [];
  const s = (t: string) => (per[t] ||= { tp: 0, fp: 0, fn: 0 });
  for (const line of CORPUS) {
    const { text, labels } = parseLine(line);
    const preds = detectFn(text);
    const used = new Set<number>();
    for (const l of labels) {
      const i = preds.findIndex((p, k) => !used.has(k) && p.type === l.type && Math.min(p.end, l.end) - Math.max(p.start, l.start) >= (l.end - l.start) / 2);
      if (i >= 0) { used.add(i); s(l.type).tp++; } else { s(l.type).fn++; misses.push(`missed ${l.type} "${l.text}"`); }
    }
    // places are reported but allowed by the default policy ("our London team"), so they are not scored here
    preds.forEach((p, k) => { if (!used.has(k) && p.type !== "LOCATION") { s(p.type).fp++; misses.push(`extra ${p.type} "${text.slice(p.start, p.end)}"`); } });
  }
  const tot = Object.values(per).reduce((a, x) => ({ tp: a.tp + x.tp, fp: a.fp + x.fp, fn: a.fn + x.fn }), { tp: 0, fp: 0, fn: 0 });
  return { per, total: tot, misses };
}

export const precision = (x: Score) => (x.tp + x.fp ? x.tp / (x.tp + x.fp) : 1);
export const recall = (x: Score) => (x.tp + x.fn ? x.tp / (x.tp + x.fn) : 1);
