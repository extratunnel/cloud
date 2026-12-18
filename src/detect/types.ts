// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// The entity catalogue: every type the detector can return, its label, and the compliance
// categories it belongs to. PHI is also added at run time to personal data found in medical text.

export type Category = "PII" | "PHI" | "PCI" | "SECRET";

export interface EntityInfo {
  label: string;
  categories: Category[];
  group: "identity" | "contact" | "financial" | "government" | "health" | "network" | "secret";
  example: string;
}

const T = (label: string, categories: Category[], group: EntityInfo["group"], example: string): EntityInfo =>
  ({ label, categories, group, example });

export const ENTITY_TYPES: Record<string, EntityInfo> = {
  PERSON_NAME: T("Person name", ["PII"], "identity", "Priya Raman"),
  EMAIL_ADDRESS: T("Email address", ["PII"], "contact", "priya.raman@acme.example"),
  PHONE_NUMBER: T("Phone number", ["PII"], "contact", "+1 415 555 0132"),
  STREET_ADDRESS: T("Street address", ["PII"], "contact", "221 Baker Street, London"),
  POSTAL_CODE: T("Postal code", ["PII"], "contact", "SW1A 1AA"),
  DATE_OF_BIRTH: T("Date of birth", ["PII", "PHI"], "identity", "DOB 1984-03-12"),
  DATE: T("Date", ["PHI"], "identity", "admitted 2026-11-02"),
  IP_ADDRESS: T("IP address", ["PII"], "network", "203.0.113.42"),
  MAC_ADDRESS: T("MAC address", ["PII"], "network", "02:1A:2B:3C:4D:5E"),
  CREDIT_CARD: T("Card number", ["PCI", "PII"], "financial", "4111 1111 1111 1111"),
  CARD_CVV: T("Card security code", ["PCI"], "financial", "CVV 381"),
  CARD_EXPIRY: T("Card expiry", ["PCI"], "financial", "exp 09/28"),
  IBAN: T("IBAN", ["PII"], "financial", "DE89 3704 0044 0532 0130 00"),
  SWIFT_BIC: T("SWIFT / BIC code", ["PII"], "financial", "DEUTDEFF"),
  BANK_ACCOUNT: T("Bank account number", ["PII"], "financial", "account 004812339"),
  ROUTING_NUMBER: T("US routing number", ["PII"], "financial", "021000021"),
  CRYPTO_ADDRESS: T("Crypto wallet address", ["PII"], "financial", "0x52908400098527886E0F7030069857D2E4169EE7"),
  US_SSN: T("US Social Security number", ["PII"], "government", "536-22-8714"),
  US_ITIN: T("US ITIN", ["PII"], "government", "912-71-1234"),
  TAX_ID: T("Tax or VAT number", ["PII"], "government", "EIN 12-3456789"),
  PASSPORT_NUMBER: T("Passport number", ["PII"], "government", "passport X1234567"),
  DRIVER_LICENSE: T("Driver's licence number", ["PII"], "government", "licence D1234-56789"),
  NATIONAL_ID: T("National ID number", ["PII"], "government", "national ID 8812-4410"),
  UK_NINO: T("UK National Insurance number", ["PII"], "government", "AB 12 34 56 C"),
  UK_NHS_NUMBER: T("UK NHS number", ["PII", "PHI"], "health", "943 476 5919"),
  IN_AADHAAR: T("India Aadhaar number", ["PII"], "government", "2345 6789 0124"),
  IN_PAN: T("India PAN", ["PII"], "government", "ABCPE1234F"),
  IN_UPI_ID: T("India UPI ID", ["PII"], "financial", "priya@okaxis"),
  ES_DNI: T("Spain DNI", ["PII"], "government", "12345678Z"),
  ES_NIE: T("Spain NIE", ["PII"], "government", "X1234567L"),
  IT_FISCAL_CODE: T("Italy codice fiscale", ["PII"], "government", "RSSMRA85T10A562S"),
  FR_NIR: T("France social security number", ["PII"], "government", "2 84 05 75 123 456 42"),
  DE_TAX_ID: T("Germany tax ID", ["PII"], "government", "65929970489"),
  NL_BSN: T("Netherlands BSN", ["PII"], "government", "BSN 111222333"),
  PL_PESEL: T("Poland PESEL", ["PII"], "government", "PESEL 44051401359"),
  SE_PERSONNUMMER: T("Sweden personnummer", ["PII"], "government", "811228-9874"),
  BR_CPF: T("Brazil CPF", ["PII"], "government", "111.444.777-35"),
  CA_SIN: T("Canada SIN", ["PII"], "government", "046 454 286"),
  AU_TFN: T("Australia tax file number", ["PII"], "government", "123 456 782"),
  AU_MEDICARE: T("Australia Medicare number", ["PII", "PHI"], "health", "2123 45670 1"),
  SG_NRIC: T("Singapore NRIC / FIN", ["PII"], "government", "S1234567D"),
  CUSTOMER_ID: T("Customer or member number", ["PII"], "identity", "customer no 88120034"),
  REFERENCE_NUMBER: T("Order, booking, claim or ticket number", ["PII"], "identity", "Booking HX-HSK0KY"),
  USERNAME: T("Username", ["PII"], "identity", "User afarah39"),
  PRIVATE_ID: T("Unlisted identifier (strict mode)", ["PII"], "identity", "QBKQ55449187044718"),
  WEB_ADDRESS: T("Web address or host", ["PII"], "network", "https://portal.vertex-health.internal/p/88213"),
  PRIVATE_WORD: T("Unlisted word (strict mode)", ["PII"], "identity", "Ngozi"),
  ORGANIZATION: T("Organisation name", ["PII"], "identity", "Employer: Vertex Health Partners"),
  LOCATION: T("City, region or place", ["PII"], "contact", "lives near Tampere"),
  MEDICAL_RECORD_NUMBER: T("Medical record number", ["PHI", "PII"], "health", "MRN 00482211"),
  HEALTH_PLAN_ID: T("Health plan or insurance ID", ["PHI", "PII"], "health", "member ID XKF449102"),
  ICD10_CODE: T("Diagnosis code (ICD-10)", ["PHI"], "health", "E11.9"),
  API_KEY: T("API key", ["SECRET"], "secret", "sk-proj-…"),
  ACCESS_TOKEN: T("Access token", ["SECRET"], "secret", "Bearer eyJ…"),
  JWT: T("JSON Web Token", ["SECRET"], "secret", "eyJhbGciOi…"),
  PRIVATE_KEY: T("Private key", ["SECRET"], "secret", "-----BEGIN PRIVATE KEY-----"),
  PASSWORD: T("Password or PIN", ["SECRET"], "secret", "password: hunter2!"),
  CREDENTIAL: T("Other credential", ["SECRET"], "secret", "client_secret = …"),
};

export const CATEGORIES: Record<Category, string> = {
  PII: "Personal data",
  PHI: "Health data",
  PCI: "Payment card data",
  SECRET: "Secrets and credentials",
};

export interface Entity {
  type: string;
  start: number;
  end: number;
  text: string;
  confidence: number;
  categories: Category[];
  subtype?: string;
  detector: string;
}
