// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
import { test } from "node:test";
import assert from "node:assert/strict";
import * as V from "../src/detect/validators.ts";
import { detect } from "../src/detect/index.ts";
import { CORPUS, evaluate, precision, recall } from "./corpus.ts";
import { HOLDOUT } from "./holdout.ts";

test("checksum validators accept known-good and reject one-digit changes", () => {
  const cases: [(s: string) => boolean, string, string][] = [
    [V.card, "4111111111111111", "4111111111111112"],
    [V.iban, "DE89370400440532013000", "DE89370400440532013001"],
    [V.iban, "GB82WEST12345698765432", "GB82WEST12345698765433"],
    [V.inAadhaar, "234567890124", "234567890125"],
    [V.ukNhs, "9434765919", "9434765918"],
    [V.usSsn, "536228714", "000228714"],
    [V.ukNino, "AB123456C", "QQ123456C"],
    [V.esDni, "12345678Z", "12345678A"],
    [V.esNie, "X1234567L", "X1234567M"],
    [V.itCf, "RSSMRA85T10A562S", "RSSMRA85T10A562T"],
    [V.brCpf, "11144477735", "11144477736"],
    [V.caSin, "046454286", "046454287"],
    [V.auTfn, "123456782", "123456783"],
    [V.nlBsn, "111222333", "111222334"],
    [V.plPesel, "44051401359", "44051401358"],
    [V.sePersonnummer, "8112289874", "8112289875"],
    [V.sgNric, "S1234567D", "S1234567E"],
    [V.deSteuerId, "65929970489", "65929970488"],
    [V.aba, "021000021", "021000022"],
    [V.inPan, "ABCPE1234F", "ABCXE1234F"],
    [V.btcBase58, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2", "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN3"],
    [V.bech32, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdp"],
  ];
  for (const [fn, good, bad] of cases) {
    assert.equal(fn(good), true, `${fn.name} should accept ${good}`);
    assert.equal(fn(bad), false, `${fn.name} should reject ${bad}`);
  }
});

test("synchronous SHA-256 matches WebCrypto", async () => {
  for (const s of ["", "abc", "x".repeat(1000)]) {
    const want = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s)));
    assert.deepEqual(V.sha256(new TextEncoder().encode(s)), want);
  }
});

test("labelled tuning set: precision and recall at least 95%", () => {
  const r = evaluate((t) => detect(t, { minConfidence: 0.6 }));
  assert.ok(precision(r.total) >= 0.95, `precision ${precision(r.total)}: ${r.misses.join("; ")}`);
  assert.ok(recall(r.total) >= 0.95, `recall ${recall(r.total)}: ${r.misses.join("; ")}`);
});

test("held-out set: precision and recall at least 90%", () => {
  const keep = [...CORPUS];
  CORPUS.splice(0, CORPUS.length, ...HOLDOUT);
  try {
    const r = evaluate((t) => detect(t, { minConfidence: 0.6 }));
    assert.ok(precision(r.total) >= 0.9 && recall(r.total) >= 0.9, r.misses.join("; "));
  } finally { CORPUS.splice(0, CORPUS.length, ...keep); }
});

test("categories: PHI added to personal data in clinical text only", () => {
  const clinical = detect("Patient John Carter was admitted; diagnosis E11.9, call (415) 555-0100.");
  const name = clinical.find((e) => e.type === "PERSON_NAME")!;
  assert.ok(name.categories.includes("PHI"));
  const office = detect("Please call John Carter at (415) 555-0100 about the invoice.");
  assert.ok(!office.find((e) => e.type === "PERSON_NAME")!.categories.includes("PHI"));
  assert.deepEqual(detect("card 4111 1111 1111 1111")[0].categories.sort(), ["PCI", "PII"]);
  assert.deepEqual(detect("key sk-ant-api03-abcdefghijklmnopqrstuvwxyz012345")[0].categories, ["SECRET"]);
});

test("offsets point at the value and types filter works", () => {
  const t = "Mail priya@acme.io or call +44 20 7946 0958.";
  for (const e of detect(t)) assert.equal(t.slice(e.start, e.end), e.text);
  const only = detect(t, { types: ["PHONE_NUMBER"] });
  assert.deepEqual(only.map((e) => e.type), ["PHONE_NUMBER"]);
});

test("stand-ins and masks are not re-detected as secrets", () => {
  assert.equal(detect("token: tok_email_ab3k9x2m4q").filter((e) => e.type === "CREDENTIAL").length, 0);
  assert.equal(detect("password: ••••••••").length, 0);
});
