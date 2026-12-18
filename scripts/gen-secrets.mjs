// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Generate MASTER_KEY and RECEIPT_SIGNING_KEY without printing them.
//   node scripts/gen-secrets.mjs dev            -> writes .dev.vars (local only, git-ignored) with DEV=1
//   node scripts/gen-secrets.mjs put            -> pipes fresh values into `wrangler secret put` for the deployed Worker
// Keep MASTER_KEY stable once data exists: replacing it makes stored vault data and provider keys unreadable.
import { writeFileSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { webcrypto as crypto } from "node:crypto";

const b64 = (u8) => Buffer.from(u8).toString("base64");
const master = b64(crypto.getRandomValues(new Uint8Array(32)));
const kp = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
const signing = b64(new Uint8Array(await crypto.subtle.exportKey("pkcs8", kp.privateKey)));

const mode = process.argv[2];
if (mode === "dev") {
  if (existsSync(".dev.vars") && !process.argv.includes("--force")) { console.log(".dev.vars exists; keeping it (pass --force to replace)."); process.exit(0); }
  writeFileSync(".dev.vars", `DEV=1\nMASTER_KEY=${master}\nRECEIPT_SIGNING_KEY=${signing}\n`, { mode: 0o600 });
  console.log("Wrote .dev.vars (values not shown).");
} else if (mode === "put") {
  const only = process.argv.slice(3).filter((a) => !a.startsWith("--"));
  for (const [name, value] of [["MASTER_KEY", master], ["RECEIPT_SIGNING_KEY", signing]]) {
    if (only.length && !only.includes(name)) continue;
    const r = spawnSync("npx", ["--yes", "wrangler@4", "secret", "put", name], { input: value, stdio: ["pipe", "inherit", "inherit"] });
    if (r.status !== 0) { console.error(`Setting ${name} failed.`); process.exit(1); }
    console.log(`Set ${name} (value not shown).`);
  }
} else {
  console.log("Usage: node scripts/gen-secrets.mjs dev|put [MASTER_KEY] [RECEIPT_SIGNING_KEY]");
}
