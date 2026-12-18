// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Detector tuning loop on the benchmark's dev splits and industry set only (never the held-out rows).
// Same leak rule as bench/harness.py: a labelled span leaks if any letter or digit in it is left unmasked.
//   node scripts/detect-dev.mjs [--show CAT] [--n 15]
import { readFileSync } from "node:fs";
import { detect } from "../src/detect/index.ts";
const B = new URL("../../bench/bench/data/", import.meta.url) // extratunnel/bench cloned next to this repository;
const SETS = ["adversarial_dev", "ai4privacy_500k_dev", "gretel_finance_dev", "nemotron_pii_dev", "industry_heldout"];
const DIRECT = new Set(["PERSON", "USERNAME", "ORG", "LOCATION", "ADDRESS", "EMAIL", "PHONE", "GOV_ID", "FINANCIAL_ID", "OTHER_ID", "SECRET", "NETWORK", "CRYPTO"]);
const args = process.argv.slice(2), show = args.includes("--show") ? args[args.indexOf("--show") + 1] : null, N = args.includes("--n") ? +args[args.indexOf("--n") + 1] : 15;
const only = args.includes("--set") ? args[args.indexOf("--set") + 1] : null;
const alnum = /[\p{L}\p{N}]/u, TOKEN = /[\p{L}\p{N}]+/gu;
let ms = 0;
const total = {};
const misses = [];
for (const set of SETS) {
  if (only && !set.startsWith(only)) continue;
  const docs = readFileSync(new URL(set + ".jsonl", B), "utf8").trim().split("\n").map((l) => JSON.parse(l));
  const agg = { spans: 0, leaks: 0, direct: 0, dleaks: 0, np: 0, over: 0, cat: {} };
  for (const d of docs) {
    const t0 = performance.now();
    const ents = detect(d.text, { minConfidence: 0.6, mode: process.env.ET_MODE || "smart" });
    ms += performance.now() - t0;
    const m = new Uint8Array(d.text.length), g = new Uint8Array(d.text.length);
    for (const e of ents) m.fill(1, e.start, e.end);
    for (const s of d.spans) {
      g.fill(1, s.start, s.end);
      let tot = 0, hit = 0;
      for (let i = s.start; i < s.end; i++) if (alnum.test(d.text[i])) { tot++; hit += m[i]; }
      if (!tot) continue;
      const leak = hit < tot, cat = s.cat || "OTHER";
      agg.spans++; agg.leaks += leak;
      if (DIRECT.has(cat)) { agg.direct++; agg.dleaks += leak; }
      const c = (agg.cat[cat] ||= { n: 0, l: 0 }); c.n++; c.l += leak;
      const tc = (total[cat] ||= { n: 0, l: 0 }); tc.n++; tc.l += leak;
      if (leak && (!show || show === cat)) misses.push({ set, cat, label: s.label, v: d.text.slice(s.start, s.end), ctx: d.text.slice(Math.max(0, s.start - 40), s.end + 25).replace(/\n/g, "⏎") });
    }
    for (const t of d.text.matchAll(TOKEN)) {
      const a = t.index, b = a + t[0].length;
      if (g.subarray(a, b).some((x) => x)) continue;
      agg.np++; if (m.subarray(a, b).some((x) => x)) agg.over++;
    }
  }
  const pc = (a, b) => (b ? ((100 * a) / b).toFixed(1) : "-");
  console.log(`${set.padEnd(22)} direct leak ${pc(agg.dleaks, agg.direct).padStart(5)}%  all leak ${pc(agg.leaks, agg.spans).padStart(5)}%  over-mask ${pc(agg.over, agg.np)}%  ` +
    Object.entries(agg.cat).sort().map(([k, v]) => `${k}:${pc(v.l, v.n)}`).join(" "));
}
console.log("by category (all sets): " + Object.entries(total).sort((a, b) => b[1].l - a[1].l).map(([k, v]) => `${k} ${v.l}/${v.n}`).join(", "));
console.log(`detect time ${ms.toFixed(0)} ms`);
if (show) for (const x of misses.sort(() => Math.random() - 0.5).slice(0, N)) console.log(`  [${x.set.slice(0, 8)} ${x.label}] ${JSON.stringify(x.v)}  …${x.ctx}…`);
