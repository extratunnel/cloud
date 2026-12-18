// SPDX-License-Identifier: AGPL-3.0-only
// SPDX-FileCopyrightText: 2026 ExtraTunnel (Someet Shende, Shivansh Dwivedi)
// Detection benchmark: precision and recall per entity type on the two labelled sets, plus speed.
// Writes BENCH.md. Run: node scripts/bench.ts
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { CORPUS, evaluate, precision, recall, type Score } from "../test/corpus.ts";
import { HOLDOUT } from "../test/holdout.ts";
import { detect } from "../src/detect/index.ts";

const MIN = 0.6; // the default policy's min_confidence
const run = (lines: string[]) => { const keep = [...CORPUS]; CORPUS.splice(0, CORPUS.length, ...lines); const r = evaluate((t) => detect(t, { minConfidence: MIN })); CORPUS.splice(0, CORPUS.length, ...keep); return r; };
const tuning = run([...CORPUS]);
const held = run(HOLDOUT);

const pct = (x: number) => (x * 100).toFixed(1) + "%";
function table(per: Record<string, Score>) {
  const rows = Object.entries(per).sort((a, b) => a[0].localeCompare(b[0]));
  return ["| Entity type | Labelled | Found right | Missed | Extra | Precision | Recall |", "|---|---:|---:|---:|---:|---:|---:|",
    ...rows.map(([t, s]) => `| ${t} | ${s.tp + s.fn} | ${s.tp} | ${s.fn} | ${s.fp} | ${pct(precision(s))} | ${pct(recall(s))} |`)].join("\n");
}

// speed: a 100 KB mixed document
const block = [...CORPUS, ...HOLDOUT].map((l) => l.replace(/\[\[[A-Z0-9_]+\|([\s\S]*?)\]\]/g, "$1")).join("\n");
let big = "";
while (big.length < 100_000) big += block + "\n";
detect(big);
const t0 = performance.now();
const reps = 5;
for (let i = 0; i < reps; i++) detect(big);
const ms = (performance.now() - t0) / reps;

const date = new Date().toISOString().slice(0, 10);
const md = `# Detection benchmark

Generated ${date} by \`node scripts/bench.ts\` (Node ${process.version}). Minimum confidence ${MIN} (the default policy).

A prediction counts as right when it has the same entity type as a label and covers at least half of it.
Both sets were written by the ExtraTunnel team with fictional people and published test numbers. They are
small and in-house, so read them as a regression check, not as an independent accuracy claim.

## Held-out set (${HOLDOUT.length} snippets, \`test/holdout.ts\`)

Written after the detector was tuned and kept out of tuning.

- **First run, before any change:** precision 95.7%, recall 91.8% (45 right, 2 extra, 4 missed). Misses were two
  ICD-10 codes in shorthand clinical notes ("Hx of COPD (J44.9)"), a sign-off name ("Signed, Grace …") and a
  French street address; the extras were "Austin" in "the Austin office" and an invoice date.
- **After general fixes** (clinical shorthand as medical context, "Signed" as a sign-off, number-first
  Romance addresses, no lone given name after "the/in/at"): precision ${pct(precision(held.total))}, recall ${pct(recall(held.total))}
  (${held.total.tp} right, ${held.total.fp} extra, ${held.total.fn} missed). The set was then used for tuning, so
  this second number is no longer a held-out result.

${table(held.per)}

## Tuning set (${CORPUS.length} snippets, \`test/corpus.ts\`, includes ${CORPUS.filter((l) => !l.includes("[[")).length} hard negatives)

Precision ${pct(precision(tuning.total))}, recall ${pct(recall(tuning.total))} (${tuning.total.tp} right, ${tuning.total.fp} extra, ${tuning.total.fn} missed). The detector
was tuned on this set, so these numbers are optimistic by construction.

${table(tuning.per)}

## Speed

${(big.length / 1000).toFixed(0)} KB of mixed text in ${ms.toFixed(1)} ms on this machine (${((big.length / 1e6) / (ms / 1000)).toFixed(2)} MB/s), single thread.

## Known limits

- Names come from word lists and context (titles, labels, greetings, sign-offs), not a language model.
  Unusual names with no cue can be missed; the desktop app's on-device model is not in the cloud build.
- A date is reported as DATE wherever it appears; the default policy lets DATE through, the HIPAA preset seals it.
- Numbers without a checksum (bank accounts, passports, member IDs) need a cue word nearby.
`;
writeFileSync(join(dirname(fileURLToPath(import.meta.url)), "..", "BENCH.md"), md);
console.log(`held-out P ${pct(precision(held.total))} R ${pct(recall(held.total))} | tuning P ${pct(precision(tuning.total))} R ${pct(recall(tuning.total))} | ${ms.toFixed(1)} ms / 100KB`);
