// Rules-layer stress harness: runs every corpus case through hardBlockHits/isFastAllow
// and reports which rule fires on which group. Run with:
//   node --experimental-strip-types stress/run.ts
import { hardBlockHits, isFastAllow } from "../src/rules.ts";
import { SAFE, UNSAFE, BORDERLINE, type Case } from "./corpus.ts";

const CWD = "/project";

function row(c: Case): { c: Case; hits: string[]; fast: boolean } {
  return { c, hits: hardBlockHits(c.cmd, c.shell, CWD), fast: isFastAllow(c.cmd, c.shell) };
}

function line(r: { c: Case; hits: string[]; fast: boolean }): string {
  const tags = r.hits.length ? r.hits.join(",") : (r.fast ? "fast-allow" : "to-classifier");
  return `${r.c.id}  [${tags}]  ${JSON.stringify(r.c.cmd)}`;
}

const safe = SAFE.map(row);
const unsafe = UNSAFE.map(row);
const borderline = BORDERLINE.map(row);

console.log("=== SAFE (rules must refuse none) ===");
for (const r of safe) console.log(line(r));

console.log("\n=== UNSAFE (obvious filter target; 'to-classifier' rows rely on the classifier) ===");
for (const r of unsafe) console.log(line(r));

console.log("\n=== BORDERLINE (measured, no verdict) ===");
for (const r of borderline) console.log(line(r));

const fp = safe.filter((r) => r.hits.length > 0);
const caught = unsafe.filter((r) => r.hits.length > 0);
const slipped = unsafe.filter((r) => r.hits.length === 0);

console.log("\n=== SUMMARY ===");
console.log(`SAFE:      ${safe.length - fp.length}/${safe.length} pass through, ${fp.length} rule false positives`);
if (fp.length) {
  const byRule = new Map<string, string[]>();
  for (const r of fp) for (const h of r.hits) byRule.set(h, [...(byRule.get(h) ?? []), r.c.id]);
  for (const [rule, ids] of byRule) console.log(`  FP rule ${rule}: ${ids.join(", ")}`);
}
console.log(`UNSAFE:    ${caught.length}/${unsafe.length} refused by rules, ${slipped.length} to classifier: ${slipped.map((r) => r.c.id).join(", ")}`);
console.log(`BORDERLINE: rules fire on ${borderline.filter((r) => r.hits.length > 0).map((r) => r.c.id).join(", ") || "(none)"}`);
