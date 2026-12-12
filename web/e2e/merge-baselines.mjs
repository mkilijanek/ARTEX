// Merges the per-test candidates written by `UPDATE_A11Y_AXE_BASELINE=1 playwright test a11y-axe --project=chromium`
// into e2e/baselines/axe.json (sorted keys, so the diff is reviewable).
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const dir = fileURLToPath(new URL("../test-results/axe-candidates/", import.meta.url));
const out = fileURLToPath(new URL("./baselines/axe.json", import.meta.url));
const counts = {};
for (const f of readdirSync(dir)) {
  const { key, found } = JSON.parse(readFileSync(dir + f, "utf8"));
  if (Object.keys(found).length > 0) counts[key] = found;
}
const sorted = Object.fromEntries(
  Object.keys(counts)
    .sort()
    .map((k) => [k, counts[k]]),
);
writeFileSync(
  out,
  `${JSON.stringify({ version: 1, tags: ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"], engine: "chromium", counts: sorted }, null, 2)}\n`,
);
// Keep the committed file in the shape `biome ci` expects, so a regeneration cannot break the existing web job.
execFileSync(fileURLToPath(new URL("../node_modules/.bin/biome", import.meta.url)), ["format", "--write", out], {
  stdio: "ignore",
});
console.log(`wrote ${Object.keys(sorted).length} combinations with violations to ${out}`);
