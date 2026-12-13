import { expect, test } from "@playwright/test";

import { axeCounts, openAs, type Role, routes, type Theme } from "./support";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

// Ratcheting axe scan (issue #287). Counts are violating nodes per rule for each (role, theme, route) combination,
// recorded on Chromium. A new rule or more nodes fails; fewer nodes also fails on Chromium so the baseline is tightened.
// Firefox runs the same scans and attaches the result, but never owns the baseline (engine differences in contrast
// and in the accessibility tree are expected). Regenerate: UPDATE_A11Y_AXE_BASELINE=1 npx playwright test a11y-axe
// --project=chromium && node e2e/merge-baselines.mjs
const baselinePath = join(__dirname, "baselines", "axe.json");
const candidateDir = `${join(__dirname, "..", "test-results", "axe-candidates")}/`;
const baseline: { counts: Record<string, Record<string, number>> } = JSON.parse(readFileSync(baselinePath, "utf8"));
const update = process.env.UPDATE_A11Y_AXE_BASELINE === "1";

const combos: { role: Role; theme: Theme }[] = [
  { role: "admin", theme: "light" },
  { role: "admin", theme: "dark" },
  { role: "analyst", theme: "light" },
];

for (const { role, theme } of combos) {
  for (const route of routes()) {
    test(`axe wcag2.2 aa: ${role} ${theme} ${route}`, async ({ page }, info) => {
      await page.emulateMedia({ reducedMotion: "reduce" }); // stabilises contrast sampling; reduced motion itself is a known defect
      await openAs(page, route, { role, theme });
      const found = await axeCounts(page);
      const key = `${role}|${theme}|${route}`;
      await info.attach("axe-counts.json", {
        body: JSON.stringify({ key, found }, null, 2),
        contentType: "application/json",
      });
      if (update) {
        mkdirSync(candidateDir, { recursive: true });
        writeFileSync(`${candidateDir}${Buffer.from(key).toString("hex")}.json`, JSON.stringify({ key, found }));
        return;
      }
      const known = baseline.counts[key] ?? {};
      const worse = Object.entries(found)
        .filter(([rule, n]) => n > (known[rule] ?? 0))
        .map(([rule, n]) => `${rule}: ${n} > ${known[rule] ?? 0}`);
      expect(worse, `new or more axe violations on ${key} (fix them; do not raise the baseline)`).toEqual([]);
      if (info.project.name !== "chromium") return;
      const better = Object.entries(known)
        .filter(([rule, n]) => (found[rule] ?? 0) < n)
        .map(([rule, n]) => `${rule}: ${found[rule] ?? 0} < ${n}`);
      expect(better, `violations went away on ${key}: tighten the baseline (UPDATE_A11Y_AXE_BASELINE=1)`).toEqual([]);
    });
  }
}
