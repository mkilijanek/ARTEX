import { expect, test } from "@playwright/test";

import { openAs, routes } from "./support";
import { readFileSync } from "node:fs";
import { join } from "node:path";

// WCAG 1.4.4 (resize text 200%) and 1.4.10 (reflow) approximation. Playwright has no browser zoom, so the CSS viewport a
// user would get is used instead: 1280x720 at 200% zoom = 640x360 CSS px; 1280x1024 at 400% = 320x256 CSS px. The check
// is "no page-level horizontal scroll" (document wider than the viewport). It cannot tell a two-dimensional scroll that
// the criterion allows (data tables, maps) from one it does not, so this is a ratchet over a recorded list, not a verdict.
const baseline: { overflow: Record<string, string[]> } = JSON.parse(
  readFileSync(join(__dirname, "baselines", "reflow.json"), "utf8"),
);
const update = process.env.UPDATE_A11Y_REFLOW_BASELINE === "1";
const viewports = [
  { name: "200pct", width: 640, height: 360 },
  { name: "400pct", width: 320, height: 256 },
] as const;

for (const vp of viewports) {
  for (const route of routes()) {
    test(`reflow ${vp.name} (${vp.width}px): ${route}`, async ({ page }, info) => {
      await page.setViewportSize({ width: vp.width, height: vp.height });
      await openAs(page, route);
      const overflow = await page.evaluate(
        () => document.documentElement.scrollWidth - document.documentElement.clientWidth,
      );
      const key = `${vp.name}`;
      const known = (baseline.overflow[key] ?? []).includes(route);
      await info.attach("overflow.json", {
        body: JSON.stringify({ route, overflowPx: overflow }),
        contentType: "application/json",
      });
      if (update) {
        console.log(`REFLOW ${key} ${route} ${overflow > 1 ? "overflow" : "ok"}`);
        return;
      }
      if (overflow > 1)
        expect(known, `new horizontal overflow of ${overflow}px on ${route} at ${vp.width}px`).toBe(true);
      else if (info.project.name === "chromium")
        expect(known, `${route} no longer overflows at ${vp.width}px: remove it from e2e/baselines/reflow.json`).toBe(
          false,
        );
    });
  }
}
