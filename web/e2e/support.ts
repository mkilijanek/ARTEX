import AxeBuilder from "@axe-core/playwright";
import type { Page } from "@playwright/test";

import { existsSync, readdirSync, statSync } from "node:fs";
import { join, relative } from "node:path";

// WCAG 2.2 AA: axe tags for levels A and AA of 2.0, 2.1 and 2.2 (the 2.2 AA tag only adds the new 2.2 AA criteria).
export const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
export type Role = "admin" | "analyst";
export type Theme = "light" | "dark";

const outDir = join(__dirname, "..", "out");

/** Every exported page of the static build, as a trailing-slash route (sorted: deterministic order). */
export function routes(): string[] {
  if (!existsSync(outDir)) throw new Error("web/out is missing: run NEXT_PUBLIC_MOCK=1 npm run build:static");
  const found: string[] = [];
  const walk = (dir: string) => {
    for (const name of readdirSync(dir).sort()) {
      const p = join(dir, name);
      if (statSync(p).isDirectory()) {
        if (name === "_next" || name === "_not-found") continue;
        walk(p);
      } else if (name === "index.html") {
        const rel = relative(outDir, dir).split("\\").join("/");
        found.push(rel === "" ? "/" : `/${rel}/`);
      }
    }
  };
  walk(outDir);
  return found;
}

/** Mock session: the role is read once from sessionStorage, the theme from the `theme_mode` cookie (see theme-boot). */
export async function openAs(page: Page, route: string, opts: { role?: Role; theme?: Theme } = {}) {
  const role = opts.role ?? "admin";
  const theme = opts.theme ?? "light";
  await page.context().addCookies([{ name: "theme_mode", value: theme, domain: "127.0.0.1", path: "/" }]);
  await page.addInitScript((r) => sessionStorage.setItem("artex_mock_role", r), role);
  await page.goto(route);
  await settle(page);
}

/** Waits for hydration and the first mock data render; a fixed delay is a deliberate, documented approximation. */
export async function settle(page: Page) {
  await page.waitForLoadState("load");
  await page.locator("body").waitFor();
  await page.waitForTimeout(1200);
}

/** Runs axe with the WCAG 2.2 AA tags and returns node counts per rule id. */
export async function axeCounts(page: Page): Promise<Record<string, number>> {
  const result = await new AxeBuilder({ page }).withTags(WCAG_TAGS).analyze();
  const out: Record<string, number> = {};
  for (const v of result.violations) out[v.id] = v.nodes.length;
  return Object.fromEntries(Object.entries(out).sort(([a], [b]) => a.localeCompare(b)));
}
