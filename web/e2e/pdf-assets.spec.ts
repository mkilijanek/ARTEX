import { expect, test, type BrowserContext, type Page } from "@playwright/test";

import { openAs } from "./support";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

// Real browser request validation for the scoped PDF export exception (issue #288, UX-025; PDF export is #311 / PR #312).
// Navigation, opening a finding view or an Export menu, and (once it exists) Markdown export must never fetch the
// PDF-exclusive renderer, worker or fonts. The set of PDF assets comes from the gate's own build-graph attribution
// (scripts/bundle-size.mjs); on a build without the approved PDF module it is empty, so a positive control proves the
// request detector itself is not blind: it must catch a synthetic PDF asset requested by the page.

// The Playwright runner loads specs as CommonJS and the gate is an ES module that uses import.meta, so it is imported
// through a native dynamic import (the Function wrapper keeps the transpiler from rewriting it into require).
type Classification = { active: boolean; notes: string[]; pdfJs: string[]; pdfFonts: string[] };
type Gate = {
  classify: (model: unknown, cfg: unknown) => Classification;
  collectBuild: (out?: string, next?: string, marker?: string | null) => unknown;
  loadException: () => { entryMarker: string } | null;
  validateRequests: (cls: { pdfJs: string[]; pdfFonts: string[] }, requested: string[], opts?: { allowPdf?: boolean }) => string[];
};
const nativeImport = new Function("u", "return import(u)") as (u: string) => Promise<Gate>;
let gate: Gate;
let real: Classification;
test.beforeAll(async () => {
  gate = await nativeImport(pathToFileURL(join(__dirname, "..", "scripts", "bundle-size.mjs")).href);
  const cfg = gate.loadException();
  real = gate.classify(gate.collectBuild(undefined, undefined, cfg?.entryMarker ?? null), cfg);
});
const validateRequests: Gate["validateRequests"] = (...a) => gate.validateRequests(...a);
const SYNTHETIC = "_next/static/chunks/synthetic-pdf-probe.js";

/** Records every same-origin request of the context (pages, workers, service workers) as a path, without the origin. */
function record(context: BrowserContext): string[] {
  const seen: string[] = [];
  context.on("request", (r) => {
    const u = new URL(r.url());
    if (u.hostname === "127.0.0.1") seen.push(u.pathname);
  });
  return seen;
}

async function idle(page: Page) {
  await page.waitForTimeout(1500); // idle/prefetch window: lazy assets must not be fetched speculatively either
}

test("positive control: the detector catches a synthetic PDF asset requested by the page", async ({ page, context }) => {
  const seen = record(context);
  await context.route(`**/${SYNTHETIC}`, (route) => route.fulfill({ contentType: "text/javascript", body: "/* synthetic */" }));
  await openAs(page, "/function/assets/");
  await page.evaluate((u) => fetch(u).then((r) => r.text()), `/${SYNTHETIC}`);
  const synthetic = { pdfJs: [SYNTHETIC], pdfFonts: [] as string[] };
  expect(validateRequests(synthetic, seen)).toEqual([`PDF asset requested outside the PDF choice: ${SYNTHETIC}`]);
  expect(validateRequests(synthetic, seen, { allowPdf: true })).toEqual([]);
});

const routes = ["/dashboard/", "/function/findings/", "/function/findings/detail/", "/function/assets/", "/system/settings/"];
for (const route of routes) {
  test(`navigation and idle do not fetch PDF assets: ${route}`, async ({ page, context }) => {
    const seen = record(context);
    await openAs(page, route);
    await idle(page);
    expect(seen.length).toBeGreaterThan(0); // the recorder saw the page itself
    expect(validateRequests(real, seen)).toEqual([]);
  });
}

test("opening the Export menu does not fetch PDF assets", async ({ page, context }) => {
  const seen = record(context);
  await openAs(page, "/function/assets/");
  await page.getByRole("tab", { name: /Root domains/ }).click(); // Export is disabled on the Companies tab
  const exportButton = page.getByRole("button", { name: "Export" });
  await expect(exportButton).toBeEnabled();
  await exportButton.click();
  await expect(page.getByRole("menuitem").first()).toBeVisible();
  await idle(page);
  await page.keyboard.press("Escape");
  expect(validateRequests(real, seen)).toEqual([]);
});

// Wired up after #312 merges (not guessed here): the finding report Export menu from #311 gets two checks, with the
// selectors and file names of that PR. (1) choosing Markdown downloads the .md file and `validateRequests(real, seen)`
// stays empty; (2) choosing PDF is the only step that may request assets, so `validateRequests(real, seen, { allowPdf:
// true })` is empty and every PDF request is a member of `real.pdfJs` / `real.pdfFonts` (no other same-origin asset).
test("PDF choice loads only attributed PDF assets (needs #311 export on main)", async () => {
  test.skip(real.pdfJs.length === 0, `no PDF module in this build (${real.notes.join("; ")}): wired up after #312 merges`);
  test.fixme(true, "finding report export UI of #311 is not on main yet");
});
