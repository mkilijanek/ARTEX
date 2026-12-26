import { type BrowserContext, expect, type Page, test } from "@playwright/test";

import { createStaticServer } from "./static-server-lib.mjs";
import { openAs } from "./support";
import type { AddressInfo } from "node:net";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

// Real browser request validation for the scoped PDF export exception (issue #288, UX-025; PDF export is #311 / PR #312).
// Navigation, opening a finding view or an Export menu, and (once it exists) Markdown export must never fetch the
// PDF-exclusive renderer, worker or fonts. The set of PDF assets comes from the gate's own build-graph attribution
// (scripts/bundle-size.mjs); on a build without the approved PDF module it is empty, so a positive control proves the
// request detector itself is not blind: it must catch a synthetic PDF asset requested by the page.

// The Playwright runner loads specs as CommonJS and the gate is an ES module that uses import.meta, so it is imported
// through a native dynamic import (the Function wrapper keeps the transpiler from rewriting it into require).
type Classification = {
  active: boolean;
  notes: string[];
  pdfJs: string[];
  pdfFonts: string[];
  reservedFonts: string[];
  ordinaryWorkerJs: string[];
};
type Gate = {
  classify: (model: unknown, cfg: unknown) => Classification;
  collectBuild: (out?: string, next?: string, marker?: string | null) => unknown;
  loadException: () => { entryMarker: string } | null;
  validateRequests: (
    cls: { pdfJs: string[]; pdfFonts: string[] },
    requested: string[],
    opts?: { allowPdf?: boolean },
  ) => string[];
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

test("positive control: the detector catches a synthetic PDF asset requested by the page", async ({
  page,
  context,
}) => {
  const seen = record(context);
  await context.route(`**/${SYNTHETIC}`, (route) =>
    route.fulfill({ contentType: "text/javascript", body: "/* synthetic */" }),
  );
  await openAs(page, "/function/assets/");
  await page.evaluate((u) => fetch(u).then((r) => r.text()), `/${SYNTHETIC}`);
  const synthetic = { pdfJs: [SYNTHETIC], pdfFonts: [] as string[] };
  expect(validateRequests(synthetic, seen)).toEqual([`PDF asset requested outside the PDF choice: ${SYNTHETIC}`]);
  expect(validateRequests(synthetic, seen, { allowPdf: true })).toEqual([]);
});

const routes = [
  "/dashboard/",
  "/function/findings/",
  "/function/findings/detail/",
  "/function/assets/",
  "/system/settings/",
];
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

// The finding report Export menu of #311: choosing Markdown (and opening the menu, and idling) requests no attributed PDF
// asset; choosing PDF is the only step that does, and every attributed font and worker chunk is then really requested.
test("PDF choice loads only attributed PDF assets", async ({ page }) => {
  expect(real.active, real.notes.join("; ")).toBe(true);
  expect(real.pdfJs.length).toBeGreaterThan(0);
  expect(real.reservedFonts.length).toBe(3);
  const served: string[] = [];
  const server = createStaticServer(join(__dirname, "..", "out"), (p: string) => served.push(p));
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  try {
    await openAs(page, origin + "/function/findings/detail/?id=f-4");
    await page.getByRole("button", { name: "Export", exact: true }).click();
    await expect(page.getByRole("menuitem", { name: "PDF (.pdf)" })).toBeVisible();
    await idle(page);
    expect(validateRequests(real, served)).toEqual([]);
    const md = page.waitForEvent("download");
    await page.getByRole("menuitem", { name: "Markdown (.md)" }).click();
    await md;
    await idle(page);
    expect(validateRequests(real, served)).toEqual([]);

    await page.getByRole("button", { name: "Export", exact: true }).click();
    const before = new Set(served);
    const pdf = page.waitForEvent("download");
    const workers: string[] = [];
    page.on("worker", (w) => workers.push(new URL(w.url()).pathname.replace(/^\//, "")));
    await page.getByRole("menuitem", { name: "PDF (.pdf)" }).click();
    await pdf;
    const delta = new Set(served.filter((p) => !before.has(p)).map((p) => p.replace(/^\//, "")));
    const allowed = new Set([...real.pdfJs, ...real.pdfFonts, ...real.reservedFonts, ...real.ordinaryWorkerJs]);
    const assets = [...delta].filter((p) => /\.(?:js|mjs|cjs|ttf|otf|woff2?)$/.test(p));
    expect(
      assets.filter((p) => !allowed.has(p)),
      "unclassified PDF-choice assets",
    ).toEqual([]);
    for (const f of real.reservedFonts) expect(delta.has(f), `font ${f} requested`).toBe(true);
    expect(workers.length).toBe(1);
    expect(allowed.has(workers[0]), "worker bootstrap accounted for").toBe(true);
    expect(
      real.pdfJs.some((f) => delta.has(f)),
      "attributed PDF JS actually requested",
    ).toBe(true);
  } finally {
    await new Promise<void>((ok) => server.close(() => ok()));
  }
});
