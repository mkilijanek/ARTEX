import { expect, type Page, test } from "@playwright/test";

import { findingReportFilename } from "../src/lib/finding-report-export.mjs";
import { findings } from "../src/lib/mock/data";
import { pageTexts } from "../src/lib/pdf-test-reader.mjs";
import { openAs } from "./support";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Single finding report export (issue #311), in a real browser against the static mock-mode export (synthetic data).
// Every test waits for the browser's download event, reads the downloaded file and checks the name and the content.
// E2E_DOWNLOAD_DIR keeps a copy of every downloaded file (for manual inspection); by default they go to the OS temp dir.
const outDir = process.env.E2E_DOWNLOAD_DIR ?? mkdtempSync(join(tmpdir(), "artex-e2e-downloads-"));
mkdirSync(outDir, { recursive: true });

const finding = (id: string) => {
  const f = findings.find((x) => x.id === id);
  if (!f) throw new Error(`fixture ${id} missing`);
  return f;
};
const route = (id: string) => `/function/findings/detail/?id=${id}`;

/** Records every request of the page: nothing may leave the origin and the PDF must not call the API. */
function recordRequests(page: Page) {
  const urls: string[] = [];
  page.on("request", (r) => urls.push(r.url()));
  return urls;
}

async function exportAs(page: Page, label: string, via: "mouse" | "keyboard" = "mouse") {
  const button = page.getByRole("button", { name: "Export", exact: true });
  const downloading = page.waitForEvent("download");
  if (via === "mouse") {
    await button.click();
    await page.getByRole("menuitem", { name: label }).click();
  } else {
    await button.focus();
    await page.keyboard.press("Enter");
    await expect(page.getByRole("menuitem", { name: label })).toBeVisible();
    const items = await page.getByRole("menuitem").allTextContents();
    for (let i = 0; i < items.indexOf(label) + 1; i++) await page.keyboard.press("ArrowDown");
    await page.keyboard.press("Enter");
  }
  const download = await downloading;
  const name = download.suggestedFilename();
  const saved = join(outDir, `${test.info().project.name}-${name.replace(/[^\p{L}\p{N}._ -]+/gu, "_")}`);
  await download.saveAs(saved);
  expect(await download.failure()).toBeNull();
  return { name, saved, bytes: readFileSync(saved) };
}

function expectNoForeignRequests(urls: string[], base: string) {
  const origin = new URL(base).origin;
  const foreign = urls.filter((u) => !u.startsWith("data:") && !u.startsWith("blob:") && new URL(u).origin !== origin);
  expect(foreign, "requests to another origin").toEqual([]);
  expect(
    urls.filter((u) => new URL(u).pathname.startsWith("/api")),
    "API requests",
  ).toEqual([]);
}

test("Markdown export: exact bytes, UTF-8, severity-prefixed name, no navigation", async ({ page, baseURL }) => {
  const urls = recordRequests(page);
  await openAs(page, route("f-1"));
  const before = page.url();
  const f = finding("f-1");
  const { name, bytes } = await exportAs(page, "Markdown (.md)");
  expect(name).toBe("[HIGH] finding-f-1 - Error-based SQL injection in the site search API.md");
  expect(name).toBe(findingReportFilename(f, "md"));
  expect(Buffer.compare(bytes, Buffer.from(f.report ?? "", "utf8"))).toBe(0);
  expect(page.url()).toBe(before);
  await expect(page.getByText("Exported [HIGH] finding-f-1")).toBeVisible();
  expectNoForeignRequests(urls, baseURL ?? "http://127.0.0.1:4173");
});

test("Markdown export works from the keyboard and keeps Copy next to Export", async ({ page }) => {
  await openAs(page, route("f-12"));
  await expect(page.getByRole("button", { name: "Copy", exact: true })).toBeVisible();
  const { name, bytes } = await exportAs(page, "Markdown (.md)", "keyboard");
  expect(name).toBe("[CRITICAL] finding-f-12 - Fastjson deserialization remote command execution on the shop mall.md");
  expect(bytes.toString("utf8")).toBe(finding("f-12").report);
});

for (const id of ["f-12", "f-1", "f-4", "f-7"]) {
  test(`PDF export of ${id}: real PDF, same base name as Markdown, no foreign requests`, async ({ page, baseURL }) => {
    const urls = recordRequests(page);
    await openAs(page, route(id));
    const f = finding(id);
    const { name, saved, bytes } = await exportAs(page, "PDF (.pdf)");
    expect(name).toBe(findingReportFilename(f, "pdf"));
    expect(name.slice(0, -4)).toBe(findingReportFilename(f, "md").slice(0, -3));
    expect(name).toMatch(new RegExp(`^\\[${f.severity.toUpperCase()}\\] finding-${id} - `));
    expect(name).not.toMatch(/[/\\<>:"|?*\p{Cc}]/u);

    const head = bytes.subarray(0, 8).toString("latin1");
    expect(head.startsWith("%PDF-1.")).toBe(true);
    expect(bytes.subarray(-8).toString("latin1")).toContain("%%EOF");
    const pages = pageTexts(bytes);
    expect(pages.length).toBeGreaterThanOrEqual(1);
    const text = pages.flatMap((p) => p.lines).join("\n");
    expect(text).toContain(`Severity: ${f.severity.toUpperCase()}`);
    if (id === "f-4" || id === "f-7") expect(text).toContain("Zażółć gęślą jaźń");
    expect(text).not.toContain("�");
    if (id === "f-4") {
      expect(pages.length).toBeGreaterThanOrEqual(3); // multipage
      expect(text).toContain("wstrzyknięcie w parametrze wyszukiwania"); // table cell
      expect(text).toContain("Host: www.acme.example"); // code
      expect(text).toContain("<script>alert('not executed')</script>"); // raw HTML kept as text
      expect(text).toContain("Krok 28");
      expect(pages.at(-1)?.lines).toContain(`Page ${pages.length} of ${pages.length}`);
    }
    if (id === "f-7") expect(text).toContain("stored report, not a regenerated");
    if (id === "f-1") expect(text).toContain("Reproduction Steps");

    // A real reader, when installed (poppler): the file parses and the Polish text is extractable.
    const poppler = spawnSync("pdftotext", ["-v"]);
    if (poppler.error === undefined) {
      const out = execFileSync("pdftotext", ["-layout", saved, "-"], { encoding: "utf8" });
      expect(out).toContain(id === "f-4" || id === "f-7" ? "Zażółć gęślą jaźń" : "Reproduction Steps");
      const info = execFileSync("pdfinfo", [saved], { encoding: "utf8" });
      expect(info).toMatch(new RegExp(`Pages:\\s+${pages.length}\\b`));
      expect(info).toMatch(/Page size:\s+595\.28 x 841\.89 pts \(A4\)/);
    }
    // Same-origin static fonts are the only extra requests; nothing else leaves the page.
    expectNoForeignRequests(urls, baseURL ?? "http://127.0.0.1:4173");
    const fonts = urls.filter((u) => new URL(u).pathname.startsWith("/fonts/pdf/"));
    expect(fonts.length).toBeLessThanOrEqual(3);
  });
}

test("hostile title: the download name is a flat, safe file name", async ({ page }) => {
  await openAs(page, route("f-7"));
  const { name } = await exportAs(page, "Markdown (.md)");
  expect(name).toBe(findingReportFilename(finding("f-7"), "md"));
  expect(name.startsWith("[LOW] finding-f-7 - ")).toBe(true);
  expect(name).not.toMatch(/[/\\<>:"|?*\p{Cc}]|\.\./u);
});

test("stale report: the warning stays and the export says it is the stored report", async ({ page }) => {
  await openAs(page, route("f-7"));
  await expect(page.getByText("Traffic evidence has changed; the detailed report is pending an update.")).toBeVisible();
  await exportAs(page, "Markdown (.md)");
  await expect(page.getByText("This is the stored report.")).toBeVisible();
});

test("no detailed report: no Export control", async ({ page }) => {
  await openAs(page, route("f-2"));
  await expect(page.getByText("No detailed report yet.")).toBeVisible();
  await expect(page.getByRole("button", { name: "Export", exact: true })).toHaveCount(0);
});

test("PDF export is single flight and releases the busy state after success and after an error", async ({ page }) => {
  await openAs(page, route("f-4"));
  const button = page.getByRole("button", { name: /Export/ });

  // Slow fonts: the button is busy and disabled, a second request cannot start, then one download arrives.
  let fontRequests = 0;
  await page.route("**/fonts/pdf/*.ttf", async (r) => {
    fontRequests++;
    await new Promise((res) => setTimeout(res, 1500));
    await r.continue();
  });
  const downloading = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export", exact: true }).click();
  await page.getByRole("menuitem", { name: "PDF (.pdf)" }).click();
  await expect(button).toBeDisabled();
  await expect(button).toContainText("Exporting");
  await downloading;
  await expect(button).toBeEnabled();
  await expect(button).toHaveText("Export");
  expect(fontRequests).toBe(3);

  // Failing fonts: an explicit error, no download, and the control works again.
  await page.unroute("**/fonts/pdf/*.ttf");
  await page.route("**/fonts/pdf/*.ttf", (r) => r.fulfill({ status: 500, body: "boom" }));
  let downloaded = false;
  page.on("download", () => {
    downloaded = true;
  });
  await page.getByRole("button", { name: "Export", exact: true }).click();
  await page.getByRole("menuitem", { name: "PDF (.pdf)" }).click();
  await expect(page.getByText(/Export failed: PDF font .* could not be loaded/)).toBeVisible();
  await expect(button).toBeEnabled();
  expect(downloaded).toBe(false);

  // Markdown still works while the PDF fonts are broken, which also proves the two formats are independent.
  const { name } = await exportAs(page, "Markdown (.md)");
  expect(name.endsWith(".md")).toBe(true);
});
