import { expect, type Page, test } from "@playwright/test";

import { findingReportFilename } from "../src/lib/finding-report-export.mjs";
import { findings } from "../src/lib/mock/data";
import { validatePdf } from "../src/lib/pdf-validate.mjs";
import { createStaticServer } from "./static-server-lib.mjs";
import { openAs } from "./support";
import { mkdirSync, mkdtempSync, readFileSync } from "node:fs";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

// Single finding report export (issue #311), in a real browser against the static mock-mode export (synthetic data).
// Every test waits for the browser's download event, reads the downloaded file and checks the name and the content.
// PDF files are validated by Poppler and qpdf (REQUIRED, see src/lib/pdf-validate.mjs), not by the writer's own reader.
// Each test serves web/out from its own server so that the served paths (a browser-independent oracle that also sees
// Web Worker requests) belong to that test only. E2E_DOWNLOAD_DIR keeps a copy of every downloaded file.
const outDir = process.env.E2E_DOWNLOAD_DIR ?? mkdtempSync(join(tmpdir(), "artex-e2e-downloads-"));
mkdirSync(outDir, { recursive: true });
const siteRoot = join(__dirname, "..", "out");

const finding = (id: string) => {
  const f = findings.find((x) => x.id === id);
  if (!f) throw new Error(`fixture ${id} missing`);
  return f;
};
const route = (id: string, extra = "") => `/function/findings/detail/?id=${id}${extra}`;

/** A private server for the test; `served` lists every URL path it was asked for. */
async function serve() {
  const served: string[] = [];
  const server = createStaticServer(siteRoot, (p: string) => served.push(p));
  await new Promise<void>((ok) => server.listen(0, "127.0.0.1", ok));
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  return { base, served, close: () => new Promise<void>((ok) => server.close(() => ok())) };
}

/** Records every request of the page and its workers; nothing may leave the origin and the export must not call the API. */
function recordRequests(page: Page) {
  const urls: string[] = [];
  const workers: string[] = [];
  page.context().on("request", (r) => urls.push(r.url()));
  page.on("worker", (w) => workers.push(w.url()));
  return { urls, workers };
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

const pdfFonts = (paths: string[]) => paths.filter((p) => p.startsWith("/fonts/pdf/") && p.endsWith(".ttf"));

test("Markdown export: exact bytes, UTF-8, severity-prefixed name, no navigation, no PDF asset", async ({ page }) => {
  const srv = await serve();
  try {
    const { urls, workers } = recordRequests(page);
    await openAs(page, srv.base + route("f-1"));
    const before = page.url();
    const f = finding("f-1");
    const { name, bytes } = await exportAs(page, "Markdown (.md)");
    expect(name).toBe("[HIGH] finding-f-1 - Error-based SQL injection in the site search API.md");
    expect(name).toBe(findingReportFilename(f, "md"));
    expect(Buffer.compare(bytes, Buffer.from(f.report ?? "", "utf8"))).toBe(0);
    expect(page.url()).toBe(before);
    await expect(page.getByText("Exported [HIGH] finding-f-1")).toBeVisible();
    expectNoForeignRequests(urls, srv.base);
    expect(pdfFonts(srv.served), "PDF fonts requested by the Markdown export").toEqual([]);
    expect(workers, "workers created by the Markdown export").toEqual([]);
  } finally {
    await srv.close();
  }
});

test("Markdown export works from the keyboard and keeps Copy next to Export", async ({ page }) => {
  const srv = await serve();
  try {
    await openAs(page, srv.base + route("f-12"));
    await expect(page.getByRole("button", { name: "Copy", exact: true })).toBeVisible();
    const { name, bytes } = await exportAs(page, "Markdown (.md)", "keyboard");
    expect(name).toBe(
      "[CRITICAL] finding-f-12 - Fastjson deserialization remote command execution on the shop mall.md",
    );
    expect(bytes.toString("utf8")).toBe(finding("f-12").report);
  } finally {
    await srv.close();
  }
});

// The renderer, its worker and the fonts must be fetched by the PDF choice only. Two cold sessions are compared:
// A = navigation, finding view, Export menu opened, Markdown export, idle time; B = the same up to the menu, then PDF.
// Everything B requested beyond A is the PDF payload; A must not contain any of it and must not start a worker.
test("PDF assets load only after PDF is chosen (navigation, finding view, menu, Markdown, idle do not load them)", async ({
  browser,
}) => {
  const a = await serve();
  const b = await serve();
  try {
    const ctxA = await browser.newContext();
    const pageA = await ctxA.newPage();
    const recA = recordRequests(pageA);
    await openAs(pageA, a.base + route("f-4"));
    await pageA.getByRole("button", { name: "Export", exact: true }).click();
    await expect(pageA.getByRole("menuitem", { name: "PDF (.pdf)" })).toBeVisible();
    await pageA.keyboard.press("Escape");
    await exportAs(pageA, "Markdown (.md)");
    await pageA.waitForTimeout(3000); // idle: prefetch and lazy imports would show up here
    expect(recA.workers).toEqual([]);

    const ctxB = await browser.newContext();
    const pageB = await ctxB.newPage();
    const recB = recordRequests(pageB);
    await openAs(pageB, b.base + route("f-4"));
    const beforePdf = new Set(b.served);
    await exportAs(pageB, "PDF (.pdf)");

    // What only the PDF choice requested: the three fonts, the worker script and its chunks.
    const pdfPayload = b.served.filter((p) => !beforePdf.has(p));
    expect(pdfFonts(pdfPayload).length, "fonts requested by the PDF choice").toBe(3);
    expect(recB.workers.length, "PDF worker started").toBe(1);
    const workerPath = new URL(recB.workers[0]).pathname;
    expect(pdfPayload, "worker script requested by the PDF choice").toContain(workerPath);
    const scripts = pdfPayload.filter((p) => p.startsWith("/_next/static/") && p.endsWith(".js"));
    expect(scripts.length).toBeGreaterThan(0);
    // None of it was requested by the session without the PDF choice.
    expect(pdfFonts(a.served), "fonts in session A").toEqual([]);
    for (const p of [workerPath, ...scripts]) expect(a.served, `${p} requested without choosing PDF`).not.toContain(p);
    expectNoForeignRequests(recA.urls, a.base);
    expectNoForeignRequests(recB.urls, b.base);
    await ctxA.close();
    await ctxB.close();
  } finally {
    await a.close();
    await b.close();
  }
});

for (const id of ["f-12", "f-1", "f-4", "f-7"]) {
  test(`PDF export of ${id}: valid PDF (Poppler + qpdf), same base name as Markdown, no foreign requests`, async ({
    page,
  }) => {
    const srv = await serve();
    try {
      const { urls } = recordRequests(page);
      await openAs(page, srv.base + route(id));
      const f = finding(id);
      const { name, bytes } = await exportAs(page, "PDF (.pdf)");
      expect(name).toBe(findingReportFilename(f, "pdf"));
      expect(name.slice(0, -4)).toBe(findingReportFilename(f, "md").slice(0, -3));
      expect(name).toMatch(new RegExp(`^\\[${f.severity.toUpperCase()}\\] finding-${id} - `));
      expect(name).not.toMatch(/[/\\<>:"|?*\p{Cc}]/u);

      const expected = [`Severity: ${f.severity.toUpperCase()}`];
      if (id === "f-4" || id === "f-7") expected.push("Zażółć gęślą jaźń");
      if (id === "f-4")
        expected.push(
          "wstrzyknięcie w parametrze wyszukiwania",
          "Host: www.acme.example",
          "<script>alert('not executed')</script>",
          "Krok 28",
        );
      if (id === "f-7") expected.push("stored report, not a regenerated");
      if (id === "f-1") expected.push("Reproduction Steps");
      const v = validatePdf(bytes, { expected, minPages: id === "f-4" ? 3 : 1 });
      expect(v.issues).toEqual([]);
      expect(v.text).not.toContain("�");
      if (id === "f-4") expect(v.text).toMatch(new RegExp(`Page ${v.pages} of ${v.pages}`));

      expectNoForeignRequests(urls, srv.base);
      expect(pdfFonts(srv.served).length).toBe(3);
    } finally {
      await srv.close();
    }
  });
}

test("inherited finding (read-only context): both formats export and no write request is sent", async ({ page }) => {
  const srv = await serve();
  try {
    const writes: string[] = [];
    page.on("request", (r) => {
      if (r.method() !== "GET" && r.method() !== "HEAD" && new URL(r.url()).origin === srv.base)
        writes.push(`${r.method()} ${new URL(r.url()).pathname}`);
    });
    await openAs(page, srv.base + route("f-1", "&context_task=t-acme-api"));
    await expect(page.getByText(/inherited|read-only/i).first()).toBeVisible();
    const md = await exportAs(page, "Markdown (.md)");
    expect(md.bytes.toString("utf8")).toBe(finding("f-1").report);
    const pdf = await exportAs(page, "PDF (.pdf)");
    expect(validatePdf(pdf.bytes, { expected: ["Severity: HIGH", "Reproduction Steps"] }).issues).toEqual([]);
    expect(writes, "write requests during export").toEqual([]);
  } finally {
    await srv.close();
  }
});

test("analyst role may export (read-only action, no write request)", async ({ page }) => {
  const srv = await serve();
  try {
    const writes: string[] = [];
    page.on("request", (r) => {
      if (r.method() !== "GET" && r.method() !== "HEAD" && new URL(r.url()).origin === srv.base)
        writes.push(r.method());
    });
    await openAs(page, srv.base + route("f-12"), { role: "analyst" });
    const { bytes } = await exportAs(page, "Markdown (.md)");
    expect(bytes.toString("utf8")).toBe(finding("f-12").report);
    expect(writes).toEqual([]);
  } finally {
    await srv.close();
  }
});

test("denied or missing finding: no Export control and no PDF asset is requested", async ({ page }) => {
  const srv = await serve();
  try {
    const { workers } = recordRequests(page);
    // The detail page shows the same "not found" state for a finding the API refuses (the mock handler has no
    // finding-level 403; a refused or unknown id both end in a null finding) and for an unknown id.
    await openAs(page, srv.base + route("f-does-not-exist"));
    await expect(page.getByText("Finding f-does-not-exist not found")).toBeVisible();
    await expect(page.getByRole("button", { name: "Export", exact: true })).toHaveCount(0);
    expect(pdfFonts(srv.served)).toEqual([]);
    expect(workers).toEqual([]);
  } finally {
    await srv.close();
  }
});

test("hostile title: the download name is a flat, safe file name", async ({ page }) => {
  const srv = await serve();
  try {
    await openAs(page, srv.base + route("f-7"));
    const { name } = await exportAs(page, "Markdown (.md)");
    expect(name).toBe(findingReportFilename(finding("f-7"), "md"));
    expect(name.startsWith("[LOW] finding-f-7 - ")).toBe(true);
    expect(name).not.toMatch(/[/\\<>:"|?*\p{Cc}]|\.\./u);
  } finally {
    await srv.close();
  }
});

test("stale report: the warning stays and the export says it is the stored report", async ({ page }) => {
  const srv = await serve();
  try {
    await openAs(page, srv.base + route("f-7"));
    await expect(
      page.getByText("Traffic evidence has changed; the detailed report is pending an update."),
    ).toBeVisible();
    await exportAs(page, "Markdown (.md)");
    await expect(page.getByText("This is the stored report.")).toBeVisible();
  } finally {
    await srv.close();
  }
});

test("no detailed report: no Export control", async ({ page }) => {
  const srv = await serve();
  try {
    await openAs(page, srv.base + route("f-2"));
    await expect(page.getByText("No detailed report yet.")).toBeVisible();
    await expect(page.getByRole("button", { name: "Export", exact: true })).toHaveCount(0);
  } finally {
    await srv.close();
  }
});

test("PDF export is single flight and releases the busy state after success and after an error", async ({ page }) => {
  const srv = await serve();
  try {
    await openAs(page, srv.base + route("f-4"));
    const button = page.getByRole("button", { name: /Export/ });

    // Slow fonts: the button is busy and disabled, a second request cannot start, then one download arrives.
    const before = pdfFonts(srv.served).length;
    await page.route("**/fonts/pdf/*.ttf", async (r) => {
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
    expect(pdfFonts(srv.served).length - before).toBe(3);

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
  } finally {
    await srv.close();
  }
});

test("a hung font download is cancelled by leaving the page: the worker is terminated and nothing is downloaded", async ({
  page,
}) => {
  const srv = await serve();
  try {
    await openAs(page, srv.base + route("f-4"));
    const workers: Array<{ url: string; closed: boolean }> = [];
    page.on("worker", (w) => {
      const entry = { url: w.url(), closed: false };
      workers.push(entry);
      w.on("close", () => {
        entry.closed = true;
      });
    });
    let release: () => void = () => {};
    const gate = new Promise<void>((ok) => {
      release = ok;
    });
    await page.route("**/fonts/pdf/*.ttf", async (r) => {
      await gate; // never answered until the test ends
      await r.abort().catch(() => {});
    });
    let downloaded = false;
    page.on("download", () => {
      downloaded = true;
    });
    await page.getByRole("button", { name: "Export", exact: true }).click();
    await page.getByRole("menuitem", { name: "PDF (.pdf)" }).click();
    await expect(page.getByRole("button", { name: /Exporting/ })).toBeDisabled();
    expect(workers.length).toBe(1);
    // Client-side navigation unmounts the export control.
    await page
      .getByRole("link", { name: "Back to findings" })
      .or(page.getByRole("link", { name: /^Findings$/ }))
      .first()
      .click();
    await expect.poll(() => workers[0]?.closed, { timeout: 10_000 }).toBe(true);
    await page.waitForTimeout(1000);
    expect(downloaded).toBe(false);
    release();
  } finally {
    await srv.close();
  }
});
