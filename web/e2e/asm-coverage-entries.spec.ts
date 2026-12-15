import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { openAs, type Theme, WCAG_TAGS } from "./support";

// Per-run coverage entries (#282 on coverage.json of #379/#444) on the run page of the mock build (lib/mock/asm.ts:
// run 13 has mixed outcomes, run 12's file was cut at its size cap). Chromium and Firefox both run it; it owns no
// baseline.

// Records every request that leaves the static mock page: another host, or the API (the mock answers in the page).
function watchNetwork(page: Page): string[] {
  const out: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api")) out.push(`${r.method()} ${r.url()}`);
  });
  return out;
}

async function openCoverage(page: Page, run: number, theme: Theme) {
  await openAs(page, `/system/asm/run/?id=${run}`, { theme });
  const row = page.getByRole("row", { name: /coverage\.json/ });
  const view = row.getByRole("button", { name: "View" });
  await view.focus();
  await page.keyboard.press("Enter");
  return page.getByRole("region", { name: "Entries (check, target)" });
}

async function axeEntries(page: Page) {
  const axe = await new AxeBuilder({ page })
    .withTags(WCAG_TAGS)
    .include("section:has(#coverage-entries-title)")
    .analyze();
  expect(axe.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

for (const theme of ["light", "dark"] as Theme[]) {
  test(`coverage entries grouped by outcome, filtered by keyboard (${theme})`, async ({ page }) => {
    const network = watchNetwork(page);
    const entries = await openCoverage(page, 13, theme);
    await expect(entries).toBeVisible();
    await expect(entries.getByText(/never count as\s+removal evidence/)).toBeVisible();
    await expect(entries.getByText("10 of 10 listed entries match.")).toBeVisible();
    await expect(entries.getByText(/^Not every entry is listed/)).toHaveCount(0);

    // Groups in the server's precedence order.
    const groups = entries.getByRole("region", { name: /^Entries with outcome / });
    await expect(groups).toHaveCount(8);
    await expect(groups.first()).toHaveAccessibleName("Entries with outcome failed");
    const failed = entries.getByRole("region", { name: "Entries with outcome failed" });
    // The retried scan keeps both attempts and stays failed.
    await expect(failed.getByRole("row", { name: /192\.0\.2\.10/ })).toContainText("#1 failed CONNECT; #2 ok");
    await expect(failed.getByRole("row", { name: /192\.0\.2\.10/ })).toContainText("failed (observed)");
    await axeEntries(page);

    // Keyboard filter: outcome "timeout" (the second outcome), then check "asm_tls" (the fourth check).
    const outcome = entries.getByRole("combobox", { name: "Filter by outcome" });
    await outcome.focus();
    await page.keyboard.press("ArrowDown");
    await page.keyboard.press("ArrowDown");
    await expect(outcome).toHaveValue("timeout");
    await expect(entries.getByText("1 of 10 listed entries match.")).toBeVisible();
    const check = entries.getByRole("combobox", { name: "Filter by check" });
    await check.focus();
    for (let i = 0; i < 4; i++) await page.keyboard.press("ArrowDown");
    await expect(check).toHaveValue("asm_tls");
    await expect(groups).toHaveCount(1);
    const timeout = entries.getByRole("region", { name: "Entries with outcome timeout" });
    await expect(timeout.getByRole("row").nth(1)).toContainText("deadline");
    await expect(timeout.getByRole("row").nth(1)).toContainText("(+2 beyond the cap)");

    // An outcome no entry of this check has: nothing listed, said plainly.
    await outcome.focus();
    await page.keyboard.press("ArrowDown"); // interrupted
    await expect(outcome).toHaveValue("interrupted");
    await expect(entries.getByText("1 of 10 listed entries match.")).toBeVisible();
    await page.keyboard.press("ArrowDown"); // budget_exhausted
    await expect(entries.getByText("0 of 10 listed entries match.")).toBeVisible();
    await expect(groups).toHaveCount(0);
    await axeEntries(page);
    expect(network).toEqual([]);
  });
}

test("a coverage file cut at its size cap says how many entries it left out", async ({ page }) => {
  const network = watchNetwork(page);
  const entries = await openCoverage(page, 12, "light");
  await expect(
    entries.getByText(/^Not every entry is listed: the file lists 2 of 5 entries: 3 were left out at its size cap/),
  ).toBeVisible();
  await expect(entries.getByText("2 of 2 listed entries match.")).toBeVisible();
  expect(network).toEqual([]);
});
