import AxeBuilder from "@axe-core/playwright";
import { expect, test } from "@playwright/test";

import { openAs, WCAG_TAGS } from "./support";

// Run overview of an ASM schedule (#282): the last complete baseline and the latest run, kept apart, on the synthetic
// schedule of the mock build (lib/mock/asm.ts: run 13 partial, run 12 complete, run 11 failed).
test("the run overview keeps the last complete baseline apart from the latest partial run", async ({ page }) => {
  const network: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api")) network.push(`${r.method()} ${r.url()}`);
  });
  await openAs(page, "/system/asm/");
  await page.getByRole("button", { name: "Show runs of Synthetic demo schedule", exact: true }).click();
  const card = page.locator('[data-slot="card"]', { has: page.getByText("Run state of Synthetic demo schedule") });
  await expect(card).toBeVisible();

  const baseline = card.getByRole("region", { name: "Last complete baseline" });
  await expect(baseline.getByRole("link", { name: "run #12" })).toHaveAttribute(
    "href",
    /^\/system\/asm\/run\/?\?id=12$/,
  );
  await expect(baseline.getByText("complete baseline", { exact: true })).toBeVisible();
  await expect(baseline).toContainText(/Finished 2026-12-07/);
  await expect(baseline).toContainText(/days? ago|hours? ago/);

  const latest = card.getByRole("region", { name: "Latest run" });
  await expect(latest.getByRole("link", { name: "run #13" })).toBeVisible();
  await expect(latest.getByText("Partial", { exact: true })).toBeVisible();
  await expect(latest.getByText("not a baseline", { exact: true })).toBeVisible();
  await expect(latest).toContainText("Stop reason: The run window closed before every host was scanned (demo).");
  await expect(latest).toContainText("Its absences and resolutions are not concluded");
  // The partial run is never called the baseline.
  await expect(latest.getByText("complete baseline", { exact: true })).toHaveCount(0);

  const axe = await new AxeBuilder({ page })
    .withTags(WCAG_TAGS)
    .include('[data-slot="card"]:has(h3#baseline-9001)')
    .analyze();
  expect(axe.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
  expect(network).toEqual([]);
});

// Schedule selection by keyboard (#282): each schedule name is a native button; Enter and Space select, and the
// selected one carries aria-current. The authorisation-gap warning of the second schedule passes axe colour contrast and
// says "Run blocked" in words, not only in red.
test("a schedule is picked by keyboard and the authorisation gap is readable", async ({ page }) => {
  await openAs(page, "/system/asm/");
  const demo = page.getByRole("button", { name: "Show runs of Synthetic demo schedule", exact: true });
  const gap = page.getByRole("button", { name: "Show runs of Synthetic schedule without approver", exact: true });
  await expect(demo).toBeVisible();
  await expect(demo).not.toHaveAttribute("aria-current", /.*/);

  // Reach it with Tab from the top of the page (bounded), as a keyboard user would.
  let reached = false;
  for (let i = 0; i < 80 && !reached; i++) {
    await page.keyboard.press("Tab");
    reached = await demo.evaluate((el) => el === document.activeElement);
  }
  expect(reached, "Tab reaches the schedule button").toBe(true);
  // A visible focus indicator (ring = box-shadow).
  expect(await demo.evaluate((el) => getComputedStyle(el).boxShadow)).not.toBe("none");

  await page.keyboard.press("Enter");
  await expect(demo).toHaveAttribute("aria-current", "true");
  await expect(page.getByText("Run state of Synthetic demo schedule")).toBeVisible();

  await gap.focus();
  await page.keyboard.press(" ");
  await expect(gap).toHaveAttribute("aria-current", "true");
  await expect(demo).not.toHaveAttribute("aria-current", /.*/);
  await expect(page.getByText("Run state of Synthetic schedule without approver")).toBeVisible();

  const badge = page.getByText("Run blocked: no approver", { exact: true });
  await expect(badge).toBeVisible();
  for (const theme of ["light", "dark"] as const) {
    await openAs(page, "/system/asm/", { theme });
    await page.emulateMedia({ reducedMotion: "reduce" });
    const axe = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include("table").analyze();
    expect(
      axe.violations.map((v) => `${theme} ${v.id}: ${v.nodes.map((n) => n.html.slice(0, 120)).join(" | ")}`),
    ).toEqual([]);
  }
});
