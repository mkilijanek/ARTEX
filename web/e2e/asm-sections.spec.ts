import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { MOCK_ASM_SCHEDULE_ID } from "../src/lib/mock/asm";
import { openAs, WCAG_TAGS } from "./support";

// ASM sections (#514) over the mock build (lib/mock/asm.ts, schedule 9001: run 13 partial, run 12 complete, run 11
// failed): the section links of a schedule, their keyboard use, the old URLs, both coverage links, and the stale label
// of the (disabled) demo schedule.

const S = MOCK_ASM_SCHEDULE_ID;

async function axeNav(page: Page) {
  await page.mouse.move(0, 0);
  const r = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include('nav[aria-label="ASM sections"]').analyze();
  expect(r.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

test("the old ASM URLs still resolve", async ({ page }) => {
  await openAs(page, "/system/asm/");
  await expect(page.getByRole("heading", { name: "ASM schedules" })).toBeVisible();
  await expect(page.getByRole("navigation", { name: "ASM sections" })).toHaveCount(0); // no schedule picked yet
  await openAs(page, "/system/asm/run/?id=12");
  await expect(page.getByRole("heading", { name: "ASM run #12" })).toBeVisible();
  await openAs(page, `/system/asm/apis/?schedule=${S}`);
  await expect(page.getByRole("heading", { name: /^API inventory of Synthetic demo schedule/ })).toBeVisible();
  await openAs(page, `/system/asm/changes/?schedule=${S}`);
  await expect(page.getByRole("heading", { name: "Changes across runs of Synthetic demo schedule" })).toBeVisible();
});

test("the sections of a schedule are reached by keyboard and mark the current one", async ({ page }) => {
  // ?schedule= selects the schedule on the schedules page (the Runs section).
  await openAs(page, `/system/asm/?schedule=${S}`);
  await expect(page.getByRole("button", { name: "Show runs of Synthetic demo schedule", exact: true })).toHaveAttribute(
    "aria-current",
    "true",
  );
  const nav = page.getByRole("navigation", { name: "ASM sections" });
  await expect(nav.getByRole("link", { name: "Runs" })).toHaveAttribute("aria-current", "page");
  await expect(nav.getByRole("link", { name: "Schedules" })).toHaveAttribute("href", /^\/system\/asm\/?$/);
  await expect(nav.getByRole("link", { name: "Runs" })).toHaveAttribute(
    "href",
    new RegExp(`^/system/asm/?\\?schedule=${S}$`),
  );
  // Coverage says it is the last complete baseline's (run 12); the latest partial run's (13) stays reachable and says
  // it is not a baseline.
  const coverage = nav.getByRole("link", { name: "Coverage: last complete baseline (run #12)", exact: true });
  await expect(coverage).toHaveAttribute("href", /^\/system\/asm\/run\/?\?id=12#coverage$/);
  const latest = nav.getByRole("link", { name: "Coverage of the latest run #13 (partial, not a baseline)" });
  await expect(latest).toHaveAttribute("href", /^\/system\/asm\/run\/?\?id=13#coverage$/);
  await axeNav(page);

  // Tab reaches Inventory; Enter follows it.
  const inventory = nav.getByRole("link", { name: "Inventory" });
  let reached = false;
  for (let i = 0; i < 120 && !reached; i++) {
    await page.keyboard.press("Tab");
    reached = await inventory.evaluate((el) => el === document.activeElement);
  }
  expect(reached, "Tab reaches the Inventory section").toBe(true);
  expect(await inventory.evaluate((el) => getComputedStyle(el).boxShadow)).not.toBe("none");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`/system/asm/apis/?\\?schedule=${S}$`));
  const nav2 = page.getByRole("navigation", { name: "ASM sections" });
  await expect(nav2.getByRole("link", { name: "Inventory" })).toHaveAttribute("aria-current", "page");
  await axeNav(page);

  await nav2.getByRole("link", { name: "Changes" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(new RegExp(`/system/asm/changes/?\\?schedule=${S}$`));
  const nav3 = page.getByRole("navigation", { name: "ASM sections" });
  await expect(nav3.getByRole("link", { name: "Changes" })).toHaveAttribute("aria-current", "page");

  await nav3.getByRole("link", { name: "Coverage: last complete baseline (run #12)", exact: true }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/system\/asm\/run\/?\?id=12#coverage$/);
  await expect(page.getByRole("heading", { name: "Entries (check, target)" })).toBeVisible();
  // From the run page, the latest partial run's coverage is one Enter away.
  await page
    .getByRole("navigation", { name: "ASM sections" })
    .getByRole("link", { name: /^Coverage of the latest run #13/ })
    .focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/system\/asm\/run\/?\?id=13#coverage$/);
  await expect(page.getByRole("heading", { name: "ASM run #13" })).toBeVisible();
  await page.getByRole("navigation", { name: "ASM sections" }).getByRole("link", { name: "Schedules" }).focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/system\/asm\/?$/);
});

test("the demo schedule is disabled, so no observation is labelled stale: staleness is unknown, never removed", async ({
  page,
}) => {
  // The demo schedule (lib/mock/asm.ts) is disabled: the scheduler never fires it (server/scheduler_asm.go), so it has
  // no cadence and even an observation from a week ago is "unknown", not "stale since". The stale-since label itself is
  // checked against the server's slots in src/lib/asm-cadence.test.mjs (asm/testdata/cron_slots_golden.json).
  await page.clock.setFixedTime(new Date("2026-12-08T12:00:00Z"));
  await openAs(page, `/system/asm/apis/?schedule=${S}`);
  const tree = page.getByRole("tree", { name: "API services, origins and operations" });
  const detail = page.getByRole("region", { name: "Operation detail" });

  await tree.getByRole("treeitem", { name: /^service demo-shop/ }).click();
  await tree
    .getByRole("treeitem", { name: /^origin https:\/\// })
    .first()
    .click();
  await tree.getByRole("treeitem", { name: /^GET\s*\/v1\/items/ }).click();
  await expect(detail).toBeVisible();
  await expect(detail).toContainText("observed:");
  await expect(detail.getByText("staleness unknown: schedule disabled: no cadence").first()).toBeVisible();
  await expect(detail.getByText(/^stale since/)).toHaveCount(0);

  // GET /status was last observed 2026-12-01 02:12, a week before the fixed clock: still unknown, not stale.
  await tree.getByRole("treeitem", { name: /^service demo-legacy/ }).click();
  await tree
    .getByRole("treeitem", { name: /^origin http:\/\// })
    .first()
    .click();
  await tree.getByRole("treeitem", { name: /^GET\s*\/status/ }).click();
  await expect(detail.getByText("staleness unknown: schedule disabled: no cadence").first()).toBeVisible();
  await expect(detail.getByText(/^stale since/)).toHaveCount(0);
  await expect(detail).not.toContainText(/\bremoved\b/);
  await page.mouse.move(0, 0);
  const r = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include('[aria-label="Operation detail"]').analyze();
  expect(r.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
});
