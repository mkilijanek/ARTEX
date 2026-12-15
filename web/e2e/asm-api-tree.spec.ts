import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { openAs, WCAG_TAGS } from "./support";

// Keyboard tree of ASM Inventory -> APIs (#282): the WAI-ARIA tree view over the synthetic inventory of the mock build
// (lib/mock/asm.ts, schedule 9001, example.test hosts). Chromium and Firefox both run it; it owns no baseline.
const ROUTE = "/system/asm/apis/?schedule=9001";

const focused = (page: Page) => page.locator(":focus");

test("the API operation tree is a keyboard tree view with no axe violation and no network read", async ({ page }) => {
  // The mock answers in the page; any request leaving for /api or another host would be a regression.
  const network: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api")) network.push(`${r.method()} ${r.url()}`);
  });
  await openAs(page, ROUTE);
  const tree = page.getByRole("tree", { name: "API services, origins and operations" });
  const items = tree.getByRole("treeitem");
  await expect(items).toHaveCount(2);
  await expect(items.first()).toHaveAccessibleName(/^service demo-legacy/);
  await expect(items.first()).toHaveAttribute("aria-level", "1");
  await expect(items.first()).toHaveAttribute("aria-setsize", "2");
  await expect(items.first()).toHaveAttribute("aria-expanded", "false");
  // One tab stop: Tab from the page lands on the tree's single focusable node.
  await expect(tree.locator('[role="treeitem"][tabindex="0"]')).toHaveCount(1);
  await items.first().focus();

  await page.keyboard.press("ArrowDown");
  await expect(focused(page)).toHaveAccessibleName(/^service demo-shop/);
  await page.keyboard.press("ArrowRight"); // expand
  await expect(focused(page)).toHaveAttribute("aria-expanded", "true");
  await page.keyboard.press("ArrowRight"); // into the origin
  await expect(focused(page)).toHaveAccessibleName(/^origin https:\/\/api\.demo\.example\.test:443\//);
  await expect(focused(page)).toHaveAttribute("aria-level", "2");
  await page.keyboard.press("Enter"); // expand the origin
  await page.keyboard.press("ArrowDown");
  await expect(focused(page)).toHaveAccessibleName(/GET\s*\/v1\/items\s*observed/);
  await page.keyboard.press("ArrowDown");
  await expect(focused(page)).toHaveAccessibleName(/POST\s*\/v1\/orders\/\{orderId\}\s*declared/);
  await expect(focused(page)).toHaveAttribute("aria-level", "3");
  await expect(focused(page)).toHaveAttribute("aria-posinset", "2");
  await expect(focused(page)).toHaveAttribute("aria-setsize", "2");
  await page.keyboard.press(" "); // select
  await expect(focused(page)).toHaveAttribute("aria-selected", "true");
  await expect(page.getByText("Stored records only.")).toBeVisible();
  await expect(page.getByText("orderId", { exact: true })).toBeVisible(); // its grouped parameter

  await page.keyboard.press("ArrowLeft"); // to the origin
  await expect(focused(page)).toHaveAttribute("aria-level", "2");
  await page.keyboard.press("ArrowLeft"); // collapse it
  await expect(focused(page)).toHaveAttribute("aria-expanded", "false");
  await page.keyboard.press("End");
  await expect(focused(page)).toHaveAccessibleName(/^origin https:\/\/api\.demo\.example\.test/);
  await page.keyboard.press("Home");
  await expect(focused(page)).toHaveAccessibleName(/^service demo-legacy/);
  await expect(tree.locator('[role="treeitem"][tabindex="0"]')).toHaveCount(1);
  await expect(page.getByRole("region", { name: "Exports of the focused tree node" })).toBeVisible();

  // No keyboard trap: Tab leaves the tree.
  await page.keyboard.press("Tab");
  expect(await page.evaluate(() => document.activeElement?.getAttribute("role"))).not.toBe("treeitem");

  const axe = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include('[role="tree"]').analyze();
  expect(axe.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
  expect(network).toEqual([]);
});

test("a click selects an operation and collapsing its branch keeps the tab stop on a visible ancestor", async ({
  page,
}) => {
  await openAs(page, ROUTE);
  const tree = page.getByRole("tree", { name: "API services, origins and operations" });
  await tree.getByRole("treeitem", { name: /^service demo-shop/ }).click();
  // The root origin (demo-shop also has the /v1 base-path origin of its imported document).
  await tree.getByRole("treeitem", { name: /^origin https:\/\/api\.demo\.example\.test:443\/ / }).click();
  const op = tree.getByRole("treeitem", { name: /GET\s*\/v1\/items/ });
  await op.click();
  await expect(op).toHaveAttribute("aria-selected", "true");
  await expect(op).toBeFocused();
  await tree.getByRole("treeitem", { name: /^service demo-shop/ }).click(); // collapse the service
  await expect(tree.getByRole("treeitem")).toHaveCount(2);
  await expect(tree.locator('[role="treeitem"][tabindex="0"]')).toHaveAccessibleName(/^service demo-shop/);
});
