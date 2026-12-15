import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { openAs, type Theme, WCAG_TAGS } from "./support";

// Observed/declared correlation in the operation detail of ASM Inventory -> APIs (#282 on #431 requirement 2), over the
// synthetic mock inventory (lib/mock/asm.ts, schedule 9001, example.test hosts): GET /v1/items (scanned) is an instance
// of the imported GET /items of base path /v1; GET /api/orders/42 matches two imported templates of /api and is not
// linked. Chromium and Firefox both run it; it owns no baseline.
const ROUTE = "/system/asm/apis/?schedule=9001";
const OBSERVED = "a".repeat(64);
const DECLARED = "ad".repeat(32);

const focused = (page: Page) => page.locator(":focus");

// Records every request that leaves the static mock page: another host, or the API (the mock answers in the page).
function watchNetwork(page: Page): string[] {
  const out: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api")) out.push(`${r.method()} ${r.url()}`);
  });
  return out;
}

async function axeDetail(page: Page) {
  const axe = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include('[aria-label="Operation detail"]').analyze();
  expect(axe.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

for (const theme of ["light", "dark"] as Theme[]) {
  test(`correlation links select the counterpart in the tree by keyboard; ambiguous shows candidates (${theme})`, async ({
    page,
  }) => {
    const network = watchNetwork(page);
    await openAs(page, ROUTE, { theme });
    const start = page.url();
    const tree = page.getByRole("tree", { name: "API services, origins and operations" });
    const detail = page.getByRole("region", { name: "Operation detail" });
    const corr = detail.getByRole("region", { name: "Observed and declared correlation" });

    // Open the scanned GET /v1/items with the keyboard only.
    await tree.getByRole("treeitem").first().focus();
    await page.keyboard.press("ArrowDown"); // demo-shop
    await page.keyboard.press("ArrowRight"); // expand
    await page.keyboard.press("ArrowRight"); // its root origin
    await page.keyboard.press("Enter"); // expand the origin
    await page.keyboard.press("ArrowDown");
    await expect(focused(page)).toHaveAccessibleName(/^GET\s*\/v1\/items/);
    await page.keyboard.press("Enter"); // select

    await expect(corr.getByText(/^Instance of declared/)).toContainText("(base path, literal path)");
    await expect(corr.getByText(DECLARED, { exact: true })).toBeVisible(); // the id, as text
    const toDeclared = corr.getByRole("link", { name: "GET /items", exact: true });
    await expect(toDeclared).toHaveAttribute("href", `/system/asm/apis/?schedule=9001&operation=${DECLARED}`);
    await axeDetail(page);

    // Follow it by keyboard: the declared operation is selected and focused in the tree, its branch opened.
    await toDeclared.focus();
    await page.keyboard.press("Enter");
    const declaredItem = tree.getByRole("treeitem", { name: /^GET\s*\/items\s*declared/ });
    await expect(declaredItem).toBeFocused();
    await expect(declaredItem).toHaveAttribute("aria-selected", "true");
    await expect(tree.locator('[role="treeitem"][tabindex="0"]')).toHaveCount(1);
    await expect(corr.getByText("Observed as:", { exact: true })).toBeVisible();
    const toObserved = corr.getByRole("link", { name: "GET /v1/items", exact: true });
    await expect(toObserved).toHaveAttribute("href", `/system/asm/apis/?schedule=9001&operation=${OBSERVED}`);
    await axeDetail(page);

    // And back.
    await toObserved.focus();
    await page.keyboard.press("Enter");
    const observedItem = tree.getByRole("treeitem", { name: /^GET\s*\/v1\/items/ });
    await expect(observedItem).toBeFocused();
    await expect(observedItem).toHaveAttribute("aria-selected", "true");
    await expect(corr.getByText(/^Instance of declared/)).toBeVisible();

    // The ambiguous scan of demo-legacy: not linked, two candidates, each a link.
    await page.keyboard.press("Home"); // demo-legacy
    await page.keyboard.press("ArrowRight"); // expand
    await page.keyboard.press("ArrowRight"); // its root origin
    await page.keyboard.press("Enter"); // expand the origin
    await page.keyboard.press("ArrowDown");
    await expect(focused(page)).toHaveAccessibleName(/^GET\s*\/api\/orders\/42/);
    await page.keyboard.press("Enter");
    await expect(corr.getByText(/^Not linked: ambiguous template .*, 2 candidates:$/)).toBeVisible();
    const candidates = corr.getByRole("link");
    await expect(candidates).toHaveCount(2);
    await expect(candidates.nth(0)).toHaveAccessibleName("GET /orders/{orderId}");
    await expect(candidates.nth(1)).toHaveAccessibleName("GET /orders/{id}");
    await axeDetail(page);
    await candidates.nth(1).focus();
    await page.keyboard.press("Enter");
    const candidateItem = tree.getByRole("treeitem", { name: /^GET\s*\/orders\/\{id\}\s*declared/ });
    await expect(candidateItem).toBeFocused();
    await expect(candidateItem).toHaveAttribute("aria-selected", "true");
    // A candidate is not linked either way: it has no correlation field, so nothing is shown.
    await expect(detail.getByText("Stored records only.")).toBeVisible();
    await expect(corr).toHaveCount(0);

    // An operation without a correlation field shows none.
    await tree.getByRole("treeitem", { name: /^GET\s*\/status/ }).focus();
    await page.keyboard.press("Enter");
    await expect(detail.getByText(/^GET\s*\/status$/)).toBeVisible();
    await expect(corr).toHaveCount(0);

    // Followed in place: the URL did not change, and nothing left the page.
    expect(page.url()).toBe(start);
    expect(network).toEqual([]);
  });
}

test("a correlation link opened on its own selects the operation; an invalid ?operation= selects nothing", async ({
  page,
}) => {
  const network = watchNetwork(page);
  await openAs(page, `${ROUTE}&operation=${DECLARED}`);
  const detail = page.getByRole("region", { name: "Operation detail" });
  await expect(detail.getByText("Observed as:", { exact: true })).toBeVisible();

  await openAs(page, `${ROUTE}&operation=javascript:alert(1)`);
  await expect(page.getByRole("region", { name: "Operation detail" })).toHaveCount(0);
  await expect(page.getByText("Select an operation in the tree for its parameters and evidence.")).toBeVisible();
  expect(network).toEqual([]);
});
