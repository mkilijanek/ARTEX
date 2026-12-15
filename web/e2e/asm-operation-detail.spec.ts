import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { openAs, type Theme, WCAG_TAGS } from "./support";

// Operation detail of ASM Inventory -> APIs (#282 on the #486 read routes) over the synthetic mock inventory
// (lib/mock/asm.ts, schedule 9001, example.test hosts): schema with nested fields, evidence on demand, paged claim
// changes and the truncation notices. Chromium and Firefox both run it; it owns no baseline.
const ROUTE = "/system/asm/apis/?schedule=9001";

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
  test(`operation detail by keyboard: nested schema, evidence, paged claim changes, bounds (${theme})`, async ({
    page,
  }) => {
    const network = watchNetwork(page);
    await openAs(page, ROUTE, { theme });
    const tree = page.getByRole("tree", { name: "API services, origins and operations" });

    // Open GET /v1/items with the keyboard only.
    await tree.getByRole("treeitem").first().focus();
    await page.keyboard.press("ArrowDown"); // demo-shop
    await page.keyboard.press("ArrowRight"); // expand
    await page.keyboard.press("ArrowRight"); // its origin
    await page.keyboard.press("Enter"); // expand the origin
    await page.keyboard.press("ArrowDown");
    await expect(focused(page)).toHaveAccessibleName(/GET\s*\/v1\/items/);
    await page.keyboard.press("Enter"); // select
    await expect(focused(page)).toHaveAttribute("aria-selected", "true");

    const detail = page.getByRole("region", { name: "Operation detail" });
    await expect(detail).toBeVisible();
    const schema = detail.getByRole("region", { name: "Request and response schema" });
    // Grouped by direction / status / location / media type; the query parameter states no type: unknown.
    await expect(schema.getByText("request / query", { exact: true })).toBeVisible();
    await expect(schema.getByText("response / status 200 / body / application/json", { exact: true })).toBeVisible();
    await expect(detail.getByText("unknown (no source documents it)")).toBeVisible(); // authentication
    // The first schema page ended at the claim bound, and says so.
    await expect(schema.getByText(/^truncated_by max_claims: .*\(20000 claims\)/)).toBeVisible();
    // Claim changes of this operation lost details to retention: shown, never hidden.
    const changes = detail.getByRole("region", { name: "Claim changes" });
    await expect(changes.getByText(/^claim_changes_status details_pruned: /)).toBeVisible();

    // Load the next schema page by keyboard: the notice goes, the nested fields arrive.
    const more = schema.getByRole("button", { name: "Load more parameters" });
    await more.focus();
    await page.keyboard.press("Enter");
    await expect(schema.getByText(/^truncated_by /)).toHaveCount(0);

    // Expand the nested schema with the keyboard (disclosure buttons, bounded depth).
    const items = schema.getByRole("button", { name: /^items, 1 nested field$/ });
    await expect(items).toHaveAttribute("aria-expanded", "false");
    await items.focus();
    await page.keyboard.press("Enter");
    await expect(items).toHaveAttribute("aria-expanded", "true");
    const item = schema.getByRole("button", { name: /^items\[\], 2 nested fields$/ });
    await item.focus();
    await page.keyboard.press("Space");
    await expect(item).toHaveAttribute("aria-expanded", "true");
    await expect(schema.getByText("items[].id", { exact: true })).toBeVisible();
    await expect(schema.getByText("items[].name", { exact: true })).toBeVisible();

    // Evidence of one nested field, on demand.
    const load = schema.getByRole("button", { name: "Load evidence of items[].id" });
    await load.focus();
    await page.keyboard.press("Enter");
    const ev = schema.getByRole("region", { name: "Evidence of items[].id" });
    await expect(ev.getByText("run-13-asm_http_fingerprint-000000000002")).toBeVisible();
    await expect(ev.getByText("#13", { exact: true })).toBeVisible();
    await expect(ev.getByRole("definition").filter({ hasText: /^observed \(observation\)$/ })).toHaveCount(2);
    await axeDetail(page);

    // POST /v1/orders/{orderId}: its claim changes come two per page; load the rest by keyboard.
    await tree.getByRole("treeitem", { name: /POST\s*\/v1\/orders/ }).focus();
    await page.keyboard.press("Enter");
    await expect(detail.getByText("documented: http-bearer")).toBeVisible();
    await expect(changes.getByRole("listitem")).toHaveCount(2);
    await expect(changes.getByText(/^truncated_by limit: /)).toBeVisible();
    await expect(changes.getByText("claim_changes_status recorded: 2+ claim changes loaded")).toBeVisible();
    const moreCC = changes.getByRole("button", { name: "Load more claim changes" });
    await moreCC.focus();
    await page.keyboard.press("Enter");
    await expect(changes.getByRole("listitem")).toHaveCount(3);
    await expect(changes.getByText("claim_changes_status recorded: 3 claim changes loaded")).toBeVisible();
    await expect(changes.getByText(/^truncated_by /)).toHaveCount(0);
    await expect(changes.getByRole("button", { name: "Load more claim changes" })).toHaveCount(0);
    await axeDetail(page);

    // No "try it out" anywhere, and nothing left the page.
    await expect(page.getByRole("button", { name: /try it out/i })).toHaveCount(0);
    expect(network).toEqual([]);
  });
}
