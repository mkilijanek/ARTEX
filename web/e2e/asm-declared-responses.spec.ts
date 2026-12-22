import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import {
  MOCK_ASM_HOSTILE as H,
  MOCK_ASM_HOSTILE_DESCRIPTIONS,
  MOCK_ASM_HOSTILE_SCHEDULE_ID,
} from "../src/lib/mock/asm";
import { openAs, type Theme, WCAG_TAGS } from "./support";

// Declared responses in the operation detail of ASM Inventory -> APIs (#282 on #324 option 3 and the #486 read routes),
// over the synthetic mock inventory (lib/mock/asm.ts: schedule 9001, example.test hosts, and the hostile schedule 9003):
// the status and the validated description of each declared response, the withheld ones named by reason, unknown told
// apart from none and from not documented, and a hostile answer shown as inert text. Chromium and Firefox both run it; it
// owns no baseline.
const ROUTE = "/system/asm/apis/?schedule=9001";
const HOSTILE = `/system/asm/apis/?schedule=${MOCK_ASM_HOSTILE_SCHEDULE_ID}`;
const ORDER = "b".repeat(64);
const ITEMS = "a".repeat(64);
const DECLARED_ITEMS = "ad".repeat(32);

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
  test(`declared responses of an operation: retained text, withheld reasons, unknown and not documented (${theme})`, async ({
    page,
  }) => {
    const network = watchNetwork(page);
    await openAs(page, ROUTE, { theme });
    const tree = page.getByRole("tree", { name: "API services, origins and operations" });
    const detail = page.getByRole("region", { name: "Operation detail" });
    const declared = detail.getByRole("region", { name: "Declared responses" });

    // Open GET /v1/items (observed only) with the keyboard only: no declared-response record, not "none declared".
    await tree.getByRole("treeitem").first().focus();
    await page.keyboard.press("ArrowDown"); // demo-shop
    await page.keyboard.press("ArrowRight"); // expand
    await page.keyboard.press("ArrowRight"); // its origin
    await page.keyboard.press("Enter"); // expand the origin
    await page.keyboard.press("ArrowDown");
    await expect(focused(page)).toHaveAccessibleName(/^GET\s*\/v1\/items/);
    await page.keyboard.press("Enter");
    await expect(detail).toContainText(ITEMS);
    await expect(declared.getByText("No declared-response record", { exact: true })).toBeVisible();
    await expect(declared.getByRole("list", { name: "Declared responses by status" })).toHaveCount(0);

    // POST /v1/orders/{orderId}: the declared responses, in the order of the server.
    await tree.getByRole("treeitem", { name: /POST\s*\/v1\/orders/ }).focus();
    await page.keyboard.press("Enter");
    await expect(detail).toContainText(ORDER);
    await expect(declared.getByText("Responses declared", { exact: true })).toBeVisible();
    const items = declared.getByRole("list", { name: "Declared responses by status" }).getByRole("listitem");
    await expect(items).toHaveText([
      "Status 204 declares no contentDescription: Deleted.",
      "Status 404 declares no contentDescription: No such order.",
      "Status 418 declares no contentWithheld: the description contains markup",
      "Status 5XX declares contentDescription: Server error.",
    ]);
    // Nothing of a withheld text, no body, no media type: the page names only what was declared.
    await expect(declared).not.toContainText("application/json");
    await axeDetail(page);

    // The imported GET /items (revision stored before declared responses): unknown, and said so.
    await page.goto(`${ROUTE}&operation=${DECLARED_ITEMS}`);
    await expect(declared.getByText("Declared responses unknown", { exact: true })).toBeVisible();
    await expect(declared).toContainText("Nothing is reconstructed");
    await axeDetail(page);

    // Read only: no "try it out", and nothing left the page.
    await expect(page.getByRole("button", { name: /try it out/i })).toHaveCount(0);
    expect(network).toEqual([]);
  });
}

test("hostile declared responses render as plain text: special characters spelled out, markup, Markdown and entities literal, no link or image", async ({
  page,
}) => {
  const events: string[] = [];
  page.on("dialog", (d) => {
    events.push(`dialog ${d.type()}`);
    void d.dismiss();
  });
  page.on("pageerror", (e) => events.push(`page error: ${e.message}`));
  await openAs(page, HOSTILE);
  const tree = page.getByRole("tree", { name: "API services, origins and operations" });
  await tree.getByRole("treeitem", { name: /^service long-x+-end/ }).click();
  await tree
    .getByRole("treeitem", { name: /^origin https:\/\// })
    .last()
    .click();
  await tree.getByRole("treeitem", { name: /^POST/ }).click();
  const detail = page.getByRole("region", { name: "Operation detail" });
  const declared = detail.getByRole("region", { name: "Declared responses" });
  const rows = declared.getByRole("list", { name: "Declared responses by status" }).getByRole("listitem");
  await expect(rows).toHaveCount(1 + MOCK_ASM_HOSTILE_DESCRIPTIONS.length + 2);

  // A right-to-left override, a newline and a zero-width space are spelled out; the text is not reordered or split.
  await expect(rows.nth(0)).toContainText("Description: invoice[U+202E]txt.exe[U+000A][U+200B]end");
  // HTML, Markdown and entity forms are shown literally: the characters stay as sent, nothing is decoded or made a link.
  for (const [i, text] of MOCK_ASM_HOSTILE_DESCRIPTIONS.entries()) {
    const row = rows.nth(1 + i);
    await expect(row.locator("bdi")).toHaveText(text);
    await expect(row.locator("bdi *")).toHaveCount(0);
  }
  const tail = 1 + MOCK_ASM_HOSTILE_DESCRIPTIONS.length;
  // Withheld by the server: its reason, never the text it came with.
  await expect(rows.nth(tail)).toContainText("Withheld: the description contains markup");
  // A status outside its grammar, a content flag that is no boolean and a status code with markup are unreadable.
  await expect(rows.nth(tail + 1)).toContainText("Status (unreadable value) content unreadable");
  await expect(rows.nth(tail + 1)).toContainText("Description unreadable");
  // The text of a withheld response is in no row.
  await expect(rows.filter({ hasText: H.script })).toHaveCount(0);
  const found = await page.evaluate(() => {
    const out: string[] = [];
    if ((window as unknown as { __artexXSS?: unknown }).__artexXSS !== undefined) out.push("window.__artexXSS is set");
    for (const el of Array.from(document.querySelectorAll('[aria-label="Declared responses"] *'))) {
      if (
        [
          "IMG",
          "SVG",
          "SCRIPT",
          "A",
          "IFRAME",
          "B",
          "STRONG",
          "EM",
          "I",
          "CODE",
          "LINK",
          "PICTURE",
          "OBJECT",
          "EMBED",
        ].includes(el.tagName.toUpperCase())
      )
        out.push(el.tagName);
      for (const a of Array.from(el.attributes)) if (a.name.toLowerCase().startsWith("on")) out.push(a.name);
    }
    return out;
  });
  expect(found).toEqual([]);
  expect(events).toEqual([]);
  await axeDetail(page);
});
