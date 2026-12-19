import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { MOCK_ASM_HOSTILE as H, MOCK_ASM_HOSTILE_SCHEDULE_ID, MOCK_OPENAPI_SLOW_MS } from "../src/lib/mock/asm";
import { openAs, WCAG_TAGS } from "./support";

// #512 (#282): the omission manifest of the OpenAPI 3.1 export, next to its download on ASM Inventory -> APIs. The mock
// build answers openapi.json with only its x-artex-inventory lists (lib/mock/asm.ts): schedule 9001 a short manifest,
// schedule 9003 (MOCK_ASM_HOSTILE) markup, a right-to-left override and overlong values in every field and more entries
// than the page shows. Both lists show as text, bounded, values outside their grammar as "(unreadable value)", and no
// value becomes markup. Chromium and Firefox both run it; it owns no baseline.

const MANIFEST = /^Omission manifest of the OpenAPI 3\.1 of origin /;
const PROJECTION = "Not representable in OpenAPI (x-artex-inventory.omissions)";
const EXPORTED = "Left out before the projection (x-artex-inventory.export_omissions)";

async function openManifest(page: Page, route: string) {
  const network: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api")) network.push(`${r.method()} ${r.url()}`);
  });
  await openAs(page, route);
  const box = page.getByTestId("openapi-omissions").first();
  await box.getByRole("button", { name: MANIFEST }).click();
  await expect(box.getByRole("region", { name: PROJECTION })).toBeVisible();
  return { box, network };
}

async function axe(page: Page) {
  const r = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include('[data-testid="openapi-omissions"]').analyze();
  expect(r.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

test("the OpenAPI omission manifest lists both omission lists next to the download", async ({ page }) => {
  const { box, network } = await openManifest(page, "/system/asm/apis/?schedule=9001");
  const projection = box.getByRole("region", { name: PROJECTION });
  await expect(projection).toContainText(`${PROJECTION}: 3`);
  // #324: a withheld declared response is named by its operation and its status selector.
  await expect(projection.getByRole("listitem")).toHaveText([
    `unsupported_or_unknown_method ${"f".repeat(64)}`,
    `response_description_markup ${"a".repeat(64)} response 404`,
    `response_description_redacted ${"a".repeat(64)} response 5XX`,
  ]);
  const exported = box.getByRole("region", { name: EXPORTED });
  await expect(exported).toContainText(`${EXPORTED}: 2`);
  await expect(exported.getByRole("listitem")).toHaveText([
    `origin_unknown (operation) ${"c".repeat(64)} applies to the whole selection, not only this origin`,
    `schema_claim_invalid (parameter_schema) ${"4".repeat(64)}`,
  ]);
  await expect(box).toContainText("Every record stays in the canonical JSON export.");
  await axe(page);
  expect(network).toEqual([]);
});

test("a hostile OpenAPI omission manifest is bounded and inert", async ({ page }) => {
  const { box, network } = await openManifest(page, `/system/asm/apis/?schedule=${MOCK_ASM_HOSTILE_SCHEDULE_ID}`);
  const projection = box.getByRole("region", { name: PROJECTION });
  await expect(projection).toContainText(`${PROJECTION}: 60`);
  await expect(projection.getByRole("listitem")).toHaveCount(50);
  await expect(projection).toContainText("10 more in the file (the first 50 are shown).");
  await expect(projection.getByRole("listitem").first()).toHaveText("(unreadable value) (unreadable value)");
  // A status outside the selector grammar (#324) reads unreadable as well.
  await expect(projection.getByRole("listitem").nth(1)).toHaveText(
    `(unreadable value) ${"8".repeat(64)} response (unreadable value)`,
  );
  const exported = box.getByRole("region", { name: EXPORTED });
  await expect(exported.getByRole("listitem")).toHaveText([
    `(unreadable value) ((unreadable value)) ${"0".repeat(63)}a`,
    `schema_claim_invalid (parameter_schema) ${"0".repeat(63)}b`,
  ]);
  // No hostile value is echoed, and none became markup or script.
  const text = (await box.textContent()) ?? "";
  for (const v of [H.img, H.script, H.svg, H.jsURL, H.rtl, H.template, H.long])
    expect(text.includes(v), `the manifest echoes ${JSON.stringify(v.slice(0, 30))}`).toBe(false);
  const found = await page.evaluate(() => {
    const out: string[] = [];
    if ((window as unknown as { __artexXSS?: unknown }).__artexXSS !== undefined) out.push("window.__artexXSS is set");
    const box = document.querySelectorAll('[data-testid="openapi-omissions"] *');
    for (const el of Array.from(box)) {
      if (["IMG", "SVG", "SCRIPT", "A", "IFRAME"].includes(el.tagName.toUpperCase())) out.push(el.tagName);
      for (const a of Array.from(el.attributes)) if (a.name.toLowerCase().startsWith("on")) out.push(a.name);
    }
    return out;
  });
  expect(found).toEqual([]);
  await axe(page);
  expect(network).toEqual([]);
});

// #512 review: the manifest belongs to the exact scope it was read for. The demo mock (lib/mock/asm.ts, mockDemoOpenAPI)
// answers the service tree's documents by scope: demo-shop at the root https origin late, demo-legacy at /api with 503,
// demo-legacy at its http origin without export_omissions, and the operation GET /items with another origin's document.
const TREE = "API services, origins and operations";
const SHOP_ROOT = /^origin https:\/\/api\.demo\.example\.test:443\/ /;
const SHOP_V1 = /^origin https:\/\/api\.demo\.example\.test:443\/v1/;
const BUSY = "Reading the omission manifest…";
const ANY_MANIFEST = /^Omission manifest of the OpenAPI 3\.1 of /;

async function focusOrigin(page: Page, service: RegExp, origin: RegExp) {
  const tree = page.getByRole("tree", { name: TREE });
  const svc = tree.getByRole("treeitem", { name: service });
  if ((await svc.getAttribute("aria-expanded")) !== "true") await svc.click();
  await tree.getByRole("treeitem", { name: origin }).click();
  const box = page.getByRole("region", { name: "Exports of the focused tree node" }).getByTestId("openapi-omissions");
  return { box, button: box.getByRole("button", { name: ANY_MANIFEST }) };
}

async function noManifest(box: ReturnType<Page["getByTestId"]>) {
  await expect(box.getByRole("region", { name: PROJECTION })).toHaveCount(0);
  await expect(box.getByRole("region", { name: EXPORTED })).toHaveCount(0);
  await expect(box).not.toContainText("Read for ");
}

test("a manifest read for one origin is never shown after the focus moved to another", async ({ page }) => {
  const network: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api")) network.push(`${r.method()} ${r.url()}`);
  });
  await openAs(page, "/system/asm/apis/?schedule=9001");
  const slow = await focusOrigin(page, /^service demo-shop/, SHOP_ROOT);
  await slow.button.click();
  await expect(slow.box).toContainText(BUSY);
  // The focus moves to the /v1 origin while the root origin's document is still on its way.
  const v1 = await focusOrigin(page, /^service demo-shop/, SHOP_V1);
  await expect(v1.box).not.toContainText(BUSY);
  await expect(v1.button).toBeEnabled();
  await page.waitForTimeout(MOCK_OPENAPI_SLOW_MS + 500); // the late answer arrives and is dropped
  await noManifest(v1.box);
  // The /v1 origin's own manifest, labelled with the scope it was read for.
  await v1.button.click();
  await expect(v1.box.getByRole("region", { name: PROJECTION })).toBeVisible();
  await expect(v1.box).toContainText(`Read for schedule 9001, service demo-shop, origin ${"da".repeat(8)}`);
  await expect(v1.box).toContainText("not gaps in scan coverage");
  // Back to the root origin: nothing of the /v1 read is shown there.
  const back = await focusOrigin(page, /^service demo-shop/, SHOP_ROOT);
  await noManifest(back.box);
  await axe(page);
  expect(network).toEqual([]);
});

test("a manifest read can be cancelled and its late answer is dropped", async ({ page }) => {
  await openAs(page, "/system/asm/apis/?schedule=9001");
  const { box, button } = await focusOrigin(page, /^service demo-shop/, SHOP_ROOT);
  await button.click();
  await expect(box).toContainText(BUSY);
  await box.getByRole("button", { name: "Cancel" }).click();
  await expect(box).toContainText("Omission manifest not read: the request was cancelled.");
  await page.waitForTimeout(MOCK_OPENAPI_SLOW_MS + 500);
  await expect(box).toContainText("Omission manifest not read: the request was cancelled.");
  await noManifest(box);
  await expect(box.getByRole("alert")).toHaveCount(0);
  await expect(button).toBeEnabled();
});

test("a failed manifest read shows its typed error and no manifest", async ({ page }) => {
  await openAs(page, "/system/asm/apis/?schedule=9001");
  const { box, button } = await focusOrigin(
    page,
    /^service demo-legacy/,
    /^origin http:\/\/legacy\.demo\.example\.test:80\/api/,
  );
  await button.click();
  await expect(box.getByRole("alert")).toContainText("Export timed out");
  await expect(box.getByRole("alert")).toContainText("nothing was downloaded");
  await noManifest(box);
  await axe(page);
});

test("a document without its export_omissions list says the manifest is unavailable, never none", async ({ page }) => {
  await openAs(page, "/system/asm/apis/?schedule=9001");
  const { box, button } = await focusOrigin(
    page,
    /^service demo-legacy/,
    /^origin http:\/\/legacy\.demo\.example\.test:80\/ /,
  );
  await button.click();
  await expect(box).toContainText(
    `Omission manifest unavailable: the document of schedule 9001, service demo-legacy, origin ${"e".repeat(16)} carries no readable x-artex-inventory omission lists.`,
  );
  await expect(box).not.toContainText("None listed.");
  await noManifest(box);
});

test("a document that states another scope than requested is not shown", async ({ page }) => {
  await openAs(page, `/system/asm/apis/?schedule=9001&operation=${"ad".repeat(32)}`);
  const box = page.getByRole("region", { name: "Operation detail" }).getByTestId("openapi-omissions");
  await box.getByRole("button", { name: ANY_MANIFEST }).click();
  await expect(box).toContainText(
    "Omission manifest not shown: the document does not state the scope it was requested for",
  );
  await noManifest(box);
});
