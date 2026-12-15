import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { MOCK_ASM_HOSTILE as H, MOCK_ASM_HOSTILE_SCHEDULE_ID } from "../src/lib/mock/asm";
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
  await expect(projection).toContainText(`${PROJECTION}: 1`);
  await expect(projection.getByRole("listitem")).toHaveText([`unsupported_or_unknown_method ${"f".repeat(64)}`]);
  const exported = box.getByRole("region", { name: EXPORTED });
  await expect(exported).toContainText(`${EXPORTED}: 2`);
  await expect(exported.getByRole("listitem")).toHaveText([
    `origin_unknown (operation) ${"c".repeat(64)}`,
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
  await expect(projection.getByRole("listitem").nth(1)).toHaveText(`(unreadable value) ${"8".repeat(64)}`);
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
