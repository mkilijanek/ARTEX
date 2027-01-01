import { expect, test } from "@playwright/test";

import { openAs } from "./support";

// GHSA-p3h6-j5w2-883w: an image in agent-written Markdown (here the mock report of f-16) must not make the browser
// fetch anything when an operator opens the view. Only the inline raster data: image renders; every other source is a
// text placeholder, and an http(s) one is a link that opens only on an explicit click.
test("agent-written Markdown images fetch nothing", async ({ page }) => {
  const requests: string[] = [];
  page.context().on("request", (r) => requests.push(r.url()));
  await openAs(page, "/function/findings/detail/?id=f-16");
  await expect(page.getByText("The service account")).toBeVisible();
  await page.waitForLoadState("networkidle");
  const origin = new URL(page.url()).origin;
  expect(requests.filter((u) => u.includes("collector.invalid"))).toEqual([]);
  expect(requests.filter((u) => u.startsWith(`${origin}/api/`))).toEqual([]);
  expect(requests.filter((u) => !u.startsWith(origin) && !u.startsWith("data:"))).toEqual([]);

  for (const alt of ["exfil", "relative", "protocol-relative", "svg", "ref-image"]) {
    await expect(page.getByText(`[image: ${alt}]`)).toBeVisible();
  }
  const blocked = page.locator("[data-blocked-image]");
  await expect(blocked).toHaveCount(5);
  await expect(blocked.locator("img")).toHaveCount(0);
  const open = page.getByRole("link", { name: "https://collector.invalid/p.png?d=svc_sql" });
  await expect(open).toHaveAttribute("target", "_blank");
  await expect(open).toHaveAttribute("rel", "noopener noreferrer");

  const pixel = page.getByRole("img", { name: "pixel" });
  await expect(pixel).toBeVisible();
  expect(await pixel.getAttribute("src")).toMatch(/^data:image\/png;base64,/);
});
