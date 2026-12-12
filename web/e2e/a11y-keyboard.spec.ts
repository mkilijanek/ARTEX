import { expect, type Page, test } from "@playwright/test";

import { openAs } from "./support";
import { readFileSync } from "node:fs";
import { join } from "node:path";

// Keyboard, focus-management and role criteria of issue #287 (WCAG 2.1.1, 2.1.2, 2.4.1, 2.4.3, 2.4.7, 3.2.x, 4.1.3).
// The focus-indicator count is a ratchet like the axe baseline: it is recorded on Chromium, may not grow anywhere and
// must shrink with a baseline update on Chromium.
const baseline: { focusIndicatorMissing: Record<string, number> } = JSON.parse(
  readFileSync(join(__dirname, "baselines", "keyboard.json"), "utf8"),
);

interface Stop {
  id: string;
  visible: boolean;
  indicator: boolean;
}

/** Presses Tab `n` times and describes each focus stop. `indicator` = a rendered outline, ring (box-shadow) or border change. */
async function tabStops(page: Page, n: number): Promise<Stop[]> {
  const stops: Stop[] = [];
  for (let i = 0; i < n; i++) {
    await page.keyboard.press("Tab");
    stops.push(
      await page.evaluate(() => {
        const el = document.activeElement as HTMLElement | null;
        if (!el || el === document.body) return { id: "body", visible: true, indicator: true };
        const r = el.getBoundingClientRect();
        const cs = getComputedStyle(el);
        const outline = cs.outlineStyle !== "none" && Number.parseFloat(cs.outlineWidth) > 0;
        const shadow = cs.boxShadow !== "none";
        const path: string[] = [];
        for (let e: Element | null = el; e && path.length < 4; e = e.parentElement) {
          path.push(`${e.tagName.toLowerCase()}${e.id ? `#${e.id}` : ""}`);
        }
        const label = (el.getAttribute("aria-label") ?? el.textContent ?? "").trim().slice(0, 24);
        return {
          id: `${path.join("<")}[${label}]`,
          visible: r.width > 0 && r.height > 0 && cs.visibility !== "hidden",
          indicator: outline || shadow,
        };
      }),
    );
  }
  return stops;
}

for (const route of ["/dashboard/", "/function/findings/", "/function/tasks/"]) {
  test(`keyboard: tab traversal of ${route} has no trap and visible stops`, async ({ page }, info) => {
    await openAs(page, route);
    const stops = await tabStops(page, 70);
    const real = stops.filter((s) => s.id !== "body");
    expect(real.length, "Tab must reach interactive controls").toBeGreaterThan(20);
    // 2.1.2 no keyboard trap: 70 presses must visit many distinct elements, never stay on one.
    expect(new Set(real.map((s) => s.id)).size).toBeGreaterThan(20);
    // Every stop is rendered (a focus stop on a hidden element is a 2.4.7 failure).
    expect(real.filter((s) => !s.visible).map((s) => s.id)).toEqual([]);
    // Shift+Tab goes back (2.1.1/2.4.3 sanity).
    const before = await page.evaluate(() => document.activeElement?.tagName);
    await page.keyboard.press("Shift+Tab");
    await page.keyboard.press("Tab");
    expect(await page.evaluate(() => document.activeElement?.tagName)).toBe(before);

    const missing = real.filter((s) => !s.indicator).length;
    await info.attach("focus-stops.json", {
      body: JSON.stringify({ route, missing, stops }, null, 2),
      contentType: "application/json",
    });
    const known = baseline.focusIndicatorMissing[route] ?? 0;
    expect(missing, `more stops without a visible focus indicator than the baseline on ${route}`).toBeLessThanOrEqual(
      known,
    );
    if (info.project.name === "chromium")
      expect(missing, `fewer than the baseline on ${route}: tighten e2e/baselines/keyboard.json`).toBe(known);
  });
}

test("focus: a dialog takes focus, closes on Escape and returns focus to its trigger", async ({ page }) => {
  await openAs(page, "/function/tasks/");
  const trigger = page.getByRole("button", { name: "New task" });
  await trigger.focus();
  await page.keyboard.press("Enter");
  const dialog = page.getByRole("dialog");
  await expect(dialog).toBeVisible();
  expect(await dialog.evaluate((d) => d.contains(document.activeElement))).toBe(true);
  // Focus must stay inside the modal while tabbing (2.4.3).
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press("Tab");
    expect(await dialog.evaluate((d) => d.contains(document.activeElement)), `Tab ${i + 1} left the dialog`).toBe(true);
  }
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();
});

test("focus: a polling refresh does not move focus", async ({ page }) => {
  await page.clock.install();
  await openAs(page, "/function/tasks/");
  const search = page.getByRole("textbox").first();
  await search.focus();
  await page.keyboard.type("scan");
  await expect(search).toBeFocused();
  // Count DOM mutations so the test proves a timer really fired and re-rendered (mock data is identical on every poll).
  await page.evaluate(() => {
    const w = window as unknown as { __mutations: number };
    w.__mutations = 0;
    new MutationObserver((m) => {
      w.__mutations += m.length;
    }).observe(document.body, { subtree: true, childList: true, characterData: true, attributes: true });
  });
  // Run several poll periods of the list (and the 1 s clock tick) in virtual time.
  for (let i = 0; i < 6; i++) await page.clock.runFor(10_000);
  expect(
    await page.evaluate(() => (window as unknown as { __mutations: number }).__mutations),
    "no timer-driven update happened",
  ).toBeGreaterThan(0);
  await expect(search).toBeFocused();
  await expect(search).toHaveValue("scan");
});

test("role: an analyst is refused an admin page with an announced explanation and a keyboard path out", async ({
  page,
}) => {
  await openAs(page, "/system/settings/", { role: "analyst" });
  await expect(page.getByText("This System page needs the administrator role.")).toBeVisible();
  const back = page.getByRole("link", { name: "Go to Tasks" });
  await back.focus();
  await expect(back).toBeFocused();
  const nav = page.getByRole("link", { name: "System Settings" });
  await expect(nav, "admin navigation is not offered to an analyst").toHaveCount(0);
});

test("role: an admin sees the admin navigation", async ({ page }) => {
  await openAs(page, "/dashboard/", { role: "admin" });
  await expect(page.getByRole("link", { name: "System Settings" })).toBeVisible();
});

test("theme: the dark cookie really switches the theme (guards the light/dark contrast scans)", async ({ page }) => {
  await openAs(page, "/dashboard/", { theme: "dark" });
  expect(await page.evaluate(() => document.documentElement.dataset.themeMode)).toBe("dark");
  await openAs(page, "/dashboard/", { theme: "light" });
  expect(await page.evaluate(() => document.documentElement.dataset.themeMode)).toBe("light");
});

test("bypass blocks: a main landmark exists (2.4.1, technique ARIA11); a skip link is NOT required here", async ({
  page,
}, info) => {
  await openAs(page, "/dashboard/");
  expect(await page.locator("main, [role=main]").count()).toBeGreaterThan(0);
  // Informational only: the first Tab stop is recorded so a missing skip link stays visible in the report.
  await page.keyboard.press("Tab");
  const first = await page.evaluate(() => document.activeElement?.textContent?.trim().slice(0, 40) ?? "");
  await info.attach("first-tab-stop.txt", { body: first, contentType: "text/plain" });
});
