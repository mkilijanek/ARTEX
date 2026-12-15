import AxeBuilder from "@axe-core/playwright";
import { expect, type Page, test } from "@playwright/test";

import { MOCK_ASM_HOSTILE as H, MOCK_ASM_HOSTILE_SCHEDULE_ID, MOCK_ASM_SCHEDULE_ID } from "../src/lib/mock/asm";
import { openAs, WCAG_TAGS } from "./support";

// Cross-run change explorer of a schedule (#513) on the mock build (lib/mock/asm.ts): run 13 (partial) records new and
// unverified entries, run 12 (complete) recorded removals, run 11 (failed) has no changes.json. Schedule 9003 names
// hostile assets in its runs' changes.json; they must render as inert text.

const EXPLORER = `/system/asm/changes/?schedule=${MOCK_ASM_SCHEDULE_ID}`;

// The explorer's cards only: the app shell's own known findings are owned by the a11y-axe baseline.
async function axe(page: Page, selector: string) {
  await page.mouse.move(0, 0); // a fixed pointer, so each scan sees the same hover state
  const r = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include(selector).analyze();
  expect(
    r.violations.map(
      (v) =>
        `${v.id}: ${v.nodes.map((n) => `${n.target.join(" ")} ${n.html.slice(0, 400)} ${n.failureSummary ?? ""}`).join(" | ")}`,
    ),
  ).toEqual([]);
}

test("the change explorer lists every run's recorded changes and is driven by keyboard", async ({ page }) => {
  const outside: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api")) outside.push(`${r.method()} ${r.url()}`);
  });
  // Reached from the schedule's runs card.
  await openAs(page, "/system/asm/");
  await page.getByRole("button", { name: "Show runs of Synthetic demo schedule", exact: true }).click();
  const link = page.getByRole("link", { name: "Changes across runs" });
  await expect(link).toHaveAttribute("href", new RegExp(`^/system/asm/changes/?\\?schedule=${MOCK_ASM_SCHEDULE_ID}$`));

  await openAs(page, EXPLORER);
  await expect(page.getByRole("heading", { name: "Changes across runs of Synthetic demo schedule" })).toBeVisible();
  const runsCard = page.locator('[data-slot="card"]', { has: page.getByText("Runs read", { exact: true }) });
  // The failed run without changes.json is listed as unavailable, not as a run without changes.
  const failed = runsCard.getByRole("row", { name: /run #11/ });
  await expect(failed).toContainText("changes.json not available");
  await expect(runsCard.getByRole("row", { name: /run #13/ })).toContainText("diff not complete");

  const records = page.locator('[data-slot="card"]', { has: page.getByText("Change records", { exact: true }) });
  const table = records.getByRole("table");
  // Newest run first.
  await expect(table.getByRole("row").nth(1)).toContainText("run #13");
  // Every row links to its run and the run's coverage, built from the id only.
  await expect(table.getByRole("link", { name: "run #12" }).first()).toHaveAttribute(
    "href",
    /^\/system\/asm\/run\/?\?id=12$/,
  );
  await expect(table.getByRole("link", { name: "coverage of run #12" }).first()).toHaveAttribute(
    "href",
    /^\/system\/asm\/run\/?\?id=12#coverage$/,
  );
  // Unverified and pending records are never resolved.
  await expect(table.getByText("unverified (absence not proven, not resolved)").first()).toBeVisible();
  await expect(table.getByText("pending resolution (still open, not resolved)")).toBeVisible();

  // Keyboard: Tab reaches the kind filter (with a visible focus ring); the filters then narrow the records.
  const kind = page.getByLabel("Change kind");
  let reached = false;
  for (let i = 0; i < 80 && !reached; i++) {
    await page.keyboard.press("Tab");
    reached = await kind.evaluate((el) => el === document.activeElement);
  }
  expect(reached, "Tab reaches the change kind filter").toBe(true);
  expect(await kind.evaluate((el) => getComputedStyle(el).boxShadow)).not.toBe("none");
  await kind.selectOption("removed");
  // Only run 12's recorded removals remain; the partial run recorded none.
  await expect(table.getByRole("row")).toHaveCount(4);
  await expect(table).not.toContainText("run #13");
  await expect(table.getByText("resolved", { exact: true })).toBeVisible();

  await kind.selectOption("unverified");
  for (const label of await table.getByRole("row").allInnerTexts())
    expect(label).not.toMatch(/\tremoved\t|\tresolved\t/);

  // Asset or endpoint, then the run range.
  await kind.selectOption("");
  await page.keyboard.press("Tab");
  const asset = page.getByLabel("Asset or endpoint");
  await expect(asset).toBeFocused();
  await page.keyboard.type("192.0.2.10");
  await expect(table.getByRole("row")).toHaveCount(3);
  await asset.fill("");
  await page.getByLabel("From run").selectOption("13");
  await expect(table).not.toContainText("run #12");
  await page.getByLabel("From run").selectOption("");
  await page.getByLabel("To run").selectOption("12");
  await expect(table).not.toContainText("run #13");

  await axe(page, '[data-slot="card"]');

  // Enter on a coverage link opens the run with its coverage.json.
  const cov = table.getByRole("link", { name: "coverage of run #12" }).first();
  await cov.focus();
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/\/system\/asm\/run\/?\?id=12#coverage$/);
  await expect(page.getByRole("heading", { name: "Entries (check, target)" })).toBeVisible();
  expect(outside).toEqual([]);
});

// Status badges keep AA contrast on a hovered row (the row tint darkens their background), in both themes.
test("run status badges keep 4.5:1 contrast on a hovered row", async ({ page }) => {
  for (const theme of ["light", "dark"] as const) {
    await openAs(page, EXPLORER, { theme });
    await page.emulateMedia({ reducedMotion: "reduce" });
    const runsCard = page.locator('[data-slot="card"]', { has: page.getByText("Runs read", { exact: true }) });
    const rows = runsCard.getByRole("row");
    await expect(rows).toHaveCount(4); // header, runs 13, 12, 11
    for (const n of [1, 2, 3]) {
      await rows.nth(n).hover();
      const r = await new AxeBuilder({ page })
        .withTags(WCAG_TAGS)
        .withRules(["color-contrast"])
        .include('[data-slot="card"]')
        .analyze();
      expect(
        r.violations.map((v) => `${theme} row ${n}: ${v.nodes.map((x) => x.failureSummary ?? "").join(" | ")}`),
      ).toEqual([]);
    }
  }
});

test("hostile asset names in the change explorer render as inert text", async ({ page }) => {
  const events: string[] = [];
  page.on("dialog", (d) => {
    events.push(`dialog ${d.message()}`);
    void d.dismiss();
  });
  page.on("pageerror", (e) => events.push(`page error: ${e.message}`));
  page.on("console", (m) => {
    if (m.type() === "error") events.push(`console error: ${m.text()}`);
  });
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.protocol !== "http:" || u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api"))
      events.push(`request ${r.method()} ${r.url()}`);
  });
  await openAs(page, `/system/asm/changes/?schedule=${MOCK_ASM_HOSTILE_SCHEDULE_ID}`);
  const records = page.locator('[data-slot="card"]', { has: page.getByText("Change records", { exact: true }) });
  const table = records.getByRole("table");
  await expect(table).toBeVisible();
  for (const v of [`${H.img}.hostile.example.test`, H.rtl, H.long, H.jsURL, H.svg, H.template, H.script, H.formula])
    await expect(table, JSON.stringify(v.slice(0, 40))).toContainText(v);
  await expect(page.getByRole("heading", { level: 1 })).toContainText(`Hostile ${H.img} ${H.rtl}`);
  // The hostile run's unverified record stays unverified.
  await expect(table.getByText("unverified (absence not proven, not resolved)")).toBeVisible();

  const found = await page.evaluate(() => {
    const out: string[] = [];
    if ((window as unknown as { __artexXSS?: unknown }).__artexXSS !== undefined) out.push("window.__artexXSS is set");
    for (const el of Array.from(document.querySelectorAll("*")))
      for (const a of Array.from(el.attributes)) {
        if (a.name.toLowerCase().startsWith("on")) out.push(`${el.tagName} ${a.name}`);
        if (["href", "src"].includes(a.name) && (/^\s*javascript:/i.test(a.value) || a.value.includes("__artexXSS")))
          out.push(`${el.tagName} ${a.name}=${a.value.slice(0, 60)}`);
      }
    for (const el of Array.from(document.querySelectorAll('img[src="x"], svg[onload]')))
      out.push(el.outerHTML.slice(0, 80));
    return out;
  });
  expect(found).toEqual([]);
  // Run links carry only the id.
  for (const href of await table.getByRole("link").evaluateAll((els) => els.map((e) => e.getAttribute("href"))))
    expect(href).toMatch(/^\/system\/asm\/run\/?\?id=2[01](#coverage)?$/);
  await axe(page, '[data-slot="card"]');
  expect(events).toEqual([]);
});

// Follow-up of the owner's review of #516: explicit boundaries, coverage links of the right run, positive changes of a
// partial run, and a schedule switch that keeps nothing of the earlier schedule.
test("the explorer shows its boundaries, links each record to its own run and isolates schedules", async ({ page }) => {
  await openAs(page, EXPLORER);
  const runsCard = page.locator('[data-slot="card"]', { has: page.getByText("Runs read", { exact: true }) });
  await expect(page.getByTestId("asm-changes-history-boundary")).toHaveText(
    /at most the 50 newest runs of the schedule are listed here; 3 listed, 3 read\. Every listed run is read\./,
  );
  // The failed run is unknown, not zero; the read runs say what their diff recorded.
  await expect(runsCard.getByRole("row", { name: /run #11/ })).toContainText("changes.json not available");
  const records = page.locator('[data-slot="card"]', { has: page.getByText("Change records", { exact: true }) });
  const table = records.getByRole("table");
  await expect(page.getByTestId("asm-changes-row-boundary")).toHaveText(
    /rows are drawn 200 at a time; (\d+) of \1 matching records are shown, none is left out\./,
  );

  // Every row's run and coverage links name the run of that row.
  const rows = table.getByRole("row");
  const n = await rows.count();
  expect(n).toBeGreaterThan(2);
  for (let i = 1; i < n; i++) {
    const row = rows.nth(i);
    const id = /run #(\d+)/.exec(await row.innerText())?.[1];
    expect(id, `row ${i} names its run`).toBeTruthy();
    await expect(row.getByRole("link", { name: `run #${id}`, exact: true })).toHaveAttribute(
      "href",
      new RegExp(`^/system/asm/run/?\\?id=${id}$`),
    );
    await expect(row.getByRole("link", { name: `coverage of run #${id}` })).toHaveAttribute(
      "href",
      new RegExp(`^/system/asm/run/?\\?id=${id}#coverage$`),
    );
  }

  // A partial run's positive changes are listed as added, marked as not a baseline; it resolves nothing.
  await page.getByLabel("Change kind").selectOption("added");
  const partial = table.getByRole("row", { name: /run #13/ });
  await expect(partial.first()).toContainText("added");
  await expect(partial.first()).toContainText("not a baseline");
  await page.getByLabel("Change kind").selectOption("removed");
  await expect(table.getByRole("row", { name: /run #13/ })).toHaveCount(0);

  // Switch the schedule in place (no reload): the filters start over and no run of schedule 9001 remains.
  await page.getByLabel("From run").selectOption("12");
  await page.evaluate(
    (id) => window.history.pushState(null, "", `/system/asm/changes/?schedule=${id}`),
    MOCK_ASM_HOSTILE_SCHEDULE_ID,
  );
  await expect(page.getByRole("heading", { level: 1 })).toContainText("Hostile");
  await expect(page.getByLabel("Change kind")).toHaveValue("");
  await expect(page.getByLabel("From run")).toHaveValue("");
  await expect(table).toBeVisible();
  for (const href of await page
    .getByRole("link", { name: /^(run|coverage of run) #/ })
    .evaluateAll((els) => els.map((e) => e.getAttribute("href"))))
    expect(href).toMatch(/^\/system\/asm\/run\/?\?id=2[01](#coverage)?$/);
});
