import AxeBuilder from "@axe-core/playwright";
import { expect, type Locator, type Page, test } from "@playwright/test";

import { MOCK_ASM_HOSTILE as H, MOCK_ASM_HOSTILE_SCHEDULE_ID } from "../src/lib/mock/asm";
import { openAs, WCAG_TAGS } from "./support";

// #314 A18 (issue 325, gap M5): names a target or an imported document chose are text. Schedule 9003 of the mock build
// (lib/mock/asm.ts, MOCK_ASM_HOSTILE) puts markup, script URLs, a right-to-left override, template syntax, a formula and a
// very long name into its name, services, origin, operation paths, parameters, source, evidence and a run's stop reason.
// On the API tree, the operation detail and the run card, every one must show as its literal text: no element and no
// attribute made from it, no script run (window.__artexXSS stays unset), no dialog, no navigation, no console error, no
// request leaving the page, and no axe violation. Chromium and Firefox both run it; it owns no baseline.

const APIS = `/system/asm/apis/?schedule=${MOCK_ASM_HOSTILE_SCHEDULE_ID}`;
const SERVICE_A = `${H.script}${H.template}`;

// watch records everything a hostile name must never cause.
function watch(page: Page): { events: string[]; navigations: string[] } {
  const events: string[] = [];
  const navigations: string[] = [];
  page.on("dialog", (d) => {
    events.push(`dialog ${d.type()}: ${d.message()}`);
    void d.dismiss();
  });
  page.on("console", (m) => {
    if (m.type() === "error") events.push(`console error: ${m.text()}`);
  });
  page.on("pageerror", (e) => events.push(`page error: ${e.message}`));
  page.on("popup", (p) => events.push(`popup: ${p.url()}`));
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.protocol !== "http:" || u.hostname !== "127.0.0.1" || u.pathname.startsWith("/api"))
      events.push(`request ${r.method()} ${r.url()}`);
  });
  page.on("framenavigated", (f) => {
    if (f === page.mainFrame()) navigations.push(f.url());
  });
  return { events, navigations };
}

// inert lists every trace of a hostile name turned into markup or script: an event handler attribute, a script URL or
// the probe in a URL-bearing attribute, the image or SVG the payloads describe, a script carrying the probe, and the
// probe flag itself.
async function inert(page: Page) {
  const found = await page.evaluate(() => {
    const out: string[] = [];
    if ((window as unknown as { __artexXSS?: unknown }).__artexXSS !== undefined) out.push("window.__artexXSS is set");
    const urlAttrs = new Set(["href", "src", "action", "formaction", "xlink:href", "srcdoc", "data", "poster"]);
    for (const el of Array.from(document.querySelectorAll("*"))) {
      for (const a of Array.from(el.attributes)) {
        const v = a.value;
        if (a.name.toLowerCase().startsWith("on")) out.push(`${el.tagName} ${a.name}="${v.slice(0, 60)}"`);
        if (urlAttrs.has(a.name.toLowerCase()) && (/^\s*javascript:/i.test(v) || v.includes("__artexXSS")))
          out.push(`${el.tagName} ${a.name}="${v.slice(0, 60)}"`);
      }
    }
    for (const el of Array.from(document.querySelectorAll('img[src="x"], svg[onload]')))
      out.push(el.outerHTML.slice(0, 80));
    for (const s of Array.from(document.querySelectorAll("script")))
      if (s.textContent?.includes("__artexXSS")) out.push(`script: ${s.textContent.slice(0, 60)}`);
    return out;
  });
  expect(found, "a hostile name became markup or script").toEqual([]);
}

async function axe(page: Page, selector: string) {
  const r = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include(selector).analyze();
  expect(r.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
}

// literal checks that the element's text holds each value exactly as stored (the right-to-left override included).
async function literal(where: Locator, ...values: string[]) {
  for (const v of values) await expect(where, `the literal text ${JSON.stringify(v.slice(0, 40))}`).toContainText(v);
}

function quiet(w: { events: string[]; navigations: string[] }, path: string) {
  expect(w.events).toEqual([]);
  for (const u of w.navigations) {
    const url = new URL(u);
    expect(`${url.origin}${url.pathname}`, `navigation to ${u}`).toBe(`http://127.0.0.1:${url.port}${path}`);
  }
}

test("hostile names in the API tree and the operation detail render as inert text", async ({ page }) => {
  const w = watch(page);
  await openAs(page, APIS);
  const tree = page.getByRole("tree", { name: "API services, origins and operations" });
  await expect(tree.getByRole("treeitem")).toHaveCount(2);
  await literal(tree, SERVICE_A, H.long);
  await inert(page);

  // Open service A, its origin and its operation with the keyboard and the mouse.
  const svc = tree.getByRole("treeitem", { name: `service ${SERVICE_A}`, exact: false }).first();
  await svc.click();
  const origin = tree.getByRole("treeitem", { name: /^origin https:\/\// });
  await expect(origin).toHaveCount(1);
  await literal(origin, `${H.img}.hostile.example.test`, H.jsURL, H.rtl);
  await origin.click();
  const op = tree.getByRole("treeitem", { name: /^GET/ });
  await literal(op, `/v1/${H.svg}/${H.templateLiteral}`);
  await op.focus();
  await page.keyboard.press("Enter");
  await expect(op).toHaveAttribute("aria-selected", "true");

  const detail = page.getByRole("region", { name: "Operation detail" });
  await expect(detail).toBeVisible();
  const schema = detail.getByRole("region", { name: "Request and response schema" });
  await expect(schema.getByText(H.img, { exact: true }).first()).toBeVisible();
  // A body path segment is shown JSON-escaped (bodyPathText): the quotes of the formula gain a backslash, nothing else.
  const bodyField = JSON.stringify(`${H.formula}${H.rtl}`).slice(1, -1);
  await literal(schema, H.img, bodyField, H.script);
  await literal(detail, H.svg);
  const changes = detail.getByRole("region", { name: "Claim changes" });
  await literal(changes, H.img, H.jsURL, H.template);

  // Evidence of the parameter named with markup: its source, revision and reference are hostile too.
  await schema.getByRole("button", { name: `Load evidence of ${H.img}` }).click();
  const ev = schema.getByRole("region", { name: `Evidence of ${H.img}` });
  await expect(ev).toBeVisible();
  await literal(ev, `import-${H.img}`, H.jsURL);
  await inert(page);
  await axe(page, '[aria-label="Operation detail"]');
  await axe(page, '[role="tree"]');

  // The other service has the very long name; its operation path is a script URL.
  await tree.getByRole("treeitem", { name: /^service long-x+-end/ }).click();
  const origins = tree.getByRole("treeitem", { name: /^origin https:\/\// });
  await expect(origins).toHaveCount(2);
  await origins.last().click();
  const post = tree.getByRole("treeitem", { name: /^POST/ });
  await literal(post, `/${H.jsURL}/{${H.rtl}}`);
  await post.click();
  await expect(post).toHaveAttribute("aria-selected", "true");
  await literal(detail.getByRole("region", { name: "Request and response schema" }), H.template);
  await literal(detail, H.img); // its documented authentication claim
  await inert(page);
  await axe(page, '[aria-label="Operation detail"]');
  await axe(page, '[role="tree"]');
  quiet(w, "/system/asm/apis/");
});

test("hostile names in the run card render as inert text", async ({ page }) => {
  const w = watch(page);
  await openAs(page, "/system/asm/");
  const name = `Hostile ${H.img} ${H.rtl}`;
  const pick = page.getByRole("button", { name: `Show runs of ${name}`, exact: true });
  await expect(pick).toBeVisible();
  await literal(pick, name);
  await inert(page);
  await pick.click();
  const card = page.locator('[data-slot="card"]', { has: page.getByText(`Run state of ${name}`) });
  await expect(card).toBeVisible();
  const latest = card.getByRole("region", { name: "Latest run" });
  await expect(latest.getByRole("link", { name: "run #21" })).toHaveAttribute("href", /^\/system\/asm\/run\/?\?id=21$/);
  await literal(latest, H.script, H.jsURL, H.rtl, H.long);
  await literal(page.locator("body"), `${H.formula}.csv`);
  await inert(page);
  await axe(page, `[data-slot="card"]:has(h3#baseline-${MOCK_ASM_HOSTILE_SCHEDULE_ID})`);
  quiet(w, "/system/asm/");
});
