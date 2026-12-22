import AxeBuilder from "@axe-core/playwright";
import { type APIRequestContext, expect, type Page, test } from "@playwright/test";

import { readFileSync } from "node:fs";

// Real-backend evidence of declared responses (#324, owner option 3). The fixture is schedule f of
// server/asm_real_backend_e2e_test.go (asm_real_backend_e2e_324_test.go): one document imported through the real offline
// import at one origin, declaring a bodyless DELETE 204, a description-only GET 404, a GET 5XX range, a GET 418 whose
// description is markup and a GET 429 whose description carries a URL. The per-origin openapi.json must keep the
// retained declarations with their declared text and no invented content, and name each withheld one in
// x-artex-inventory.omissions by operation, status and reason; the page's omission manifest must show the same entries
// with their status selector, as inert text.

interface Fixture {
  schedule: number;
  name: string;
  origin: string;
  url: string;
  revision: string;
  retained: Record<string, string>;
  withheld: Record<string, string>;
  markup: string;
  url_text: string;
}
interface Omission {
  id: string;
  reason: string;
  status?: string;
}
type Responses = Record<string, Record<string, unknown>>;
type Operation = { responses: Responses; "x-artex-declared-responses"?: string };
interface OpenAPIDoc {
  paths: Record<string, Record<string, Operation>>;
  "x-artex-inventory": { schedule_id: number; origin_id: string; omissions: Omission[]; export_omissions: unknown[] };
}

const manifestPath = process.env.ARTEX_E2E_REAL_MANIFEST;
if (!manifestPath) throw new Error("ARTEX_E2E_REAL_MANIFEST is not set: run with playwright.real-backend.config.ts");
const M: { base_url: string; admin_token: string; responses: Fixture } = JSON.parse(readFileSync(manifestPath, "utf8"));
const F = M.responses;
const BASE = `/api/asm/schedules/${F.schedule}/api-inventory`;
const DOC = `${BASE}/openapi.json?origin=${F.origin}`;
const PROJ = "Not representable in OpenAPI (x-artex-inventory.omissions)";
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

// Both browser projects share one server: nothing here changes its state.
test.use({ baseURL: M.base_url });

const re = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

async function readDoc(request: APIRequestContext): Promise<{ text: string; doc: OpenAPIDoc }> {
  const r = await request.get(DOC, { headers: { Authorization: `Bearer ${M.admin_token}` } });
  expect(r.status(), `GET ${DOC}`).toBe(200);
  const text = await r.text();
  return { text, doc: JSON.parse(text) as OpenAPIDoc };
}

// The one path item of the fixture (GET and DELETE of /widgets/{widgetId}).
function widgets(doc: OpenAPIDoc): Record<string, Operation> {
  const items = Object.entries(doc.paths).filter(([p]) => p.includes("/widgets/"));
  expect(items.map(([p]) => p)).toHaveLength(1);
  return items[0][1];
}

test("#324 the per-origin openapi.json keeps the declared 204 and 404 with their text, invents no content, and names each withheld response", async ({
  request,
}) => {
  const { text, doc } = await readDoc(request);
  const inv = doc["x-artex-inventory"];
  expect(inv.schedule_id).toBe(F.schedule);
  expect(inv.origin_id).toBe(F.origin);
  const item = widgets(doc);
  expect(item.get).toBeDefined();
  expect(item.delete).toBeDefined();
  for (const [key, description] of Object.entries(F.retained)) {
    const [method, status] = key.split(" ");
    const op = item[method.toLowerCase()];
    expect(op["x-artex-declared-responses"], key).toBe("declared");
    const resp = op.responses[status];
    expect(resp, key).toBeDefined();
    expect(resp.description, key).toBe(description);
    expect(resp["x-artex-description"], key).toBe("documented");
    expect(resp["x-artex-declared"], key).toBe(true);
    // Nothing declares content: no body, schema, media type or example is invented.
    expect(resp.content, key).toBeUndefined();
  }
  // The bodyless DELETE holds exactly its 204.
  expect(Object.keys(item.delete.responses)).toEqual(["204"]);
  // A withheld description leaves its response out (OAS 3.1 requires a description), never a placeholder of its text.
  for (const key of Object.keys(F.withheld)) {
    const [method, status] = key.split(" ");
    expect(item[method.toLowerCase()].responses[status], key).toBeUndefined();
  }
  for (const op of [item.get, item.delete])
    for (const r of Object.values(op.responses)) expect(r.content, JSON.stringify(r)).toBeUndefined();
  // The withheld texts appear nowhere in the document.
  expect(text.includes(F.markup)).toBe(false);
  expect(text.includes(F.url_text)).toBe(false);
  expect(text).not.toContain("<img");

  // One omission per withheld response, by operation, status and reason; the DELETE has none.
  const withStatus = inv.omissions.filter((o) => o.status !== undefined);
  expect(withStatus.map((o) => `GET ${o.status}`).sort()).toEqual(Object.keys(F.withheld).sort());
  for (const o of withStatus) expect(o.reason).toBe(F.withheld[`GET ${o.status}`]);
  expect(new Set(withStatus.map((o) => o.id)).size).toBe(1);
  expect(withStatus[0].id).toMatch(/^[0-9a-f]{64}$/);
});

async function openApis(page: Page) {
  await page.addInitScript((t) => localStorage.setItem("artex_token", t), M.admin_token);
  await page.goto(`/system/asm/apis/?schedule=${F.schedule}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(new RegExp(`^API inventory of ${re(F.name)}`));
}

test("#324 the omission manifest shows each withheld response's status and reason as inert text, as the server lists it", async ({
  page,
  request,
}) => {
  await openApis(page);
  const btn = page.getByRole("button", {
    name: new RegExp(`^Omission manifest of the OpenAPI 3\\.1 of origin ${re(F.url)}[:/]`),
  });
  const box = page.getByTestId("openapi-omissions").filter({ has: btn });
  const resp = page.waitForResponse((r) => new URL(r.url()).pathname === `${BASE}/openapi.json`);
  await btn.click();
  const r = await resp;
  expect(new URL(r.url()).searchParams.get("origin")).toBe(F.origin);
  const pageDoc = JSON.parse(await r.text()) as OpenAPIDoc;
  const { doc } = await readDoc(request);
  expect(pageDoc).toEqual(doc);

  const sec = box.locator(`section[aria-label="${PROJ}"]`);
  const list = doc["x-artex-inventory"].omissions;
  await expect(sec.locator("p.font-medium")).toHaveText(`${PROJ}: ${list.length}`);
  await expect(sec.locator("li")).toHaveText(
    list.map((o) => `${o.reason} ${o.id}${o.status !== undefined ? ` response ${o.status}` : ""}`),
  );
  // The two withheld responses, by status selector and reason.
  const items = await sec.locator("li").allInnerTexts();
  for (const [key, reason] of Object.entries(F.withheld)) {
    const status = key.split(" ")[1];
    expect(
      items.filter((t) => t.startsWith(`${reason} `) && t.endsWith(` response ${status}`)),
      key,
    ).toHaveLength(1);
  }

  // Inert: no withheld text is echoed and nothing in the panel became markup or script.
  const shown = (await box.textContent()) ?? "";
  expect(shown.includes(F.markup)).toBe(false);
  expect(shown.includes(F.url_text)).toBe(false);
  const found = await page.evaluate(() => {
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll('[data-testid="openapi-omissions"] *'))) {
      if (["IMG", "SVG", "SCRIPT", "A", "IFRAME"].includes(el.tagName.toUpperCase())) out.push(el.tagName);
      for (const a of Array.from(el.attributes)) if (a.name.toLowerCase().startsWith("on")) out.push(a.name);
    }
    return out;
  });
  expect(found).toEqual([]);
  const ax = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include('[data-testid="openapi-omissions"]').analyze();
  expect(ax.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
});
