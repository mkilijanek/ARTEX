import AxeBuilder from "@axe-core/playwright";
import { type APIRequestContext, expect, type Page, test } from "@playwright/test";

import { readFileSync } from "node:fs";

// Real-backend evidence of the declared responses view (#282 on #324 option 3). The fixture is schedule f of
// server/asm_real_backend_e2e_test.go (asm_real_backend_e2e_324_test.go): one document imported through the real offline
// import at one origin, declaring a bodyless DELETE 204, a description-only GET 404, a GET 5XX range, a GET 418 whose
// description is markup and a GET 429 whose description carries a URL. The operation detail of each operation must list
// its declared responses as plain text (the retained status with its declared description, the withheld ones by reason
// and without their text), as the read route of the operation's schema answers them, inside its schedule, and for the
// admin only.

interface Fixture {
  schedule: number;
  name: string;
  origin: string;
  url: string;
  retained: Record<string, string>;
  withheld: Record<string, string>;
  markup: string;
  url_text: string;
}
interface DeclaredResponse {
  status: string;
  declares_content: boolean;
  description_status: string;
  description?: string;
}
interface Declared {
  status: string;
  responses: DeclaredResponse[];
  sources: { source_id: string; revision_id: string; status: string }[];
}
interface OperationRow {
  id: string;
  method: string;
  safe_path: string;
  origin_id?: string;
}

const manifestPath = process.env.ARTEX_E2E_REAL_MANIFEST;
if (!manifestPath) throw new Error("ARTEX_E2E_REAL_MANIFEST is not set: run with playwright.real-backend.config.ts");
const M: {
  base_url: string;
  admin_token: string;
  analyst_token: string;
  schedules: Record<string, number>;
  responses: Fixture;
} = JSON.parse(readFileSync(manifestPath, "utf8"));
const F = M.responses;
const BASE = (schedule: number) => `/api/asm/schedules/${schedule}/api-inventory`;
const WCAG_TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];
const admin = { Authorization: `Bearer ${M.admin_token}` };

// Both browser projects share one server: nothing here changes its state.
test.use({ baseURL: M.base_url });

const re = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

// The two operations of the fixture, by method.
async function operations(request: APIRequestContext): Promise<Record<string, OperationRow>> {
  const r = await request.get(`${BASE(F.schedule)}/operations`, { headers: admin });
  expect(r.status()).toBe(200);
  const items = ((await r.json()) as { items: OperationRow[] }).items.filter((o) => o.safe_path.includes("/widgets/"));
  expect(items.map((o) => o.method).sort()).toEqual(["DELETE", "GET"]);
  return Object.fromEntries(items.map((o) => [o.method, o]));
}

async function declaredOf(request: APIRequestContext, op: string): Promise<{ text: string; declared: Declared }> {
  const r = await request.get(`${BASE(F.schedule)}/operations/${op}/schema`, { headers: admin });
  expect(r.status(), `schema of ${op}`).toBe(200);
  const text = await r.text();
  const header = JSON.parse(text) as { schema: { operation: { declared_responses?: Declared } } };
  const declared = header.schema.operation.declared_responses;
  expect(declared, "declared_responses of the schema header").toBeDefined();
  return { text, declared: declared as Declared };
}

test("#282 the schema read of an operation answers its declared responses: retained text, withheld reasons, no text of a withheld one", async ({
  request,
}) => {
  const ops = await operations(request);
  const get = await declaredOf(request, ops.GET.id);
  expect(get.declared.status).toBe("declared");
  expect(get.declared.responses.map((r) => r.status)).toEqual(["404", "418", "429", "5XX"]);
  for (const r of get.declared.responses) {
    expect(r.declares_content, r.status).toBe(false);
    const key = `GET ${r.status}`;
    if (key in F.retained) {
      expect(r.description_status, key).toBe("retained");
      expect(r.description, key).toBe(F.retained[key]);
    } else {
      expect(`response_description_${r.description_status}`, key).toBe(F.withheld[key]);
      expect(r.description, key).toBeUndefined();
    }
  }
  expect(get.text.includes(F.markup)).toBe(false);
  expect(get.text.includes(F.url_text)).toBe(false);

  const del = await declaredOf(request, ops.DELETE.id);
  expect(del.declared.responses).toEqual([
    { status: "204", declares_content: false, description_status: "retained", description: F.retained["DELETE 204"] },
  ]);
  expect(del.declared.sources).toHaveLength(1);
});

test("#282 the read stays in its schedule and is admin only", async ({ request }) => {
  const ops = await operations(request);
  const path = `${BASE(F.schedule)}/operations/${ops.GET.id}/schema`;
  // Another schedule does not know the operation: a bare 404, and nothing of the fixture in the answer.
  const others = Object.values(M.schedules).filter((s) => s !== F.schedule);
  expect(others.length).toBeGreaterThan(0);
  for (const s of others) {
    const r = await request.get(`${BASE(s)}/operations/${ops.GET.id}/schema`, { headers: admin });
    expect(r.status(), `schedule ${s}`).toBe(404);
    expect(await r.text()).not.toContain("No such widget.");
  }
  // An analyst and an unauthenticated caller are refused, with no data.
  const analyst = await request.get(path, { headers: { Authorization: `Bearer ${M.analyst_token}` } });
  expect(analyst.status()).toBe(403);
  expect(await analyst.text()).not.toContain("No such widget.");
  const anonymous = await request.get(path);
  expect(anonymous.status()).toBe(401);
  expect(await anonymous.text()).not.toContain("No such widget.");
});

async function openOperation(page: Page, op: string) {
  await page.addInitScript((t) => localStorage.setItem("artex_token", t), M.admin_token);
  await page.goto(`/system/asm/apis/?schedule=${F.schedule}&operation=${op}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(new RegExp(`^API inventory of ${re(F.name)}`));
}

test("#282 the operation detail lists the declared responses as plain text, as the read route answers them", async ({
  page,
  request,
}) => {
  const ops = await operations(request);
  const getDeclared = (await declaredOf(request, ops.GET.id)).declared;
  await openOperation(page, ops.GET.id);
  const detail = page.getByRole("region", { name: "Operation detail" });
  const declared = detail.getByRole("region", { name: "Declared responses" });
  await expect(declared.getByText("Responses declared", { exact: true })).toBeVisible();
  const rows = declared.getByRole("list", { name: "Declared responses by status" }).getByRole("listitem");
  await expect(rows).toHaveCount(getDeclared.responses.length);
  for (const [i, r] of getDeclared.responses.entries()) {
    const key = `GET ${r.status}`;
    const row = rows.nth(i);
    await expect(row).toContainText(`Status ${r.status}`);
    await expect(row).toContainText("declares no content");
    if (key in F.retained) await expect(row).toContainText(`Description: ${F.retained[key]}`);
    else await expect(row).toContainText("Withheld:");
  }
  // The two withheld ones name their reason, never their text.
  await expect(rows.filter({ hasText: "Status 418" })).toContainText("contains markup");
  await expect(rows.filter({ hasText: "Status 429" })).toContainText("looks like it carries a value");
  const shown = (await declared.textContent()) ?? "";
  expect(shown.includes(F.markup)).toBe(false);
  expect(shown.includes(F.url_text)).toBe(false);

  // Plain text: no element, link or event handler was made from any of it.
  const found = await page.evaluate(() => {
    const out: string[] = [];
    for (const el of Array.from(document.querySelectorAll('[aria-label="Declared responses"] *'))) {
      if (["IMG", "SVG", "SCRIPT", "A", "IFRAME", "B", "I", "EM", "STRONG", "CODE"].includes(el.tagName.toUpperCase()))
        out.push(el.tagName);
      for (const a of Array.from(el.attributes)) if (a.name.toLowerCase().startsWith("on")) out.push(a.name);
    }
    return out;
  });
  expect(found).toEqual([]);

  const ax = await new AxeBuilder({ page }).withTags(WCAG_TAGS).include('[aria-label="Operation detail"]').analyze();
  expect(ax.violations.map((v) => `${v.id}: ${v.nodes.length}`)).toEqual([]);
});

test("#282 a bodyless 204 is inspectable in the operation detail", async ({ page, request }) => {
  const ops = await operations(request);
  await openOperation(page, ops.DELETE.id);
  const declared = page
    .getByRole("region", { name: "Operation detail" })
    .getByRole("region", { name: "Declared responses" });
  const rows = declared.getByRole("list", { name: "Declared responses by status" }).getByRole("listitem");
  await expect(rows).toHaveCount(1);
  await expect(rows.first()).toContainText("Status 204");
  await expect(rows.first()).toContainText("declares no content");
  await expect(rows.first()).toContainText(`Description: ${F.retained["DELETE 204"]}`);
});
