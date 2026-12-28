import { type APIRequestContext, expect, type Page, test } from "@playwright/test";

import { readFileSync } from "node:fs";

// Real-backend evidence of #772 (with #775): the task detail of an ASM task (no graph) lists the findings its run wrote
// to the findings table, the same rows the global Findings page lists for the task. The fixture is schedule g of
// server/asm_real_backend_e2e_test.go (asm_real_backend_e2e_772_test.go): four finished runs, each with its own task,
// holding two findings, one, none, and 205 (more than one page of the task view), and a task linked to the first. Only
// the #783 edit test changes the server's state (one status, restored); the error and stale states are produced by
// failing the browser's request, not the server.

interface Fixture {
  schedule: number;
  task: number;
  other: number;
  empty: number;
  large: number;
  large_count: number;
  linked: number;
  findings: Record<string, Record<string, string>>;
}
interface FindingRow {
  id: string;
  finding_id?: string;
  task_id?: string;
  name: string;
  status?: string;
  inherited?: boolean;
  source_task_id?: string;
}
interface TaskPage {
  items: FindingRow[];
  next_cursor?: string;
  nodeless_total: number;
  own_nodeless_total: number;
  nodes_limited: boolean;
  nodeless_version: string;
}

const manifestPath = process.env.ARTEX_E2E_REAL_MANIFEST;
if (!manifestPath) throw new Error("ARTEX_E2E_REAL_MANIFEST is not set: run with playwright.real-backend.config.ts");
const M: { base_url: string; admin_token: string; analyst_token: string; task_findings: Fixture } = JSON.parse(
  readFileSync(manifestPath, "utf8"),
);
const F = M.task_findings;
const EMPTY_TEXT = "No confirmed findings yet for this task or its directly linked tasks.";
const TASK_VIEW = /\/api\/exploration\/findings\?task=/;
const FAIL = { status: 500, contentType: "application/json", body: '{"error":"synthetic failure"}' };

test.use({ baseURL: M.base_url });

const auth = (token: string) => ({ Authorization: `Bearer ${token}` });

async function taskView(request: APIRequestContext, task: number, token = M.admin_token): Promise<FindingRow[]> {
  const r = await request.get(`/api/exploration/findings?task=${task}`, { headers: auth(token) });
  expect(r.status(), `task view of ${task}`).toBe(200);
  return (await r.json()) as FindingRow[];
}

async function globalRows(request: APIRequestContext, task: number, token = M.admin_token): Promise<FindingRow[]> {
  const r = await request.get(`/api/exploration/findings?page=1&limit=200&task_id=${task}`, {
    headers: auth(token),
  });
  expect(r.status(), `global page of ${task}`).toBe(200);
  return ((await r.json()) as { items: FindingRow[] }).items;
}

async function openFindingsTab(page: Page, task: number, token = M.admin_token) {
  await page.addInitScript((t) => localStorage.setItem("artex_token", t), token);
  await page.goto(`/function/tasks/detail?id=${task}`);
  await page.waitForLoadState("load");
  await page.getByRole("tab", { name: "Findings" }).click();
}

const ids = (rows: FindingRow[]) => rows.map((r) => r.finding_id ?? "").sort();

test("#772 the task view lists exactly the ASM task's persisted findings, the global page's rows for the task", async ({
  request,
}) => {
  for (const task of [F.task, F.other, F.empty]) {
    const want = Object.keys(F.findings[String(task)]).sort();
    const view = await taskView(request, task);
    expect(ids(view), `task ${task}`).toEqual(want);
    expect(ids(await globalRows(request, task)), `global page of task ${task}`).toEqual(want);
    for (const row of view) {
      expect(row.task_id).toBe(String(task));
      expect(row.id).toBe(`f${row.finding_id}`);
      expect(row.name).toBe(F.findings[String(task)][row.finding_id ?? ""]);
    }
  }
  // An analyst gets the same list as the analyst's own global page (the findings routes are open to every account).
  expect(ids(await taskView(request, F.task, M.analyst_token))).toEqual(
    ids(await globalRows(request, F.task, M.analyst_token)),
  );
  // Without a token the task view is refused.
  const anon = await request.get(`/api/exploration/findings?task=${F.task}`);
  expect(anon.status()).toBe(401);
});

test("#772 more than a page: the bare array says it is limited, the paged view reaches every row through its cursor", async ({
  request,
}) => {
  const bare = await request.get(`/api/exploration/findings?task=${F.large}`, { headers: auth(M.admin_token) });
  expect(bare.status()).toBe(200);
  expect(((await bare.json()) as FindingRow[]).length).toBe(200);
  expect(bare.headers()["x-artex-findings-limited"]).toBe("nodeless");
  const seen = new Set<string>();
  let cursor = "";
  for (let i = 0; i < 5; i++) {
    const r = await request.get(
      `/api/exploration/findings?task=${F.large}&paged=1${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
      { headers: auth(M.admin_token) },
    );
    expect(r.status()).toBe(200);
    const page = (await r.json()) as TaskPage;
    expect(page.nodeless_total).toBe(F.large_count);
    for (const row of page.items) {
      expect(seen.has(row.id), `repeated ${row.id}`).toBe(false);
      seen.add(row.id);
    }
    if (!page.next_cursor) break;
    cursor = page.next_cursor;
  }
  expect(seen.size).toBe(F.large_count);
});

test("#772 the Findings tab of an ASM task shows its findings with their detail links, and none of another run's", async ({
  page,
}) => {
  await openFindingsTab(page, F.task);
  const own = F.findings[String(F.task)];
  for (const [id, title] of Object.entries(own)) {
    await expect(page.getByText(title, { exact: true })).toBeVisible();
    // The static export links with a trailing slash (/function/findings/detail/?id=N).
    await expect(page.locator(`a[href^="/function/findings/detail"][href$="?id=${id}"]`)).toBeVisible();
  }
  for (const title of Object.values(F.findings[String(F.other)])) {
    await expect(page.getByText(title, { exact: true })).toHaveCount(0);
  }
  await expect(page.getByText(EMPTY_TEXT)).toHaveCount(0);
  await expect(page.getByText(/^Limited:/)).toHaveCount(0);
});

test("#772 the Findings tab of an ASM task without findings shows the empty state", async ({ page }) => {
  await openFindingsTab(page, F.empty);
  await expect(page.getByText(EMPTY_TEXT)).toBeVisible();
  for (const task of [F.task, F.other]) {
    for (const title of Object.values(F.findings[String(task)])) {
      await expect(page.getByText(title, { exact: true })).toHaveCount(0);
    }
  }
});

test("#772 a task with more than a page says it is limited and loads the older findings", async ({ page }) => {
  await openFindingsTab(page, F.large);
  await expect(
    page.getByText(`Limited: showing 200 of ${F.large_count} findings recorded without the task graph.`),
  ).toBeVisible();
  await expect(page.getByText("rbe-g large 204", { exact: true })).toBeVisible();
  await expect(page.getByText("rbe-g large 000", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Load older findings" }).click();
  await expect(page.getByText("rbe-g large 000", { exact: true })).toBeVisible();
  await expect(page.getByText(/^Limited:/)).toHaveCount(0);
  await expect(page.locator('a[href^="/function/findings/detail"]')).toHaveCount(F.large_count);
  // The 3 s refresh of the first page keeps the older rows.
  await page.waitForTimeout(3500);
  await expect(page.getByText("rbe-g large 000", { exact: true })).toBeVisible();
});

test("#772 a failed first load is an error, not an empty list; a failed refresh keeps the rows and says they are stale", async ({
  page,
}) => {
  await page.route(TASK_VIEW, (route) => route.fulfill(FAIL));
  await openFindingsTab(page, F.task);
  await expect(page.getByRole("alert").filter({ hasText: "Could not load the findings of this task" })).toBeVisible();
  await expect(page.getByText(EMPTY_TEXT)).toHaveCount(0);

  await page.unroute(TASK_VIEW);
  await page.reload();
  await page.getByRole("tab", { name: "Findings" }).click();
  const title = Object.values(F.findings[String(F.task)])[0];
  await expect(page.getByText(title, { exact: true })).toBeVisible();
  await page.route(TASK_VIEW, (route) => route.fulfill(FAIL));
  await expect(page.getByText(/^Refreshing the findings failed/)).toBeVisible({ timeout: 10_000 });
  await expect(page.getByText(title, { exact: true })).toBeVisible();
});

// allRows lists every row of a task through the paged view.
async function allRows(request: APIRequestContext, task: number): Promise<FindingRow[]> {
  const out: FindingRow[] = [];
  let cursor = "";
  for (let i = 0; i < 10; i++) {
    const r = await request.get(
      `/api/exploration/findings?task=${task}&paged=1${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ""}`,
      { headers: auth(M.admin_token) },
    );
    expect(r.status()).toBe(200);
    const page = (await r.json()) as TaskPage;
    out.push(...page.items);
    if (!page.next_cursor) return out;
    cursor = page.next_cursor;
  }
  throw new Error("the cursor does not end");
}

async function setStatus(request: APIRequestContext, id: string, status: string) {
  const r = await request.patch(`/api/exploration/findings/${id}`, { headers: auth(M.admin_token), data: { status } });
  expect(r.status(), `status ${status} of finding ${id}`).toBe(200);
}

test("#783 an older row edited after it was loaded: the older pages are dropped, not shown stale, and load again", async ({
  page,
  request,
}) => {
  const row = (await allRows(request, F.large)).find((r) => r.name === "rbe-g large 000");
  if (!row?.finding_id || !row.status) throw new Error("fixture row rbe-g large 000 not found");
  const id = row.finding_id;
  const before = row.status;
  const after = before === "confirmed" ? "in_progress" : "confirmed";
  await openFindingsTab(page, F.large);
  await page.getByRole("button", { name: "Load older findings" }).click();
  await expect(page.getByText("rbe-g large 000", { exact: true })).toBeVisible();
  try {
    // A real change on the server (the fixture state is restored below): the next refresh carries a new version.
    await setStatus(request, id, after);
    await expect(page.getByText(/^The findings changed since older ones were loaded/)).toBeVisible({ timeout: 10_000 });
    await expect(page.getByText("rbe-g large 000", { exact: true })).toHaveCount(0);
    await expect(page.getByText(/^Limited: showing 200 of /)).toBeVisible();
    await page.getByRole("button", { name: "Load older findings" }).click();
    await expect(page.getByText("rbe-g large 000", { exact: true })).toBeVisible();
    await expect(page.getByText(/^The findings changed/)).toHaveCount(0);
    await expect(page.getByText(/^Limited:/)).toHaveCount(0);
    expect((await allRows(request, F.large)).find((r) => r.finding_id === id)?.status).toBe(after);
  } finally {
    await setStatus(request, id, before);
  }
});

test("#783 a linked task lists its source's findings read-only, with no status control", async ({ page, request }) => {
  const want = F.findings[String(F.task)];
  const view = await taskView(request, F.linked);
  expect(ids(view)).toEqual(Object.keys(want).sort());
  for (const r of view) {
    expect(r.inherited).toBe(true);
    expect(r.source_task_id).toBe(String(F.task));
  }
  await openFindingsTab(page, F.linked);
  for (const title of Object.values(want)) await expect(page.getByText(title, { exact: true })).toBeVisible();
  await expect(page.getByText(`Source #${F.task} · read-only`)).toHaveCount(Object.keys(want).length);
  await expect(page.getByRole("tabpanel").getByRole("combobox")).toHaveCount(0);
});

test("#783 an older page of task A that answers after the view moved to task B is not shown in B", async ({ page }) => {
  let release = () => {};
  const gate = new Promise<void>((r) => {
    release = r;
  });
  let held = 0;
  await page.route(/paged=1&cursor=/, async (route) => {
    held++;
    await gate;
    await route.continue();
  });
  await openFindingsTab(page, F.large);
  await page.getByRole("button", { name: "Load older findings" }).click();
  await expect.poll(() => held).toBe(1);
  // In-app navigation to task B (the router follows the history API), while A's older page is still held.
  await page.evaluate((id) => window.history.pushState(null, "", `${location.pathname}?id=${id}`), F.task);
  await page.getByRole("tab", { name: "Findings" }).click();
  const title = Object.values(F.findings[String(F.task)])[0];
  await expect(page.getByText(title, { exact: true })).toBeVisible();
  release();
  await page.waitForTimeout(1500);
  await expect(page.getByText(/^rbe-g large/)).toHaveCount(0);
  await expect(page.getByText(/^Limited:/)).toHaveCount(0);
  await expect(page.getByRole("button", { name: "Load older findings" })).toHaveCount(0);
  await expect(page.getByText(title, { exact: true })).toBeVisible();
});
