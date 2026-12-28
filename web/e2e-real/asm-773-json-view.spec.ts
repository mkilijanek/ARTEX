import { type APIRequestContext, expect, type Page, test } from "@playwright/test";

import { readFileSync } from "node:fs";

// #773: View on a run's JSON file shows its content, against the real Go handler and PostgreSQL
// (server/asm_real_backend_e2e_test.go). Before the fix the preview was added below the files table, off screen, with
// nothing scrolled or focused, so View looked like it did nothing. Every expected text is the stored file read from the
// server with the administrator's token; the failures are the real server's answers (the request is only redirected
// to another file or sent with the analyst's token), except the network failure, which is an aborted request.

interface Manifest {
  base_url: string;
  admin_token: string;
  analyst_token: string;
  runs: Record<string, number>;
  hostile: { runs: Record<"baseline" | "partial", number> };
}
const manifestPath = process.env.ARTEX_E2E_REAL_MANIFEST;
if (!manifestPath) throw new Error("ARTEX_E2E_REAL_MANIFEST is not set: run with playwright.real-backend.config.ts");
const M: Manifest = JSON.parse(readFileSync(manifestPath, "utf8"));

test.use({ baseURL: M.base_url });

const auth = (token = M.admin_token) => ({ Authorization: `Bearer ${token}` });

async function stored(request: APIRequestContext, run: number, name: string) {
  const r = await request.get(`/api/asm/runs/${run}/artifacts/${name}`, { headers: auth() });
  expect(r.status(), `${name} of run ${run}`).toBe(200);
  return { text: await r.text(), sha: r.headers()["x-artifact-sha256"] };
}

async function openRun(page: Page, run: number) {
  await page.addInitScript((t) => localStorage.setItem("artex_token", t), M.admin_token);
  await page.goto(`/system/asm/run/?id=${run}`);
  await expect(page.getByRole("heading", { name: `ASM run #${run}` })).toBeVisible();
  await page.evaluate(() => window.scrollTo(0, 0));
}

const viewButton = (page: Page, name: string) =>
  page
    .getByRole("row")
    .filter({ has: page.getByRole("cell", { name, exact: true }) })
    .getByRole("button", { name: "View", exact: true });

const pane = (page: Page, name: string) => page.getByRole("region", { name: `Preview of ${name}` });

function errors(page: Page): string[] {
  const out: string[] = [];
  page.on("console", (m) => {
    if (m.type() === "error") out.push(m.text());
  });
  page.on("pageerror", (e) => out.push(e.message));
  return out;
}

test("#773 View on a JSON file shows its indented content in view, and leaves the file unchanged", async ({
  page,
  request,
}) => {
  const run = M.runs.a_baseline;
  const before = await request.get(`/api/asm/runs/${run}`, { headers: auth() }).then((r) => r.json());
  const errs = errors(page);
  await openRun(page, run);
  for (const name of ["assets.json", "findings.json"]) {
    const file = await stored(request, run, name);
    await page.evaluate(() => window.scrollTo(0, 0));
    await viewButton(page, name).click();
    const p = pane(page, name);
    // The regression of #773: the pane is on screen and has the focus right after the click.
    await expect(p).toBeInViewport();
    await expect(p).toBeFocused();
    const pre = p.locator("pre");
    await expect(pre).toBeVisible();
    // Indented JSON, the same document the server stored (the pane cuts only at the preview limit, not reached here).
    expect(await pre.textContent()).toBe(JSON.stringify(JSON.parse(file.text), null, 2));
    await expect(p.getByText("Not valid JSON")).toHaveCount(0);
  }
  // changes.json opens its change view; the raw file below it is the indented document.
  const changes = await stored(request, run, "changes.json");
  await viewButton(page, "changes.json").click();
  await expect(pane(page, "changes.json")).toBeInViewport();
  await pane(page, "changes.json").getByText("Raw file").click();
  expect(await pane(page, "changes.json").locator("pre").textContent()).toBe(
    JSON.stringify(JSON.parse(changes.text), null, 2),
  );
  // Viewing is read-only: the stored files and their hashes are what they were.
  const after = await request.get(`/api/asm/runs/${run}`, { headers: auth() }).then((r) => r.json());
  expect(after.artifacts).toEqual(before.artifacts);
  expect(errs).toEqual([]);
});

test("#773 an invalid or empty-array JSON file and the text files are shown, never a blank pane", async ({
  page,
  request,
}) => {
  // a_malformed: changes.json cut mid-document. Raw text under a warning with the parse error.
  const bad = await stored(request, M.runs.a_malformed, "changes.json");
  expect(() => JSON.parse(bad.text)).toThrow();
  await openRun(page, M.runs.a_malformed);
  await viewButton(page, "changes.json").click();
  const p = pane(page, "changes.json");
  await expect(p).toBeInViewport();
  await expect(p.getByRole("alert").filter({ hasText: "Not valid JSON: shown as raw text" })).toContainText(
    "Parse error:",
  );
  expect(await p.locator("pre").textContent()).toBe(bad.text);
  // actions.log is plain text, shown as stored.
  const log = await stored(request, M.runs.a_malformed, "actions.log");
  await viewButton(page, "actions.log").click();
  expect(await pane(page, "actions.log").locator("pre").textContent()).toBe(log.text);

  // b_complete_empty: assets.json and findings.json are "[]", shown as such.
  await openRun(page, M.runs.b_complete_empty);
  for (const name of ["assets.json", "findings.json"]) {
    expect((await stored(request, M.runs.b_complete_empty, name)).text.trim()).toBe("[]");
    await viewButton(page, name).click();
    await expect(pane(page, name)).toBeInViewport();
    expect(await pane(page, name).locator("pre").textContent()).toBe("[]");
  }
});

test("#773 markup in a JSON file is shown as inert text", async ({ page, request }) => {
  const run = M.hostile.runs.partial;
  const file = await stored(request, run, "findings.json");
  // The server stores < as \u003c; the indented view decodes it, so the markup reaches the page, as text.
  expect(JSON.stringify(JSON.parse(file.text))).toContain("<img src=x onerror=");
  await openRun(page, run);
  await viewButton(page, "findings.json").click();
  const pre = pane(page, "findings.json").locator("pre");
  await expect(pre).toBeInViewport();
  expect(await pre.textContent()).toBe(JSON.stringify(JSON.parse(file.text), null, 2));
  await expect(pre).toContainText("<img src=x onerror=");
  expect(await page.evaluate(() => (window as unknown as { __artexXSS?: unknown }).__artexXSS)).toBeUndefined();
  // Text only: no element was created from the content.
  expect(await pre.locator("*").count()).toBe(0);
  expect(await page.locator("pre img, pre script").count()).toBe(0);
});

test("#773 not found, permission and network failures are named in the pane", async ({ page }) => {
  const run = M.runs.a_baseline;
  await openRun(page, run);
  // The real server's 404: the request for assets.json is sent for a file this run does not store.
  await page.route(`**/api/asm/runs/${run}/artifacts/assets.json`, (r) =>
    r.continue({ url: r.request().url().replace("assets.json", "coverage.json") }),
  );
  await viewButton(page, "assets.json").click();
  await expect(pane(page, "assets.json")).toBeInViewport();
  await expect(pane(page, "assets.json").getByRole("alert")).toContainText("File not found");
  await page.unroute(`**/api/asm/runs/${run}/artifacts/assets.json`);

  // The real server's 403: the same request with the analyst's token.
  await page.route(`**/api/asm/runs/${run}/artifacts/findings.json`, (r) =>
    r.continue({ headers: { ...r.request().headers(), authorization: `Bearer ${M.analyst_token}` } }),
  );
  await viewButton(page, "findings.json").click();
  await expect(pane(page, "findings.json").getByRole("alert")).toContainText("Access denied");
  await expect(pane(page, "findings.json").locator("pre")).toHaveCount(0);
  await page.unroute(`**/api/asm/runs/${run}/artifacts/findings.json`);

  // The connection fails before any answer.
  await page.route(`**/api/asm/runs/${run}/artifacts/changes.json`, (r) => r.abort("connectionrefused"));
  await viewButton(page, "changes.json").click();
  await expect(pane(page, "changes.json").getByRole("alert")).toContainText("Network error");
  await page.unroute(`**/api/asm/runs/${run}/artifacts/changes.json`);

  // After a failure View works again.
  await viewButton(page, "findings.json").click();
  await expect(pane(page, "findings.json").locator("pre")).toBeVisible();
});

test("#773 the file route serves only the run's stored files, to administrators", async ({ request }) => {
  const run = M.runs.a_baseline;
  for (const name of ["..%2Fassets.json", "%2e%2e%2fassets.json", "assets.json%00", "a%20b.json", "%C5%BC.json"]) {
    const r = await request.get(`/api/asm/runs/${run}/artifacts/${name}`, { headers: auth() });
    expect(r.status(), name).toBe(404);
  }
  expect((await request.get(`/api/asm/runs/999999/artifacts/assets.json`, { headers: auth() })).status()).toBe(404);
  const analyst = await request.get(`/api/asm/runs/${run}/artifacts/assets.json`, { headers: auth(M.analyst_token) });
  expect(analyst.status()).toBe(403);
  expect(await analyst.text()).not.toContain("bulk001");
  // The JSON file is served as JSON with nosniff, never as HTML.
  const ok = await request.get(`/api/asm/runs/${run}/artifacts/assets.json`, { headers: auth() });
  expect(ok.headers()["content-type"]).toBe("application/json");
  expect(ok.headers()["x-content-type-options"]).toBe("nosniff");
});
