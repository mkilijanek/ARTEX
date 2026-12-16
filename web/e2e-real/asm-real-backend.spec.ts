import { type APIRequestContext, expect, type Page, test } from "@playwright/test";

import { readFileSync } from "node:fs";

// Real-backend browser scenario of #513 (cross-run change explorer) and #514 (ASM sections and stale labels), against
// the real Go handler and PostgreSQL (server/asm_real_backend_e2e_test.go, started by e2e-real/global-setup.ts) and the
// non-mock static export. Every expected value is read from the server (the API with the administrator's token) or is a
// fixture constant the Go side checked against the server's own code (asm.Diff, asm.LatestSlot). The browser is never
// used to compute a diff, a coverage or a cadence: the test reads, counts and compares.

interface Observation {
  schedule: string;
  service: string;
  origin: string;
  method: string;
  path: string;
  observed_at: string;
  expect: "fresh" | "stale" | "unknown";
  label: string;
}
interface Manifest {
  base_url: string;
  admin_token: string;
  analyst_token: string;
  now: string;
  schedules: Record<"a" | "b" | "c", number>;
  runs: Record<string, number>;
  run_counts: Record<string, number>;
  observations: Observation[];
  meta: Record<string, { name: string; cron: string; timezone: string; enabled: boolean }>;
}
interface Run {
  id: number;
  schedule_id: number;
  status: string;
  complete: boolean;
}

const manifestPath = process.env.ARTEX_E2E_REAL_MANIFEST;
if (!manifestPath) throw new Error("ARTEX_E2E_REAL_MANIFEST is not set: run with playwright.real-backend.config.ts");
const M: Manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const A = M.schedules.a;
const B = M.schedules.b;
const C = M.schedules.c;

// One worker (the config); the tests are independent: none changes the server's state.
test.use({ baseURL: M.base_url });

// The changes.json sections the explorer lists: every section but existing_findings (still open, not a change).
const LISTED = [
  "new_assets",
  "removed_assets",
  "pending_removal",
  "ownership_changes",
  "opened_ports",
  "closed_ports",
  "version_changes",
  "certificate_changes",
  "new_findings",
  "resolved_findings",
  "pending_resolution",
  "shadow_it_candidates",
  "possibly_decommissioned",
  "unverified",
];

function auth(token: string) {
  return { Authorization: `Bearer ${token}` };
}

async function apiJSON<T>(request: APIRequestContext, path: string, token = M.admin_token): Promise<T> {
  const r = await request.get(path, { headers: auth(token) });
  expect(r.status(), `GET ${path}`).toBe(200);
  return (await r.json()) as T;
}

// What the server stored as a run's changes.json: its parsed document, "missing" (404) or "unreadable" (not JSON).
type Stored = { state: "loaded"; doc: Record<string, unknown>; count: number } | { state: "missing" | "unreadable" };
async function storedChanges(request: APIRequestContext, runId: number): Promise<Stored> {
  const r = await request.get(`/api/asm/runs/${runId}/artifacts/changes.json`, { headers: auth(M.admin_token) });
  if (r.status() === 404) return { state: "missing" };
  expect(r.status()).toBe(200);
  let doc: Record<string, unknown>;
  try {
    doc = JSON.parse(await r.text());
  } catch {
    return { state: "unreadable" };
  }
  let count = 0;
  for (const k of LISTED) if (Array.isArray(doc[k])) count += (doc[k] as unknown[]).length;
  return { state: "loaded", doc, count };
}

async function openAs(page: Page, route: string, token = M.admin_token) {
  await page.addInitScript((t) => localStorage.setItem("artex_token", t), token);
  await page.goto(route);
  await page.waitForLoadState("load");
}

// Records every /api/asm request the page makes (proof that the page talks to the real server, and of which runs).
function apiLog(page: Page): string[] {
  const log: string[] = [];
  page.on("request", (r) => {
    const u = new URL(r.url());
    if (u.pathname.startsWith("/api/asm/")) log.push(`${r.method()} ${u.pathname}${u.search}`);
  });
  return log;
}

const card = (page: Page, title: string) =>
  page.locator('[data-slot="card"]', { has: page.getByText(title, { exact: true }) });

test("#513 the explorer lists exactly the server-authored changes of the runs it read", async ({ page, request }) => {
  const log = apiLog(page);
  const listed = await apiJSON<Run[]>(request, `/api/asm/schedules/${A}/runs?limit=50`);
  const all = await apiJSON<Run[]>(request, `/api/asm/schedules/${A}/runs?limit=500`);
  expect(listed).toHaveLength(50);
  expect(all).toHaveLength(M.run_counts.a);
  expect(all.length).toBeGreaterThan(50);
  const firstPage = listed.slice(0, 10);
  const stored = new Map<number, Stored>();
  for (const r of firstPage) stored.set(r.id, await storedChanges(request, r.id));
  // The fixture holds every case in the first page the explorer reads.
  const states = [...stored.values()].map((s) => {
    if (s.state !== "loaded") return s.state;
    return s.count ? "records" : "empty";
  });
  expect(new Set(states)).toEqual(new Set(["records", "empty", "missing", "unreadable"]));
  const total = [...stored.values()].reduce((n, s) => n + (s.state === "loaded" ? s.count : 0), 0);
  expect(total).toBeGreaterThan(200);

  await openAs(page, `/system/asm/changes/?schedule=${A}`);
  await expect(page.getByRole("heading", { name: `Changes across runs of ${M.meta.a.name}` })).toBeVisible();
  const runsCard = card(page, "Runs read");
  await expect(runsCard.getByRole("row")).toHaveCount(11);

  // History boundary: 50 runs listed of the 53 stored, 10 read.
  await expect(page.getByTestId("asm-changes-history-boundary")).toHaveText(
    "History boundary: at most the 50 newest runs of the schedule are listed here; 50 listed, 10 read. Not every run is " +
      "read: the changes of 10 of the 50 newest runs are loaded; runs older than the 50 newest are not listed here.",
  );
  await expect(runsCard.getByRole("button", { name: "Load the next 10 older runs" })).toBeVisible();

  // Each run's row says what the server stored: records, no change, not stored (unknown) or unreadable (unknown).
  for (const r of firstPage) {
    const row = runsCard
      .getByRole("row")
      .filter({ has: page.getByRole("link", { name: `run #${r.id}`, exact: true }) });
    const s = stored.get(r.id);
    if (!s) throw new Error(`run ${r.id} not read`);
    await expect(row).toContainText(r.complete ? "complete baseline" : "not a baseline");
    if (s.state !== "loaded") {
      // Unknown, never "no change".
      if (s.state === "missing")
        await expect(row).toContainText(
          "changes.json not available: not stored for this run (it stopped before its diff, or retention removed it)",
        );
      else await expect(row).toContainText("its changes are unknown, not empty", { ignoreCase: true });
      await expect(row).not.toContainText("recorded no change");
    } else if (s.count === 0) await expect(row).toContainText("0 records; the diff recorded no change");
    else {
      await expect(row).toContainText(`${s.count} record${s.count === 1 ? "" : "s"}`);
      await expect(row).not.toContainText("recorded no change");
    }
  }
  // "No change" and "unknown" are different runs here: the baseline read empty, the failed run was never stored.
  expect(stored.get(M.runs.a_baseline)).toMatchObject({ state: "loaded", count: 0 });
  expect(stored.get(M.runs.a_failed)?.state).toBe("missing");
  expect(stored.get(M.runs.a_malformed)?.state).toBe("unreadable");
  expect(stored.get(M.runs.a_filler_47)?.state).toBe("missing"); // retention removed its files

  // 200-row display boundary, then every record.
  const records = card(page, "Change records");
  const table = records.getByRole("table");
  await expect(records).toContainText(`${total} of ${total} records of the 10 runs read match the filters.`);
  await expect(page.getByTestId("asm-changes-row-boundary")).toHaveText(
    `Display boundary: rows are drawn 200 at a time; 200 of ${total} matching records are shown.`,
  );
  await expect(table.getByRole("row")).toHaveCount(201);
  await records.getByRole("button", { name: `Show ${Math.min(200, total - 200)} more` }).click();
  await expect(table.getByRole("row")).toHaveCount(total + 1);
  await expect(page.getByTestId("asm-changes-row-boundary")).toHaveText(
    `Display boundary: rows are drawn 200 at a time; ${total} of ${total} matching records are shown, none is left out.`,
  );

  // Every row: its run link and coverage link name the same run, built from the id only.
  const rows = await table.locator("tbody tr").evaluateAll((trs) =>
    trs.map((tr) => {
      const links = Array.from(tr.querySelectorAll("a"));
      return {
        run: links[0]?.textContent ?? "",
        href: links[0]?.getAttribute("href") ?? "",
        cov: links[1]?.getAttribute("href") ?? "",
        covName: links[1]?.getAttribute("aria-label") ?? "",
        status: ((tr as HTMLTableRowElement).cells[1]?.innerText ?? "").trim(),
        text: (tr as HTMLElement).innerText,
      };
    }),
  );
  const perRun = new Map<number, string[]>();
  const statuses = new Map<number, Set<string>>();
  for (const r of rows) {
    const id = Number(/^run #(\d+)$/.exec(r.run)?.[1]);
    expect(r.href, r.run).toMatch(new RegExp(`^/system/asm/run/?\\?id=${id}$`));
    expect(r.cov, r.run).toMatch(new RegExp(`^/system/asm/run/?\\?id=${id}#coverage$`));
    expect(r.covName).toBe(`coverage of run #${id}`);
    perRun.set(id, [...(perRun.get(id) ?? []), r.text]);
    statuses.set(id, (statuses.get(id) ?? new Set()).add(r.status));
  }
  // Rows per run equal the server's records per run; nothing from a run the server holds no records for.
  for (const [id, s] of stored)
    expect(perRun.get(id)?.length ?? 0, `rows of run ${id}`).toBe(s.state === "loaded" ? s.count : 0);
  expect([...perRun.keys()].every((id) => stored.has(id))).toBe(true);
  // The named assets of the small runs are the stored ones.
  for (const key of ["a_latest_partial", "a_legacy"]) {
    const s = stored.get(M.runs[key]);
    if (s?.state !== "loaded") throw new Error(`${key} not loaded`);
    const text = (perRun.get(M.runs[key]) ?? []).join("\n");
    for (const sec of ["new_assets", "removed_assets"])
      for (const host of (s.doc[sec] as string[]) ?? []) expect(text, `${key} ${sec}`).toContain(host);
  }
  // The latest partial run: positive changes listed as added (not a baseline), unverified never resolved, no removal.
  const partialStatus = statuses.get(M.runs.a_latest_partial) ?? new Set<string>();
  expect(partialStatus.has("added")).toBe(true);
  expect(partialStatus.has("unverified (absence not proven, not resolved)")).toBe(true);
  expect(partialStatus.has("removed") || partialStatus.has("resolved")).toBe(false);
  expect((perRun.get(M.runs.a_latest_partial) ?? []).every((t) => t.includes("not a baseline"))).toBe(true);
  // The legacy complete run recorded the concluded removal and resolution.
  const legacyStatus = statuses.get(M.runs.a_legacy) ?? new Set<string>();
  expect(legacyStatus.has("removed") && legacyStatus.has("resolved")).toBe(true);

  // Only runs of this schedule were fetched, only the 10 read; the page talked to the real server.
  const fetched = log
    .map((l) => /^GET \/api\/asm\/runs\/(\d+)\/artifacts\/changes\.json$/.exec(l)?.[1])
    .filter(Boolean)
    .map(Number);
  expect(new Set(fetched)).toEqual(new Set(firstPage.filter((r) => r.status !== "running").map((r) => r.id)));
  expect(log.some((l) => l.includes(`/api/asm/schedules/${B}`))).toBe(false);

  // A coverage link opens its own run.
  await table
    .getByRole("link", { name: `coverage of run #${M.runs.a_legacy}` })
    .first()
    .click();
  await expect(page).toHaveURL(new RegExp(`/system/asm/run/?\\?id=${M.runs.a_legacy}#coverage$`));
  await expect(page.getByRole("heading", { name: `ASM run #${M.runs.a_legacy}` })).toBeVisible();
});

test("#513 switching schedule starts over; no change and unknown stay apart", async ({ page, request }) => {
  const bRuns = await apiJSON<Run[]>(request, `/api/asm/schedules/${B}/runs?limit=50`);
  expect(bRuns.map((r) => r.id).sort()).toEqual([M.runs.b_complete_empty, M.runs.b_failed].sort());
  expect(await storedChanges(request, M.runs.b_complete_empty)).toMatchObject({ state: "loaded", count: 0 });
  expect((await storedChanges(request, M.runs.b_failed)).state).toBe("missing");

  await openAs(page, `/system/asm/changes/?schedule=${A}`);
  await expect(card(page, "Runs read").getByRole("row")).toHaveCount(11);
  await page.getByLabel("Change kind").selectOption("added");
  await page.getByLabel("From run").selectOption(String(M.runs.a_legacy));
  await page.getByLabel("Asset or endpoint").fill("bulk");
  // Switch in place (no reload).
  await page.evaluate((id) => window.history.pushState(null, "", `/system/asm/changes/?schedule=${id}`), B);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(`Changes across runs of ${M.meta.b.name}`);
  await expect(page.getByLabel("Change kind")).toHaveValue("");
  await expect(page.getByLabel("From run")).toHaveValue("");
  await expect(page.getByLabel("Asset or endpoint")).toHaveValue("");
  const runsCard = card(page, "Runs read");
  await expect(runsCard.getByRole("row")).toHaveCount(3);
  await expect(page.getByTestId("asm-changes-history-boundary")).toHaveText(
    "History boundary: at most the 50 newest runs of the schedule are listed here; 2 listed, 2 read. Every listed run is read.",
  );
  // The run read with no record is "no change"; the run never stored is "unknown", not zero.
  await expect(card(page, "Change records")).toContainText(
    "The 1 run read recorded no change. The changes of 1 run are unknown (changes.json not available or not readable), not zero.",
  );
  for (const href of await page
    .getByRole("link", { name: /^(run|coverage of run) #/ })
    .evaluateAll((els) => els.map((e) => e.getAttribute("href") ?? "")))
    expect([M.runs.b_complete_empty, M.runs.b_failed]).toContain(Number(/id=(\d+)/.exec(href)?.[1]));
});

test("#513 another schedule's data is denied by the server and never shown", async ({ page, request }) => {
  const ops = async (sid: number) =>
    (
      await apiJSON<{ items: { id: string; safe_path: string }[] }>(
        request,
        `/api/asm/schedules/${sid}/api-inventory/operations?limit=200`,
      )
    ).items;
  const aOps = await ops(A);
  const bOps = await ops(B);
  expect(aOps.length).toBeGreaterThan(0);
  expect(bOps.length).toBeGreaterThan(0);
  // Schedule A's inventory routes refuse B's operation with a bare 404, and its lists never hold it.
  for (const path of [
    `/api/asm/schedules/${A}/api-inventory/operations/${bOps[0].id}`,
    `/api/asm/schedules/${A}/api-inventory/operations/${bOps[0].id}/parameters`,
    `/api/asm/schedules/${B}/api-inventory/operations/${aOps[0].id}`,
  ]) {
    const r = await request.get(path, { headers: auth(M.admin_token) });
    expect(r.status(), path).toBe(404);
    expect(await r.json()).toEqual({ error: "not found" });
  }
  expect(aOps.some((o) => bOps.some((b) => b.id === o.id))).toBe(false);
  // A schedule that does not exist: the explorer says so and lists nothing.
  await openAs(page, "/system/asm/changes/?schedule=999999999");
  await expect(page.getByRole("alert").filter({ hasText: "The changes cannot be loaded" })).toContainText("not found");
  await expect(page.getByRole("link", { name: /^run #/ })).toHaveCount(0);
});

test("#514 deep links, the selected schedule and back navigation stay stable", async ({ page, request }) => {
  const aRuns = await apiJSON<Run[]>(request, `/api/asm/schedules/${A}/runs?limit=50`);
  // The server's newest complete run is the baseline; the newest run is the partial one.
  const baseline = aRuns.find((r) => r.status === "complete" && r.complete);
  expect(baseline?.id).toBe(M.runs.a_baseline);
  expect(aRuns[0]).toMatchObject({ id: M.runs.a_latest_partial, status: "partial", complete: false });

  await openAs(page, `/system/asm/?schedule=${A}`);
  const selectedA = page.getByRole("button", { name: `Show runs of ${M.meta.a.name}`, exact: true });
  await expect(selectedA).toHaveAttribute("aria-current", "true");
  const nav = page.getByRole("navigation", { name: "ASM sections" });
  await expect(nav.getByRole("link", { name: "Runs" })).toHaveAttribute("aria-current", "page");
  const baseLink = nav.getByRole("link", {
    name: `Coverage: last complete baseline (run #${M.runs.a_baseline})`,
    exact: true,
  });
  await expect(baseLink).toHaveAttribute("href", new RegExp(`^/system/asm/run/?\\?id=${M.runs.a_baseline}#coverage$`));
  const latest = nav.getByRole("link", {
    name: `Coverage of the latest run #${M.runs.a_latest_partial} (partial, not a baseline)`,
    exact: true,
  });
  await expect(latest).toHaveAttribute(
    "href",
    new RegExp(`^/system/asm/run/?\\?id=${M.runs.a_latest_partial}#coverage$`),
  );

  await nav.getByRole("link", { name: "Changes" }).click();
  await expect(page).toHaveURL(new RegExp(`/system/asm/changes/?\\?schedule=${A}$`));
  await page.getByRole("navigation", { name: "ASM sections" }).getByRole("link", { name: "Inventory" }).click();
  await expect(page).toHaveURL(new RegExp(`/system/asm/apis/?\\?schedule=${A}$`));
  await page.goBack();
  await expect(page).toHaveURL(new RegExp(`/system/asm/changes/?\\?schedule=${A}$`));
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(`Changes across runs of ${M.meta.a.name}`);
  await page.goBack();
  await expect(page).toHaveURL(new RegExp(`/system/asm/?\\?schedule=${A}$`));
  await expect(selectedA).toHaveAttribute("aria-current", "true");
  await page.reload();
  await expect(selectedA).toHaveAttribute("aria-current", "true");

  // The baseline coverage link opens the baseline run; back returns to the same schedule.
  await page
    .getByRole("navigation", { name: "ASM sections" })
    .getByRole("link", { name: /^Coverage: last complete baseline/ })
    .click();
  await expect(page).toHaveURL(new RegExp(`/system/asm/run/?\\?id=${M.runs.a_baseline}#coverage$`));
  await expect(page.getByRole("heading", { name: `ASM run #${M.runs.a_baseline}` })).toBeVisible();
  await page
    .getByRole("navigation", { name: "ASM sections" })
    .getByRole("link", { name: /^Coverage of the latest run/ })
    .click();
  await expect(page).toHaveURL(new RegExp(`/system/asm/run/?\\?id=${M.runs.a_latest_partial}#coverage$`));
  await expect(page.getByRole("heading", { name: `ASM run #${M.runs.a_latest_partial}` })).toBeVisible();
  await page.goBack();
  await page.goBack();
  await expect(page).toHaveURL(new RegExp(`/system/asm/?\\?schedule=${A}$`));
  await expect(selectedA).toHaveAttribute("aria-current", "true");

  // Schedule B: its baseline is its complete run, its latest run failed; the deep link selects B, not A.
  await openAs(page, `/system/asm/?schedule=${B}`);
  await expect(page.getByRole("button", { name: `Show runs of ${M.meta.b.name}`, exact: true })).toHaveAttribute(
    "aria-current",
    "true",
  );
  await expect(page.getByRole("button", { name: `Show runs of ${M.meta.a.name}`, exact: true })).not.toHaveAttribute(
    "aria-current",
    "true",
  );
  const navB = page.getByRole("navigation", { name: "ASM sections" });
  await expect(
    navB.getByRole("link", { name: `Coverage: last complete baseline (run #${M.runs.b_complete_empty})`, exact: true }),
  ).toHaveAttribute("href", new RegExp(`id=${M.runs.b_complete_empty}#coverage$`));
  await expect(
    navB.getByRole("link", {
      name: `Coverage of the latest run #${M.runs.b_failed} (failed, not a baseline)`,
      exact: true,
    }),
  ).toHaveAttribute("href", new RegExp(`id=${M.runs.b_failed}#coverage$`));
  // Schedule C has no run: no coverage link at all.
  await openAs(page, `/system/asm/?schedule=${C}`);
  const navC = page.getByRole("navigation", { name: "ASM sections" });
  await expect(navC.getByRole("link", { name: "Runs" })).toHaveAttribute("aria-current", "page");
  await expect(navC.getByRole("link", { name: /Coverage/ })).toHaveCount(0);
});

test("#514 freshness labels follow the stored observation time and the schedule's cadence", async ({
  page,
  request,
}) => {
  // Every fixture observation time is before the fixed clock; the revisions were created now (later), so a label
  // computed from the creation time would read "observation time in the future", never the expected one.
  await page.clock.setFixedTime(new Date(M.now));
  for (const key of ["a", "b", "c"] as const) {
    const sched = await apiJSON<{ enabled: boolean; cron: string; timezone: string }>(
      request,
      `/api/asm/schedules/${M.schedules[key]}`,
    );
    expect(sched).toMatchObject({
      enabled: M.meta[key].enabled,
      cron: M.meta[key].cron,
      timezone: M.meta[key].timezone,
    });
  }
  let first = true;
  for (const o of M.observations) {
    const sid = M.schedules[o.schedule as "a" | "b" | "c"];
    // The stored qualifying observation time is the fixture's.
    const ops = await apiJSON<{ items: { safe_path: string; observed_last_at?: string; service_id: string }[] }>(
      request,
      `/api/asm/schedules/${sid}/api-inventory/operations?limit=200`,
    );
    const op = ops.items.find((x) => x.safe_path === o.path);
    expect(op, o.path).toBeTruthy();
    expect(Date.parse(op?.observed_last_at ?? "")).toBe(Date.parse(o.observed_at));

    if (first) await openAs(page, `/system/asm/apis/?schedule=${sid}`);
    else await page.goto(`/system/asm/apis/?schedule=${sid}`);
    first = false;
    const tree = page.getByRole("tree", { name: "API services, origins and operations" });
    const detail = page.getByRole("region", { name: "Operation detail" });
    await tree.getByRole("treeitem", { name: new RegExp(`^service ${o.service}`) }).click();
    await tree
      .getByRole("treeitem", { name: new RegExp(`^origin ${o.origin.replaceAll(".", "\\.")}`) })
      .first()
      .click();
    await tree.getByRole("treeitem", { name: new RegExp(`^${o.method}\\s*${o.path.replaceAll("/", "\\/")}`) }).click();
    await expect(detail).toBeVisible();
    await expect(detail).toContainText("observed:");
    if (o.expect === "fresh") {
      await expect(detail.getByText(/^stale since/)).toHaveCount(0);
      await expect(detail).not.toContainText("staleness unknown");
    } else {
      await expect(detail.getByText(o.label, { exact: true }).first()).toBeVisible();
    }
    await expect(detail).not.toContainText(/\bremoved\b/);
  }
});

test("#514 an analyst is refused: no System page and no ASM mutation", async ({ page, request }) => {
  const before = await apiJSON<{ name: string; enabled: boolean }[]>(request, "/api/asm/schedules");
  const runsBefore = (await apiJSON<Run[]>(request, `/api/asm/schedules/${A}/runs?limit=500`)).length;

  const log = apiLog(page);
  await openAs(page, `/system/asm/?schedule=${A}`, M.analyst_token);
  await expect(page.getByRole("alert").filter({ hasText: "Not allowed" })).toContainText(
    "needs the administrator role",
  );
  await expect(page.getByText(M.meta.a.name)).toHaveCount(0);
  await openAs(page, `/system/asm/changes/?schedule=${A}`, M.analyst_token);
  await expect(page.getByRole("alert").filter({ hasText: "Not allowed" })).toBeVisible();
  expect(log).toEqual([]); // the page is not mounted, so it makes no ASM call

  const h = { ...auth(M.analyst_token), "Content-Type": "application/json" };
  const tries: [string, string, string | undefined][] = [
    ["POST", "/api/asm/schedules", JSON.stringify({ name: "rbe-analyst-made", cron: "0 1 * * *", timezone: "UTC" })],
    ["PATCH", `/api/asm/schedules/${A}`, JSON.stringify({ name: "renamed by analyst" })],
    ["PATCH", `/api/asm/schedules/${C}`, JSON.stringify({ enabled: true })],
    ["DELETE", `/api/asm/schedules/${C}`, undefined],
    ["PUT", `/api/asm/schedules/${A}/inventory`, JSON.stringify({ name: "x.csv", csv: "host\nx.rbe-a.example\n" })],
    ["DELETE", `/api/asm/schedules/${A}/inventory`, undefined],
    ["POST", `/api/asm/schedules/${A}/runs`, undefined],
    ["GET", `/api/asm/schedules/${A}/runs`, undefined],
  ];
  for (const [method, path, data] of tries) {
    const r = await request.fetch(path, { method, headers: h, data });
    expect(r.status(), `${method} ${path}`).toBe(403);
    expect(await r.text()).not.toContain(M.meta.a.name);
  }
  // Nothing changed on the server.
  expect(await apiJSON<{ name: string; enabled: boolean }[]>(request, "/api/asm/schedules")).toEqual(before);
  expect((await apiJSON<Run[]>(request, `/api/asm/schedules/${A}/runs?limit=500`)).length).toBe(runsBefore);
});
