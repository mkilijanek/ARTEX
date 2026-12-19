import { type APIRequestContext, expect, type Locator, type Page, type Route, test } from "@playwright/test";

import { readFileSync } from "node:fs";

// Real-backend evidence of the OpenAPI omission display (#512, owner option (a): the export is the latest stored revision
// of each source, never a selected historical revision). The fixtures are schedule d of
// server/asm_real_backend_e2e_test.go (seeded in asm_real_backend_e2e_512_test.go through db.IngestAPIRevision, plus one
// corrupt stored claim planted after a "before" snapshot). Every expected omission list is the server's own export
// response for the same schedule, selection and origin: the browser never computes one. Route interception only delays or
// alters a real response of the real server, to drive the stale, cancelled and malformed cases.

interface Fixture {
  schedule: number;
  service: string;
  origins: Record<"o1" | "o2", { id: string; url: string }>;
  ops: Record<"deep" | "things" | "second" | "plain" | "unplaced", string>;
  params: Record<"q" | "ok", string>;
  revisions: Record<string, string[]>;
  deep_cut: number;
  corrupt: string;
  before: {
    sibling: unknown;
    schema_ok: unknown;
    coverage: unknown;
    partial: boolean;
    list_coverage: { operations: number; parameters: number };
    list_partial: boolean;
  };
}
interface Manifest {
  base_url: string;
  admin_token: string;
  omissions: Fixture;
}
interface Omission {
  entity?: string;
  id: string;
  reason: string;
  scope?: string;
}
interface OpenAPIDoc {
  paths?: Record<string, unknown>;
  "x-artex-inventory": {
    schedule_id: number;
    origin_id: string;
    selection: Record<string, string>;
    omissions: Omission[];
    export_omissions: Omission[];
    limitation: string;
  };
}

const manifestPath = process.env.ARTEX_E2E_REAL_MANIFEST;
if (!manifestPath) throw new Error("ARTEX_E2E_REAL_MANIFEST is not set: run with playwright.real-backend.config.ts");
const M: Manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const F = M.omissions;
const D = F.schedule;
const BASE = `/api/asm/schedules/${D}/api-inventory`;

// Both browser projects share one server: nothing here changes its state.
test.use({ baseURL: M.base_url });

const SHOWN = 50; // OPENAPI_OMISSIONS_SHOWN of the view
const PROJ = "Not representable in OpenAPI (x-artex-inventory.omissions)";
const EXP = "Left out before the projection (x-artex-inventory.export_omissions)";
const SELECTION = "applies to the whole selection, not only this origin";
const LATEST = "the latest stored revision of each source when it was read.";
const isOpenAPI = (u: URL) => u.pathname === `${BASE}/openapi.json`;

const auth = () => ({ Authorization: `Bearer ${M.admin_token}` });

async function apiGet(request: APIRequestContext, path: string): Promise<string> {
  const r = await request.get(path, { headers: auth() });
  expect(r.status(), `GET ${path}`).toBe(200);
  return r.text();
}

async function openApis(page: Page) {
  await page.addInitScript((t) => localStorage.setItem("artex_token", t), M.admin_token);
  await page.goto(`/system/asm/apis/?schedule=${D}`);
  await expect(page.getByRole("heading", { level: 1 })).toHaveText(/^API inventory of rbe-d/);
}

const re = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");

// The omission panel of one OpenAPI entry point, found by its button's name.
function panel(page: Page, what: string | RegExp) {
  const name =
    typeof what === "string"
      ? `Omission manifest of the OpenAPI 3.1 of ${what}`
      : new RegExp(`^Omission manifest of the OpenAPI 3\\.1 of ${what.source}`);
  const btn = page.getByRole("button", { name, exact: typeof what === "string" });
  return { btn, box: page.getByTestId("openapi-omissions").filter({ has: btn }) };
}

const originRow = (o: "o1" | "o2") => new RegExp(`origin ${re(F.origins[o].url)}[:/]`);
const serviceAt = (o: "o1" | "o2") => new RegExp(`service ${F.service} at origin ${re(F.origins[o].url)}[:/]`);

async function selectOperation(page: Page, origin: "o1" | "o2", path: string) {
  const tree = page.getByRole("tree", { name: "API services, origins and operations" });
  const svc = tree.getByRole("treeitem", { name: new RegExp(`^service ${F.service}`) });
  if ((await svc.getAttribute("aria-expanded")) !== "true") await svc.click();
  const org = tree.getByRole("treeitem", { name: new RegExp(`^origin ${re(F.origins[origin].url)}`) });
  if ((await org.getAttribute("aria-expanded")) !== "true") await org.click();
  await tree.getByRole("treeitem", { name: new RegExp(`^GET\\s*${re(path)}`) }).click();
  const detail = page.getByRole("region", { name: "Operation detail" });
  await expect(detail.getByText(path, { exact: false }).first()).toBeVisible();
  return detail;
}

// #324: every documented origin's OpenAPI document lists that responses declared without content are not retained.
function noContentNotice(origin: "o1" | "o2"): Omission {
  return { entity: "responses", id: F.origins[origin].id, reason: "response_no_content_not_retained" };
}

// What the view shows of one list, and what it must show for the server's list.
async function shown(box: Locator, title: string) {
  const sec = box.locator(`section[aria-label="${title}"]`);
  return { head: await sec.locator("p.font-medium").innerText(), items: await sec.locator("li").allInnerTexts() };
}
function expected(list: Omission[], withEntity: boolean) {
  return {
    head: `${withEntity ? EXP : PROJ}: ${list.length}`,
    // #536: an export omission of scope "selection" carries the view's label. The schedule d fixture always has one
    // (GET /unplaced, stored without an origin); the tests below assert it and its label explicitly as well.
    items: list
      .slice(0, SHOWN)
      .map(
        (o) =>
          (withEntity ? `${o.reason} (${o.entity}) ${o.id}` : `${o.reason} ${o.id}`) +
          (withEntity && o.scope === "selection" ? ` ${SELECTION}` : ""),
      ),
  };
}
async function expectLists(box: Locator, doc: OpenAPIDoc) {
  const inv = doc["x-artex-inventory"];
  expect(await shown(box, PROJ)).toEqual(expected(inv.omissions, false));
  expect(await shown(box, EXP)).toEqual(expected(inv.export_omissions, true));
  for (const [title, list] of [
    [PROJ, inv.omissions],
    [EXP, inv.export_omissions],
  ] as const) {
    const sec = box.locator(`section[aria-label="${title}"]`);
    if (list.length > SHOWN)
      await expect(sec).toContainText(`${list.length - SHOWN} more in the file (the first ${SHOWN} are shown).`);
    else await expect(sec).not.toContainText("more in the file");
    if (list.length > 0) await expect(sec).not.toContainText("None listed.");
    else await expect(sec).toContainText("None listed.");
  }
}

// The selection-wide export omission of schedule d (#536): GET /unplaced has no origin, so it is in every origin's
// document of a selection that holds it, with scope "selection", and in none of a selection that does not.
const UNPLACED: Omission = { entity: "operation", id: F.ops.unplaced, reason: "origin_unknown", scope: "selection" };
const Q: Omission = { entity: "parameter_schema", id: F.params.q, reason: "schema_claim_invalid" };
const unplacedItem = `origin_unknown (operation) ${F.ops.unplaced} ${SELECTION}`;
const qItem = `schema_claim_invalid (parameter_schema) ${F.params.q}`;
const noContentItem = (o: "o1" | "o2") => `response_no_content_not_retained (responses) ${F.origins[o].id}`;

const scopeLabel = (sel: string, origin: "o1" | "o2") =>
  `schedule ${D}, ${sel}, origin ${F.origins[origin].id.slice(0, 16)}`;

// Loads one panel and returns the server's document for exactly the request the page made, read again with the
// administrator's token: the page's answer and the independent read must be the same bytes.
async function loadAndCompare(
  page: Page,
  request: APIRequestContext,
  what: string | RegExp,
  want: { sel: Record<string, string>; origin: "o1" | "o2"; label: string },
) {
  const { btn, box } = panel(page, what);
  const resp = page.waitForResponse((r) => isOpenAPI(new URL(r.url())));
  await btn.click();
  const r = await resp;
  const u = new URL(r.url());
  // The exact scope requested: the origin and the one selection key, nothing else (no revision).
  expect(Object.fromEntries(u.searchParams)).toEqual({ ...want.sel, origin: F.origins[want.origin].id });
  const pageBody = await r.text();
  const serverBody = await apiGet(request, u.pathname + u.search);
  expect(JSON.parse(pageBody)).toEqual(JSON.parse(serverBody));
  const doc = JSON.parse(serverBody) as OpenAPIDoc;
  const inv = doc["x-artex-inventory"];
  expect(inv.schedule_id).toBe(D);
  expect(inv.origin_id).toBe(F.origins[want.origin].id);
  expect(inv.selection).toEqual(want.sel);
  await expect(box).toContainText(`Read for ${want.label}: ${LATEST}`);
  await expectLists(box, doc);
  return { doc, box };
}

test("#512 the omission list shown is the server's x-artex-inventory for the same schedule, origin and selection", async ({
  page,
  request,
}) => {
  await openApis(page);
  // Whole schedule at o1 (Origins table): the cut nested records and the withheld schema.
  const whole = await loadAndCompare(page, request, originRow("o1"), {
    sel: {},
    origin: "o1",
    label: scopeLabel("whole schedule", "o1"),
  });
  const inv = whole.doc["x-artex-inventory"];
  expect(inv.omissions.filter((o) => o.reason === "nested_schema_depth_bound")).toHaveLength(F.deep_cut);
  expect(inv.omissions.length).toBeGreaterThan(SHOWN); // the bounded view says how many more are in the file
  expect(inv.export_omissions).toEqual([UNPLACED, Q, noContentNotice("o1")]);
  // The label is next to the selection-wide entry only.
  expect((await shown(whole.box, EXP)).items).toEqual([unplacedItem, qItem, noContentItem("o1")]);

  // Whole schedule at o2: no projection omission (the view says "None listed." there), and of the export omissions only
  // the selection-wide one, with its label, and o2's own no-content response notice (#324). (The withheld schema is o1's,
  // so it is not in o2's export_omissions, #536.)
  const o2 = await loadAndCompare(page, request, originRow("o2"), {
    sel: {},
    origin: "o2",
    label: scopeLabel("whole schedule", "o2"),
  });
  expect(o2.doc["x-artex-inventory"].omissions).toEqual([]);
  expect(o2.doc["x-artex-inventory"].export_omissions).toEqual([UNPLACED, noContentNotice("o2")]);
  expect(await shown(o2.box, EXP)).toEqual({ head: `${EXP}: 2`, items: [unplacedItem, noContentItem("o2")] });
  await expect(o2.box.locator(`section[aria-label="${PROJ}"]`)).toContainText("None listed.");

  // One operation: GET /deep has the cut records and not the withheld schema; GET /things the reverse. Neither selection
  // holds GET /unplaced, so neither lists the selection-wide entry.
  await selectOperation(page, "o1", "/deep");
  const deep = await loadAndCompare(page, request, "this operation", {
    sel: { operation: F.ops.deep },
    origin: "o1",
    label: scopeLabel(`operation ${F.ops.deep}`, "o1"),
  });
  expect(deep.doc["x-artex-inventory"].omissions).toHaveLength(F.deep_cut);
  expect(deep.doc["x-artex-inventory"].export_omissions).toEqual([noContentNotice("o1")]);
  await selectOperation(page, "o1", "/things");
  const things = await loadAndCompare(page, request, "this operation", {
    sel: { operation: F.ops.things },
    origin: "o1",
    label: scopeLabel(`operation ${F.ops.things}`, "o1"),
  });
  expect(things.doc["x-artex-inventory"].omissions).toEqual([]);
  expect(things.doc["x-artex-inventory"].export_omissions).toEqual([Q, noContentNotice("o1")]);
  await expect(things.box).not.toContainText(SELECTION);

  // The service branch at o1 in the tree: the service holds GET /unplaced, so the selection-wide entry is listed.
  const svc = await loadAndCompare(page, request, serviceAt("o1"), {
    sel: { service: F.service },
    origin: "o1",
    label: scopeLabel(`service ${F.service}`, "o1"),
  });
  expect(svc.doc["x-artex-inventory"].export_omissions).toEqual([UNPLACED, Q, noContentNotice("o1")]);
  expect((await shown(svc.box, EXP)).items).toEqual([unplacedItem, qItem, noContentItem("o1")]);
});

test("#512 an origin's OpenAPI document lists only the export omissions of that origin", async ({ page, request }) => {
  const o2 = JSON.parse(await apiGet(request, `${BASE}/openapi.json?origin=${F.origins.o2.id}`)) as OpenAPIDoc;
  // The o2 document holds no operation of o1, so nothing of o1 can have been withheld from it.
  expect(JSON.stringify(o2.paths ?? {})).not.toContain(F.ops.things);
  expect(o2["x-artex-inventory"].export_omissions.map((o) => o.id)).not.toContain(F.params.q);
  // Only the selection-wide entry, which is in o1's document as well (#536), and o2's own no-content notice (#324).
  expect(o2["x-artex-inventory"].export_omissions).toEqual([UNPLACED, noContentNotice("o2")]);
  const o1 = JSON.parse(await apiGet(request, `${BASE}/openapi.json?origin=${F.origins.o1.id}`)) as OpenAPIDoc;
  expect(o1["x-artex-inventory"].export_omissions).toEqual([UNPLACED, Q, noContentNotice("o1")]);
  await openApis(page);
  const { btn, box } = panel(page, originRow("o2"));
  await btn.click();
  await expect(box).toContainText("Read for");
  await expect(box).not.toContainText(F.params.q);
  await expect(box.locator(`section[aria-label="${EXP}"] li`)).toHaveText([unplacedItem, noContentItem("o2")]);
});

test("#536 a selection-wide export omission is in the real server's per-origin openapi.json with scope selection, and labelled", async ({
  page,
  request,
}) => {
  // The raw bytes of each origin's document carry the entry with "scope":"selection"; nothing else there has a scope.
  for (const o of ["o1", "o2"] as const) {
    const raw = await apiGet(request, `${BASE}/openapi.json?origin=${F.origins[o].id}`);
    expect(raw, o).toContain(
      `{"entity":"operation","id":"${F.ops.unplaced}","reason":"origin_unknown","scope":"selection"}`,
    );
    expect(raw.match(/"scope":/g), o).toHaveLength(1);
  }
  // An operation selection that does not hold GET /unplaced lists it in no origin's document (only the origin's own
  // no-content response notice, #324: GET /plain is documented).
  const plain = JSON.parse(
    await apiGet(request, `${BASE}/openapi.json?operation=${F.ops.plain}&origin=${F.origins.o2.id}`),
  ) as OpenAPIDoc;
  expect(plain["x-artex-inventory"].export_omissions).toEqual([noContentNotice("o2")]);

  // The page shows the label next to that entry, in both origins' panels, and next to nothing else.
  await openApis(page);
  for (const o of ["o1", "o2"] as const) {
    const { btn, box } = panel(page, originRow(o));
    await btn.click();
    await expect(box).toContainText(`Read for ${scopeLabel("whole schedule", o)}: ${LATEST}`);
    const items = box.locator(`section[aria-label="${EXP}"] li`);
    await expect(items.filter({ hasText: F.ops.unplaced })).toHaveText([unplacedItem]);
    await expect(items.filter({ hasText: SELECTION })).toHaveCount(1);
  }
});

test("#512 the wording is the latest stored revision of each source, never a selected historical revision", async ({
  page,
  request,
}) => {
  // The server holds two sources, one with an older revision: "latest of each source" is a real distinction here.
  const sources = JSON.parse(await apiGet(request, `${BASE}/sources?limit=200`)) as {
    items: { id: string; revisions: number }[];
  };
  const revs = Object.fromEntries(sources.items.map((s) => [s.id, s.revisions]));
  expect(revs).toEqual(Object.fromEntries(Object.entries(F.revisions).map(([s, r]) => [s, r.length])));
  expect(Object.keys(revs)).toHaveLength(2);
  const allRevisions = Object.values(F.revisions).flat();
  const historical = F.revisions["spec-rbe-d-1"][0];

  await openApis(page);
  const { doc, box } = await loadAndCompare(page, request, originRow("o1"), {
    sel: {},
    origin: "o1",
    label: scopeLabel("whole schedule", "o1"),
  });
  const text = await box.innerText();
  expect(text).toContain(`: ${LATEST}`);
  for (const r of allRevisions) expect(text, r).not.toContain(r);
  expect(text).not.toMatch(/revision #|selected revision|historical revision|revision \d/i);
  // The server's own limitation names the same thing, and the document names no historical revision either.
  expect(doc["x-artex-inventory"].limitation).toContain("the latest revision of each specification source");
  expect(JSON.stringify(doc)).not.toContain(historical);
  // The page has no control that would pick a revision for the export.
  await expect(page.getByRole("combobox", { name: /revision/i })).toHaveCount(0);
});

test("#512 the valid sibling's claim and the coverage are unchanged next to the withheld corrupt claim", async ({
  page,
  request,
}) => {
  // Server: the sibling's canonical record and the coverage equal the snapshot taken before the corrupt claim was stored.
  const canon = JSON.parse(await apiGet(request, `${BASE}/api_inventory.json`)) as {
    partial: boolean;
    coverage: unknown;
    parameters: { id: string; schema: { requiredness: string; type: { status: string } } }[];
  };
  expect(canon.parameters.find((p) => p.id === F.params.ok)).toEqual(F.before.sibling);
  expect(canon.coverage).toEqual(F.before.coverage);
  expect(canon.partial).toBe(F.before.partial);
  const list = JSON.parse(await apiGet(request, `${BASE}/operations?limit=200`)) as {
    partial: boolean;
    coverage: unknown;
  };
  expect(list.coverage).toEqual(F.before.list_coverage);
  expect(list.partial).toBe(F.before.list_partial);
  const schema = JSON.parse(await apiGet(request, `${BASE}/operations/${F.ops.things}/schema?limit=200`)) as {
    items: {
      id: string;
      schema: { requiredness: string; type: { status: string; claims: { value: string; provenance: string }[] } };
    }[];
  };
  const ok = schema.items.find((p) => p.id === F.params.ok);
  expect(ok).toEqual(F.before.schema_ok);
  const q = schema.items.find((p) => p.id === F.params.q);
  expect(q?.schema.requiredness).toBe("not_exported");
  expect(q?.schema.type.status).not.toBe("claimed");
  const okDeclared = (ok?.schema.type.claims ?? []).filter((c) => c.provenance === "documented").map((c) => c.value);
  expect(okDeclared.length).toBeGreaterThan(0);

  // Page: the coverage counts are the snapshot's, the sibling reads what the server declares, the corrupt one unknown.
  await openApis(page);
  await expect(page.getByText("Stored: ", { exact: false }).first()).toHaveText(
    `Stored: ${F.before.list_coverage.operations} operations, ${F.before.list_coverage.parameters} parameters (server counts).`,
  );
  const detail = await selectOperation(page, "o1", "/things");
  const row = (name: string) => detail.getByRole("row").filter({ has: page.getByRole("cell", { name, exact: true }) });
  await expect(row("ok")).toHaveCount(1);
  await expect(row("ok").getByRole("cell").nth(2)).toHaveText(`declared ${okDeclared.join(" | ")}`);
  await expect(row("ok").getByRole("cell").nth(3)).toHaveText(ok?.schema.requiredness ?? "?");
  await expect(row("q").getByRole("cell").nth(2)).toHaveText("unknown");
  await expect(row("q").getByRole("cell").nth(3)).toHaveText("unknown");
  // The withheld claim is an export omission, kept apart from coverage, next to the sibling's intact schema.
  const { box } = await loadAndCompare(page, request, "this operation", {
    sel: { operation: F.ops.things },
    origin: "o1",
    label: scopeLabel(`operation ${F.ops.things}`, "o1"),
  });
  await expect(box).toContainText("not gaps in scan coverage");
  expect(await shown(box, EXP)).toEqual({
    head: `${EXP}: 1`,
    items: [`schema_claim_invalid (parameter_schema) ${F.params.q}`],
  });
  expect(await page.content()).not.toContain(F.corrupt);
});

// holdFirst delays the first OpenAPI response of the page until release(); every later one goes straight to the real
// server. The held one is fetched from the real server at once and fulfilled (optionally altered) after release; settled
// resolves when that is over, whether the browser still wanted it or had aborted it.
async function holdFirst(page: Page, alter?: (doc: OpenAPIDoc) => OpenAPIDoc) {
  let release: () => void = () => undefined;
  const gate = new Promise<void>((r) => {
    release = r;
  });
  let settle: (v: string) => void = () => undefined;
  const settled = new Promise<string>((r) => {
    settle = r;
  });
  let held = false;
  const aborted: string[] = [];
  page.on("requestfailed", (r) => {
    if (isOpenAPI(new URL(r.url()))) aborted.push(r.url());
  });
  await page.route(
    (u) => isOpenAPI(u),
    async (route: Route) => {
      if (held) return route.continue();
      held = true;
      const resp = await route.fetch();
      const body = alter ? JSON.stringify(alter((await resp.json()) as OpenAPIDoc)) : await resp.text();
      await gate;
      try {
        await route.fulfill({ status: resp.status(), contentType: "application/json", body });
        settle("fulfilled");
      } catch {
        settle("aborted");
      }
    },
  );
  return { release, settled, aborted };
}

// The browser's own turn: the late answer, if the page were to apply it, has been handled after this.
const settleUI = (page: Page) => page.evaluate(() => new Promise((r) => setTimeout(r, 300)));

test("#512 a stale response never overwrites a newer selection", async ({ page, request }) => {
  await openApis(page);
  const tree = page.getByRole("tree", { name: "API services, origins and operations" });
  await tree.getByRole("treeitem", { name: new RegExp(`^service ${F.service}`) }).click();
  const branch = (o: "o1" | "o2") =>
    tree.getByRole("treeitem", { name: new RegExp(`^origin ${re(F.origins[o].url)}`) });
  const at = (o: "o1" | "o2") => panel(page, serviceAt(o));
  const o2Doc = JSON.parse(
    await apiGet(request, `${BASE}/openapi.json?service=${F.service}&origin=${F.origins.o2.id}`),
  ) as OpenAPIDoc;
  const o1Doc = JSON.parse(
    await apiGet(request, `${BASE}/openapi.json?service=${F.service}&origin=${F.origins.o1.id}`),
  ) as OpenAPIDoc;
  expect(o1Doc["x-artex-inventory"].omissions.length).toBeGreaterThan(0); // the stale answer would be visible

  // 1. o1's read is held; the selection moves to o2 at once, and o2 is read and shown.
  const h = await holdFirst(page);
  await branch("o1").click();
  await at("o1").btn.click();
  await expect(at("o1").box).toContainText("Reading the omission manifest…");
  await branch("o2").click();
  await expect(at("o2").btn).toBeVisible();
  await expect(at("o1").btn).toHaveCount(0);
  await expect(at("o2").box).not.toContainText("Reading the omission manifest…");
  await expect(at("o2").box).not.toContainText("Read for");
  await at("o2").btn.click();
  await expect(at("o2").box).toContainText(`Read for ${scopeLabel(`service ${F.service}`, "o2")}: ${LATEST}`);
  // 2. o1's answer arrives late: o2's manifest stays, nothing of o1 appears.
  h.release();
  const fate = await h.settled;
  await settleUI(page);
  await expectLists(at("o2").box, o2Doc);
  await expect(at("o2").box).not.toContainText(F.origins.o1.id.slice(0, 16));
  await expect(at("o2").box).not.toContainText("nested_schema_depth_bound");
  // 3. Back to o1: nothing is shown until it is read again (the late answer was not kept for it either).
  await branch("o1").click();
  await expect(at("o1").box).not.toContainText("Read for");
  await expect(at("o1").box).not.toContainText("nested_schema_depth_bound");
  test.info().annotations.push({ type: "held o1 response", description: `${fate}; aborted: ${h.aborted.length}` });
  await page.unrouteAll({ behavior: "ignoreErrors" });
});

test("#512 a cancelled read stays cancelled when its answer arrives late; a new read shows the server's lists", async ({
  page,
  request,
}) => {
  await openApis(page);
  const doc = JSON.parse(await apiGet(request, `${BASE}/openapi.json?origin=${F.origins.o1.id}`)) as OpenAPIDoc;
  // The held (first) answer is altered to empty lists: applied, it would read "None listed."
  const h = await holdFirst(page, (d) => {
    d["x-artex-inventory"].omissions = [];
    d["x-artex-inventory"].export_omissions = [];
    return d;
  });
  const { btn, box } = panel(page, originRow("o1"));
  await btn.click();
  await expect(box).toContainText("Reading the omission manifest…");
  await box.getByRole("button", { name: "Cancel", exact: true }).click();
  await expect(box).toContainText("Omission manifest not read: the request was cancelled.");
  // Released while cancelled: still cancelled.
  h.release();
  const fate = await h.settled;
  await settleUI(page);
  await expect(box).toContainText("Omission manifest not read: the request was cancelled.");
  test.info().annotations.push({ type: "held o1 response", description: `${fate}; aborted: ${h.aborted.length}` });
  await expect(box).not.toContainText("None listed.");
  // A new read (straight to the server) shows the server's lists.
  await btn.click();
  await expect(box).toContainText(`Read for ${scopeLabel("whole schedule", "o1")}: ${LATEST}`);
  await expectLists(box, doc);
  await page.unrouteAll({ behavior: "ignoreErrors" });
});

test("#512 a malformed or cut omission manifest reads unknown, never 'no omissions'", async ({ page }) => {
  await openApis(page);
  type Mode = "cut" | "no-omissions" | "retyped" | "no-extension" | "bad-entry";
  let mode: Mode = "cut";
  await page.route(
    (u) => isOpenAPI(u),
    async (route) => {
      const resp = await route.fetch(); // the real document of the real server, then altered
      const text = await resp.text();
      let body: string;
      if (mode === "cut") body = text.slice(0, Math.floor(text.length / 2));
      else {
        const d = JSON.parse(text) as Record<string, unknown> & OpenAPIDoc;
        const inv = d["x-artex-inventory"] as unknown as Record<string, unknown>;
        if (mode === "no-omissions") delete inv.omissions;
        if (mode === "retyped") inv.export_omissions = "cut";
        if (mode === "no-extension") delete (d as Record<string, unknown>)["x-artex-inventory"];
        if (mode === "bad-entry")
          inv.omissions = [
            { id: "not-a-digest", reason: '<img src=x onerror="window.__x512=1">' },
            ...d["x-artex-inventory"].omissions,
          ];
        body = JSON.stringify(d);
      }
      await route.fulfill({ status: 200, contentType: "application/json", body });
    },
  );
  const { btn, box } = panel(page, originRow("o1"));
  const neverEmpty = async () => {
    await expect(box).not.toContainText("None listed.");
    await expect(box).not.toContainText(`${PROJ}: 0`);
    await expect(box).not.toContainText(`${EXP}: 0`);
  };
  const missing = `Omission manifest unavailable: the document of ${scopeLabel("whole schedule", "o1")} carries no readable x-artex-inventory omission lists. That is not "no omissions".`;

  // A document cut mid-way: a failed read, no list.
  await btn.click();
  await expect(box.getByRole("alert")).toContainText("Export failed");
  await expect(box).not.toContainText("Read for");
  await neverEmpty();
  for (const m of ["no-omissions", "retyped", "no-extension"] as const) {
    mode = m;
    await btn.click();
    await expect(box, m).toContainText(missing);
    await expect(box, m).not.toContainText("Read for");
    await expect(box.locator("section"), m).toHaveCount(0);
    await neverEmpty();
  }
  // An entry outside its grammar: named unreadable, never echoed or rendered as markup.
  mode = "bad-entry";
  await btn.click();
  await expect(box).toContainText("Read for");
  const items = await box.locator(`section[aria-label="${PROJ}"] li`).allInnerTexts();
  expect(items[0]).toBe("(unreadable value) (unreadable value)");
  await expect(box.locator("img")).toHaveCount(0);
  expect(await page.evaluate(() => (window as unknown as { __x512?: number }).__x512)).toBeUndefined();
  await page.unrouteAll({ behavior: "ignoreErrors" });
});

test("#512 schema-free formats (CSV, graph JSON, SVG) carry and claim no omission manifest", async ({
  page,
  request,
}) => {
  await openApis(page);
  const openapiCalls: string[] = [];
  page.on("request", (r) => {
    if (isOpenAPI(new URL(r.url()))) openapiCalls.push(r.url());
  });
  const formats: [string, string][] = [
    ["Graph JSON", "graph.json"],
    ["Graph SVG", "graph.svg"],
    ["Operations CSV", "api_operations.csv"],
    ["Parameters CSV", "api_parameters.csv"],
  ];
  const whole = page.getByRole("region", { name: "Exports of the whole schedule" });
  for (const [label, file] of formats) {
    const dl = page.waitForEvent("download");
    await whole.getByRole("button", { name: `${label} of the whole schedule`, exact: true }).click();
    const saved = readFileSync((await (await dl).path()) ?? "", "utf8");
    // The download is the real server's export, byte for byte.
    expect(saved, file).toBe(await apiGet(request, `${BASE}/${file}`));
    for (const s of ["schema_claim_invalid", "parameter_schema", "nested_schema_", "export_omissions", F.corrupt])
      expect(saved, `${file} holds ${s}`).not.toContain(s);
    if (file === "api_parameters.csv") {
      const qRow = saved.split("\n").find((l) => l.includes(F.params.q)) ?? "";
      expect(qRow).toContain("not_exported");
      const okRow = saved.split("\n").find((l) => l.includes(F.params.ok)) ?? "";
      expect(okRow).not.toContain("not_exported");
    }
  }
  // None of them read or showed an omission manifest.
  expect(openapiCalls).toEqual([]);
  for (const box of await page.getByTestId("openapi-omissions").all()) {
    await expect(box).not.toContainText("Read for");
    await expect(box.locator("section")).toHaveCount(0);
  }
  await expect(whole).not.toContainText(/omission/i);
});
