import { type APIRequestContext, expect, type Locator, type Page, test } from "@playwright/test";

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

// Real-backend evidence of #314 A18 (hostile names are inert text in the UI and in the downloads) and A19 (opening the UI,
// reading and exporting cause no request to a target), against the real Go handler and PostgreSQL. The fixtures are
// schedule "e" of server/asm_real_backend_e2e_test.go, seeded in asm_real_backend_e2e_a18_test.go through the schedule
// API, the inventory upload, db.CreateASMRun / db.PutASMRunArtifact and db.IngestAPIRevision. Every expected value is
// the server's (the manifest, or the API read with the administrator's token); the browser only reads and compares.
//
// The mock counterpart is e2e/asm-hostile-names.spec.ts; watch, inert and literal follow it, the request rule is stricter
// (only the harness origin), and the CSV and SVG checks port the server tests' definitions of inert (apiCSVParse and
// assertInertSVG in server/asm_api_inventory_export_test.go). The fixture ran those very checks on the bytes it served and
// wrote their SHA-256 to the manifest: each download must be the same bytes.

interface HostileOp {
  id: string;
  service: string;
  origin: string;
  method: string;
  safe_path: string;
}
interface HostileParam {
  id: string;
  operation: string;
  location: string;
  name: string;
  body_path: string[];
}
interface Hostile {
  schedule: number;
  name: string;
  inventory_name: string;
  stop_reason: string;
  runs: Record<"baseline" | "partial", number>;
  services: string[];
  origins: Record<string, { id: string; url: string }>;
  ops: HostileOp[];
  params: HostileParam[];
  values: Record<string, string>;
  formulas: string[];
  refused: string[];
  target: { url: string; log: string; probe: string };
  inert: Record<string, string>;
  csv_columns: Record<string, string[]>;
}
interface Manifest {
  base_url: string;
  admin_token: string;
  hostile: Hostile;
}

const manifestPath = process.env.ARTEX_E2E_REAL_MANIFEST;
if (!manifestPath) throw new Error("ARTEX_E2E_REAL_MANIFEST is not set: run with playwright.real-backend.config.ts");
const M: Manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
const H = M.hostile;
const E = H.schedule;
const BASE = `/api/asm/schedules/${E}/api-inventory`;
const APIS = `/system/asm/apis/?schedule=${E}`;
const HARNESS = new URL(M.base_url).origin;

// Both browser projects share one server: nothing here changes its state.
test.use({ baseURL: M.base_url });

const auth = () => ({ Authorization: `Bearer ${M.admin_token}` });

async function apiGet(request: APIRequestContext, path: string): Promise<Buffer> {
  const r = await request.get(path, { headers: auth() });
  expect(r.status(), `GET ${path}`).toBe(200);
  return r.body();
}

async function openAs(page: Page, route: string) {
  await page.addInitScript((t) => localStorage.setItem("artex_token", t), M.admin_token);
  await page.goto(route);
  await page.waitForLoadState("load");
}

const re = (s: string) => s.replace(/[.*+?^${}()|[\]\\/]/g, "\\$&");
const sha = (b: Buffer | string) => createHash("sha256").update(b).digest("hex");

// The target server's request log: the fixture's probe is its only line unless something reached a target.
function targetLog(): string[] {
  return readFileSync(H.target.log, "utf8")
    .split("\n")
    .filter((l) => l !== "");
}

// harnessURL is true for a request the page may make: the harness origin itself, or a blob of it (a saved download).
function harnessURL(raw: string): boolean {
  const u = raw.startsWith("blob:") ? raw.slice(5) : raw;
  try {
    return new URL(u).origin === HARNESS;
  } catch {
    return false;
  }
}

// watch records everything a hostile name must never cause, and every request that leaves the harness origin.
function watch(page: Page) {
  const events: string[] = [];
  const offOrigin: string[] = [];
  const api: string[] = [];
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
    if (!harnessURL(r.url())) offOrigin.push(`${r.method()} ${r.url()}`);
    else if (!r.url().startsWith("blob:") && new URL(r.url()).pathname.startsWith("/api/"))
      api.push(`${r.method()} ${new URL(r.url()).pathname}`);
  });
  page.on("websocket", (ws) => {
    if (!harnessURL(ws.url().replace(/^ws/, "http"))) offOrigin.push(`websocket ${ws.url()}`);
  });
  return { events, offOrigin, api };
}

// inert lists every trace of a hostile name turned into markup or script (as in the mock spec): an event handler attribute,
// a script URL or the probe in a URL-bearing attribute, the image or SVG the payloads describe, a script carrying the
// probe, and the probe flag itself.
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
    for (const el of Array.from(document.querySelectorAll('img[src="x"], svg[onload], img[onerror]')))
      out.push(el.outerHTML.slice(0, 80));
    for (const s of Array.from(document.querySelectorAll("script")))
      if (s.textContent?.includes("__artexXSS")) out.push(`script: ${s.textContent.slice(0, 60)}`);
    return out;
  });
  expect(found, "a hostile name became markup or script").toEqual([]);
}

// literal checks that the element's text holds each value exactly as stored (control and bidi characters included):
// textContent, so nothing is normalised away.
async function literal(where: Locator, ...values: string[]) {
  for (const v of values)
    await expect
      .poll(async () => (await where.first().textContent()) ?? "", {
        message: `the literal text ${JSON.stringify(v.slice(0, 60))}`,
      })
      .toContain(v);
}

function quiet(w: ReturnType<typeof watch>) {
  expect(w.events).toEqual([]);
  expect(w.offOrigin).toEqual([]);
}

const tree = (page: Page) => page.getByRole("tree", { name: "API services, origins and operations" });

// expandAll opens every closed branch of the tree (services, then origins), bounded.
async function expandAll(page: Page) {
  const closed = tree(page).locator('[role="treeitem"][aria-expanded="false"]');
  for (let i = 0; i < 50 && (await closed.count()) > 0; i++) await closed.first().click();
  await expect(closed).toHaveCount(0);
}

const opItem = (page: Page, op: HostileOp) =>
  tree(page)
    .getByRole("treeitem")
    .filter({ hasText: new RegExp(`^${op.method}\\s*${re(op.safe_path)}`) });

async function selectOp(page: Page, op: HostileOp) {
  await expandAll(page);
  await opItem(page, op).click();
  const detail = page.getByRole("region", { name: "Operation detail" });
  await literal(detail, op.safe_path);
  return detail;
}

// The text a parameter is shown with: its name, or its body path JSON-escaped (bodyPathText).
const paramLabel = (p: HostileParam) =>
  p.location === "body" ? p.body_path.map((s) => JSON.stringify(s).slice(1, -1)).join(".") : p.name;

// ---- the server tests' definitions of inert, ported ----

// parseCSV reads RFC 4180 (quoted fields, doubled quotes, CRLF), as encoding/csv does for apiCSVParse.
function parseCSV(body: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = "";
  let quoted = false;
  for (let i = 0; i < body.length; i++) {
    const c = body[i];
    if (quoted) {
      if (c === '"' && body[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (c === '"') quoted = false;
      else cell += c;
    } else if (c === '"' && cell === "") quoted = true;
    else if (c === ",") {
      row.push(cell);
      cell = "";
    } else if (c === "\r" && body[i + 1] === "\n") {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = "";
      i++;
    } else cell += c;
  }
  expect(quoted, "an unterminated quoted field").toBe(false);
  expect(cell === "" && row.length === 0, "a row without its CRLF").toBe(true);
  return rows;
}

// csvInert is apiCSVParse: CRLF-terminated, no BOM, the server's header, every row as wide, no cell starting with a
// formula trigger.
function csvInert(body: string, file: string): string[][] {
  expect(body.endsWith("\r\n"), `${file} ends with CRLF`).toBe(true);
  expect(body.startsWith("﻿"), `${file} starts with a BOM`).toBe(false);
  const rows = parseCSV(body);
  const want = H.csv_columns[file];
  expect(rows[0], `${file} header`).toEqual(want);
  for (const r of rows) {
    expect(r.length, `${file} row width`).toBe(want.length);
    for (const c of r) expect(c !== "" && "=+-@\t\r".includes(c[0]), `${file} cell ${JSON.stringify(c)}`).toBe(false);
  }
  return rows;
}

// svgInert is assertInertSVG, run on the browser's XML parser (parsing runs no script): well-formed, the svg root in the
// SVG namespace, only the fixed elements, no event, link, style or id attribute and no foreign namespace, no attribute
// value with javascript, url(, < or http, no processing instruction but xml, no doctype, and none of the forbidden
// spellings in the text.
async function svgInert(page: Page, body: string) {
  const problems = await page.evaluate((text) => {
    const out: string[] = [];
    const doc = new DOMParser().parseFromString(text, "image/svg+xml");
    if (doc.getElementsByTagName("parsererror").length > 0) return ["not well-formed XML"];
    const root = doc.documentElement;
    if (root.localName !== "svg" || root.namespaceURI !== "http://www.w3.org/2000/svg")
      out.push(`root ${root.tagName}`);
    if (doc.doctype) out.push("doctype");
    for (const n of Array.from(doc.childNodes))
      if (n.nodeType === Node.PROCESSING_INSTRUCTION_NODE && (n as ProcessingInstruction).target !== "xml")
        out.push(`processing instruction ${(n as ProcessingInstruction).target}`);
    const allowed = new Set(["svg", "title", "desc", "g", "rect", "line", "text"]);
    for (const el of Array.from(doc.getElementsByTagName("*"))) {
      if (!allowed.has(el.localName)) out.push(`element ${el.localName}`);
      for (const a of Array.from(el.attributes)) {
        if (a.name === "xmlns") {
          if (a.value !== "http://www.w3.org/2000/svg") out.push(`namespace ${a.value}`);
          continue;
        }
        const name = a.localName.toLowerCase();
        if (name.startsWith("on") || name === "href" || name === "style" || name === "id" || a.namespaceURI !== null)
          out.push(`attribute ${a.name} on ${el.localName}`);
        const v = a.value.toLowerCase();
        if (v.includes("javascript") || v.includes("url(") || v.includes("<") || v.includes("http"))
          out.push(`attribute value ${a.value} on ${el.localName}`);
      }
    }
    const lower = text.toLowerCase();
    for (const bad of [
      "<script",
      "<foreignobject",
      "<a ",
      "<use",
      "<image",
      "<iframe",
      "<style",
      "<!entity",
      "<!doctype",
    ])
      if (lower.includes(bad)) out.push(`holds ${bad}`);
    return out;
  }, body);
  expect(problems, "the SVG is not inert").toEqual([]);
}

// Chromium silently drops a download (no event, no error, nothing saved) once a page has started about ten downloads
// within roughly one second; a user never clicks that fast, a test loop does. Measured with Chromium 160 (Playwright
// 1.66), headless shell and full build alike: ten a[download] clicks 50-100 ms apart pass and the eleventh is lost, at
// 117 ms or more apart hundreds pass (Firefox 162 saved 60 of 60 at 66 ms). paceDownload keeps every export click of a page at
// least DOWNLOAD_GAP after the previous one (at most four per second), so each click is checked for its own download.
const DOWNLOAD_GAP = 250;
const lastDownloadClick = new WeakMap<Page, number>();
async function paceDownload(page: Page) {
  const last = lastDownloadClick.get(page);
  const wait = last === undefined ? 0 : last + DOWNLOAD_GAP - Date.now();
  if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  lastDownloadClick.set(page, Date.now());
}

// saveExport clicks one export button and returns the bytes the browser saved and the export URL the page requested.
async function saveExport(page: Page, button: Locator) {
  const resp = page.waitForResponse((r) => {
    const u = new URL(r.url());
    return (
      u.pathname.startsWith(`${BASE}/`) &&
      r.request().method() === "GET" &&
      !/\/operations|\/services|\/origins|\/sources/.test(u.pathname)
    );
  });
  await paceDownload(page);
  const dl = page.waitForEvent("download");
  await button.click();
  const r = await resp;
  const d = await dl;
  const u = new URL(r.url());
  return { path: u.pathname + u.search, bytes: readFileSync((await d.path()) ?? ""), name: d.suggestedFilename() };
}

// ---- A18 ----

test("A18 hostile names from the real store render as inert text on the APIs page, the tree and the operation detail", async ({
  page,
  request,
}) => {
  // The server holds exactly the fixture's operations and parameters, with their hostile spellings.
  const ops = JSON.parse((await apiGet(request, `${BASE}/operations?limit=200`)).toString()) as {
    items: { id: string; safe_path: string; service_id: string }[];
  };
  expect(new Set(ops.items.map((o) => `${o.service_id} ${o.safe_path}`))).toEqual(
    new Set(H.ops.map((o) => `${o.service} ${o.safe_path}`)),
  );
  // The identity rules refused the bidi and control spellings: only the schedule name and the stop reason carry them.
  expect(H.refused).toEqual([H.values.rtl, H.values.bell]);
  expect(H.name).toContain(H.values.rtl);
  expect(H.name).toContain(H.values.bell);

  const w = watch(page);
  await openAs(page, APIS);
  const h1 = page.getByRole("heading", { level: 1 });
  await expect.poll(async () => h1.textContent()).toBe(`API inventory of ${H.name}`);
  await inert(page);

  // The tree: every service and every operation path, literally.
  await expandAll(page);
  await literal(tree(page), ...H.services, ...H.ops.map((o) => o.safe_path));
  await inert(page);

  // The first operation carries the hostile parameter names, body-path segments and a claim change of the markup name.
  const op0 = H.ops[0];
  const detail = await selectOp(page, op0);
  const schema = detail.getByRole("region", { name: "Request and response schema" });
  const own = H.params.filter((p) => p.operation === op0.id);
  expect(own.map((p) => p.name)).toEqual(expect.arrayContaining([H.values.img, H.values.template, ...H.formulas]));
  await literal(schema, ...own.map(paramLabel));
  await literal(detail.getByRole("region", { name: "Claim changes" }), H.values.img);
  const img = own.find((p) => p.name === H.values.img);
  if (!img) throw new Error("no markup-named parameter");
  await schema.getByRole("button", { name: `Load evidence of ${img.name}` }).click();
  await literal(schema.getByRole("region", { name: `Evidence of ${img.name}` }), img.name);
  await inert(page);

  // Every other operation (a script URL, template syntax, a formula, a 1800-character path) and its parameter.
  for (const op of H.ops.slice(1)) {
    const d = await selectOp(page, op);
    await literal(d.getByRole("region", { name: "Request and response schema" }), H.values.js);
    await inert(page);
  }

  // Origins and sources are text too.
  await literal(page.locator("body"), ...Object.values(H.origins).map((o) => o.url));
  const sources = page.getByRole("list", { name: "API sources" });
  await sources.getByRole("button", { name: /spec-rbe-e/ }).click();
  await expect(sources).toContainText("rbe-e-r2");
  await inert(page);
  quiet(w);
  expect(w.api.length).toBeGreaterThan(0);
});

test("A18 hostile schedule, inventory and run names render as inert text on the ASM, run and change views", async ({
  page,
}) => {
  const w = watch(page);
  await openAs(page, `/system/asm/?schedule=${E}`);
  const pick = page.getByRole("button", { name: /^Show runs of rbe-e / });
  await expect(pick).toHaveAttribute("aria-current", "true");
  await literal(pick, H.name);
  await literal(page.getByRole("region", { name: "Latest run" }), H.stop_reason);
  await literal(page.locator("body"), H.inventory_name);
  await inert(page);

  // The run page: the stop reason verbatim, and the stored findings shown as text.
  await page.goto(`/system/asm/run/?id=${H.runs.partial}`);
  await expect(page.getByRole("heading", { name: `ASM run #${H.runs.partial}` })).toBeVisible();
  const stop = page.getByRole("alert").filter({ hasText: "Stop reason" });
  await expect.poll(async () => stop.locator('[data-slot="alert-description"]').textContent()).toBe(H.stop_reason);
  const row = page.getByRole("row").filter({ has: page.getByRole("cell", { name: "findings.json", exact: true }) });
  await row.getByRole("button", { name: "View" }).click();
  await literal(page.locator("body"), "<img src=x onerror=", H.values.formula.slice(0, 11));
  await inert(page);

  // The change explorer names the schedule literally.
  await page.goto(`/system/asm/changes/?schedule=${E}`);
  await expect
    .poll(async () => page.getByRole("heading", { level: 1 }).textContent())
    .toBe(`Changes across runs of ${H.name}`);
  await inert(page);
  quiet(w);
});

test("A18 the CSV and SVG downloads served by the real server are inert and are the bytes the server tests checked", async ({
  page,
  request,
}) => {
  const w = watch(page);
  await openAs(page, APIS);
  const files: [string, string][] = [
    ["Operations CSV", "api_operations.csv"],
    ["Parameters CSV", "api_parameters.csv"],
    ["Graph SVG", "graph.svg"],
  ];
  const saved: { path: string; bytes: Buffer }[] = [];
  const take = async (where: Locator, what: string) => {
    for (const [label, file] of files) {
      const s = await saveExport(page, where.getByRole("button", { name: `${label} of ${what}`, exact: true }));
      expect(new URL(s.path, HARNESS).pathname).toBe(`${BASE}/${file}`);
      saved.push(s);
    }
  };
  // The whole schedule, a service and an operation.
  await take(page.getByRole("region", { name: "Exports of the whole schedule" }), "the whole schedule");
  await expandAll(page);
  const svc = H.services[0];
  await tree(page)
    .getByRole("treeitem", { name: new RegExp(`^service ${re(svc)}`) })
    .focus();
  await take(page.getByRole("region", { name: "Exports of the focused tree node" }), `service ${svc}`);
  const detail = await selectOp(page, H.ops[0]);
  await take(detail.getByRole("region", { name: "Exports of this operation" }), "this operation");
  expect(saved).toHaveLength(9);

  for (const s of saved) {
    // The very bytes the fixture checked with assertInertSVG / apiCSVParse, and the server's answer now.
    expect(H.inert[s.path], `${s.path} was checked by the fixture`).toBeTruthy();
    expect(sha(s.bytes), s.path).toBe(H.inert[s.path]);
    expect(s.bytes.equals(await apiGet(request, s.path)), s.path).toBe(true);
    const text = s.bytes.toString("utf8");
    const pathname = new URL(s.path, HARNESS).pathname;
    if (pathname.endsWith(".svg")) await svgInert(page, text);
    else csvInert(text, pathname.slice(pathname.lastIndexOf("/") + 1));
  }

  // The whole-schedule tables: every formula name guarded with a quote, the markup names as plain text.
  const params = csvInert(
    (saved.find((s) => s.path === `${BASE}/api_parameters.csv`)?.bytes ?? Buffer.from("")).toString("utf8"),
    "api_parameters.csv",
  );
  const names = params.slice(1).map((r) => r[H.csv_columns["api_parameters.csv"].indexOf("name")]);
  for (const f of H.formulas) expect(names).toContain(`'${f}`);
  expect(names).toContain(H.values.img);
  const svgText = (saved.find((s) => s.path === `${BASE}/graph.svg`)?.bytes ?? Buffer.from("")).toString("utf8");
  expect(svgText).toContain("&lt;script&gt;window.__artexXSS=2");

  // The download headers: never rendered inline, never sniffed; the SVG under a CSP that forbids script.
  for (const [file, type] of [
    ["graph.svg", "image/svg+xml"],
    ["api_operations.csv", "text/csv; charset=utf-8"],
    ["api_parameters.csv", "text/csv; charset=utf-8"],
  ]) {
    const r = await request.get(`${BASE}/${file}`, { headers: auth() });
    const h = r.headers();
    expect(h["content-type"], file).toBe(type);
    expect(h["x-content-type-options"], file).toBe("nosniff");
    expect(h["content-disposition"], file).toMatch(/^attachment; filename="/);
    if (file === "graph.svg")
      expect(h["content-security-policy"]).toBe("default-src 'none'; style-src 'unsafe-inline'");
  }

  // Even opened as a document without the server's CSP, the saved drawing runs nothing and creates no element from data.
  const svgBytes = saved.find((s) => s.path === `${BASE}/graph.svg`)?.bytes ?? Buffer.from("");
  await page.route(`${HARNESS}/__rbe_a18_preview.svg`, (route) =>
    route.fulfill({ status: 200, contentType: "image/svg+xml", body: svgBytes }),
  );
  await page.goto("/__rbe_a18_preview.svg");
  const shown = await page.evaluate(() => ({
    flag: (window as unknown as { __artexXSS?: unknown }).__artexXSS,
    root: document.documentElement.localName,
    foreign: document.querySelectorAll("script, foreignObject, a, use, image, iframe, img").length,
    text: document.documentElement.textContent ?? "",
  }));
  expect(shown).toMatchObject({ root: "svg", foreign: 0 });
  expect(shown.flag).toBeUndefined();
  expect(shown.text).toContain("<script>window.__artexXSS=2");
  await page.unrouteAll({ behavior: "ignoreErrors" });
  quiet(w);
});

// ---- A19 ----

const EXPORT = /^(Canonical JSON|OpenAPI 3\.1|Graph JSON|Graph SVG|Operations CSV|Parameters CSV) of /;

// DOWNLOAD_WAIT bounds the wait for the download of one click: a lost download fails here, naming the button, instead of
// at the end of the test's whole budget.
const DOWNLOAD_WAIT = 30_000;

// clickExports clicks every enabled export button of the locator and waits for each download; returns how many.
async function clickExports(page: Page, buttons: Locator): Promise<number> {
  let n = 0;
  const count = await buttons.count();
  for (let i = 0; i < count; i++) {
    const b = buttons.nth(i);
    if (!(await b.isEnabled())) continue;
    const label = (await b.getAttribute("aria-label")) ?? (await b.textContent()) ?? `#${i}`;
    await paceDownload(page);
    const [dl] = await Promise.all([page.waitForEvent("download", { timeout: DOWNLOAD_WAIT }), b.click()]).catch(
      (e: unknown) => {
        throw new Error(`no download within ${DOWNLOAD_WAIT} ms of clicking export button "${label}": ${e}`);
      },
    );
    expect(dl.suggestedFilename()).not.toBe("");
    n++;
  }
  return n;
}

// clickReads clicks every omission-manifest read button of the locator and waits until it was read.
async function clickReads(buttons: Locator) {
  const count = await buttons.count();
  for (let i = 0; i < count; i++) await buttons.nth(i).click();
}

test("A19 opening, reading and exporting every ASM API inventory view sends no request to a target", async ({
  page,
  request,
}) => {
  test.setTimeout(600_000); // every view and every download of the schedule, one by one
  // The target server logged the fixture's probe and nothing else; the schedule's scope as stored.
  expect(targetLog()).toEqual([H.target.probe]);
  for (const o of Object.values(H.origins)) expect(o.url.startsWith(H.target.url)).toBe(true);
  const schedBefore = (await apiGet(request, `/api/asm/schedules/${E}`)).toString();

  const w = watch(page);
  const downloads: string[] = [];
  page.on("download", (d) => downloads.push(d.suggestedFilename()));

  // The ASM page with the schedule selected, then its API inventory.
  await openAs(page, `/system/asm/?schedule=${E}`);
  await expect(page.getByRole("button", { name: /^Show runs of rbe-e / })).toHaveAttribute("aria-current", "true");
  await page.goto(APIS);
  await expect
    .poll(async () => page.getByRole("heading", { level: 1 }).textContent())
    .toBe(`API inventory of ${H.name}`);

  // The whole schedule: every export (OpenAPI needs an origin here, so it is disabled and says why).
  const whole = page.getByRole("region", { name: "Exports of the whole schedule" });
  await expect(whole.getByRole("button", { name: "OpenAPI 3.1 of the whole schedule" })).toBeDisabled();
  let exported = await clickExports(page, whole.getByRole("button", { name: EXPORT }));
  expect(exported).toBe(5);
  // The Origins table: the OpenAPI document of each origin, and its omission manifest.
  const originButtons = page.getByRole("button", { name: /^OpenAPI 3\.1 of origin / });
  await expect(originButtons).toHaveCount(Object.keys(H.origins).length);
  exported += await clickExports(page, originButtons);
  await clickReads(page.getByRole("button", { name: /^Omission manifest of the OpenAPI 3\.1 of origin / }));
  await expect(page.getByTestId("openapi-omissions").filter({ hasText: "Read for" })).toHaveCount(
    Object.keys(H.origins).length,
  );

  // Each origin branch of each service in the tree (focus, not click: a click would fold it): the service's exports once,
  // the OpenAPI document of the origin and its omission manifest.
  await expandAll(page);
  const focused = page.getByRole("region", { name: "Exports of the focused tree node" });
  const branches = new Set(H.ops.map((o) => `${o.service} ${o.origin}`));
  const originItems = tree(page).getByRole("treeitem", { name: /^origin / });
  await expect(originItems).toHaveCount(branches.size);
  const seen = new Set<string>();
  for (let i = 0; i < branches.size; i++) {
    await originItems.nth(i).focus();
    const originButton = focused.getByRole("button", { name: /^OpenAPI 3\.1 of service .* at origin / });
    await expect(originButton).toHaveCount(1);
    const svc = /^OpenAPI 3\.1 of service (.*) at origin /.exec(
      (await originButton.getAttribute("aria-label")) ?? "",
    )?.[1];
    if (!svc || !H.services.includes(svc)) throw new Error(`origin branch ${i} names no fixture service: ${svc}`);
    if (!seen.has(svc)) {
      seen.add(svc);
      const own = new RegExp(
        `^(Canonical JSON|OpenAPI 3\\.1|Graph JSON|Graph SVG|Operations CSV|Parameters CSV) of service ${re(svc)}$`,
      );
      await expect(focused.getByRole("button", { name: `OpenAPI 3.1 of service ${svc}`, exact: true })).toBeDisabled();
      expect(await clickExports(page, focused.getByRole("button", { name: own }))).toBe(5);
      exported += 5;
    }
    expect(await clickExports(page, originButton)).toBe(1);
    exported += 1;
    await clickReads(focused.getByRole("button", { name: /^Omission manifest of the OpenAPI 3\.1 of service / }));
    await expect(focused.getByTestId("openapi-omissions")).toContainText("Read for");
  }
  expect([...seen].sort()).toEqual([...H.services].sort());

  // Each operation: its detail, schema, claim changes, the evidence of every parameter, every export and its manifest.
  for (const op of H.ops) {
    const detail = await selectOp(page, op);
    const ex = detail.getByRole("region", { name: "Exports of this operation" });
    expect(await clickExports(page, ex.getByRole("button", { name: EXPORT }))).toBe(6);
    exported += 6;
    await clickReads(ex.getByRole("button", { name: /^Omission manifest of the OpenAPI 3\.1 of this operation/ }));
    const ev = detail.getByRole("button", { name: /^Load evidence of / });
    const n = await ev.count();
    for (let i = 0; i < n; i++) await ev.first().click(); // a loaded one is renamed "Hide evidence of …"
    await expect(detail.getByRole("region", { name: /^Evidence of / })).toHaveCount(n);
  }

  // The sources and their revisions.
  const sources = page.getByRole("list", { name: "API sources" });
  await sources.getByRole("button", { name: /spec-rbe-e/ }).click();
  const closed = sources.locator('button[aria-expanded="false"]');
  for (let i = 0; i < 20 && (await closed.count()) > 0; i++) await closed.first().click();

  // The run pages: every file viewed and downloaded, the ZIP and the composed baseline.
  for (const run of [H.runs.baseline, H.runs.partial]) {
    await page.goto(`/system/asm/run/?id=${run}`);
    await expect(page.getByRole("heading", { name: `ASM run #${run}` })).toBeVisible();
    const views = page.getByRole("button", { name: "View", exact: true });
    await expect(views.first()).toBeVisible();
    for (let i = 0; i < (await views.count()); i++) await views.nth(i).click();
    exported += await clickExports(page, page.getByRole("button", { name: "Download all (ZIP)" }));
    const files = page.getByRole("row").filter({ has: page.getByRole("button", { name: "View", exact: true }) });
    exported += await clickExports(page, files.getByRole("button", { name: "Download", exact: true }));
    if (run === H.runs.partial)
      exported += await clickExports(
        page,
        page
          .getByRole("row")
          .filter({ has: page.getByRole("cell", { name: "baseline.json", exact: true }) })
          .getByRole("button", { name: "Download" }),
      );
  }
  // The change explorer.
  await page.goto(`/system/asm/changes/?schedule=${E}`);
  await expect(page.getByRole("link", { name: `run #${H.runs.partial}`, exact: true }).first()).toBeVisible();

  // Every click saved its file; the page talked only to the harness, the targets heard nothing, the scope is unchanged.
  expect(downloads).toHaveLength(exported);
  expect(w.offOrigin).toEqual([]);
  expect(w.api.length).toBeGreaterThan(50);
  await page.evaluate(() => new Promise((r) => setTimeout(r, 500)));
  expect(targetLog()).toEqual([H.target.probe]);
  expect((await apiGet(request, `/api/asm/schedules/${E}`)).toString()).toBe(schedBefore);
  test.info().annotations.push({
    type: "A19 traffic",
    description: `${w.api.length} API requests to the harness, ${exported} downloads, 0 target requests`,
  });
});
