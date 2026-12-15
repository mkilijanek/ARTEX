// Tests of the ASM API inventory view model (issue #282 slice "Inventory -> APIs"). The fixtures are shaped like the JSON
// of server/asm_api_inventory.go (apiInvPage) and the db row structs of db/asm_api_inventory.go, field by field.
import {
  API_INV_EXPORT_FORMATS,
  API_INV_MAX_LOADED,
  apiInvExportTarget,
  apiInvPaths,
  appendList,
  bodyPathText,
  branchOpenAPIOrigin,
  buildServiceTree,
  changesView,
  coverageView,
  downloadBlob,
  exportError,
  firstList,
  graphJSONTruncated,
  groupParameters,
  inventoryError,
  loadedOf,
  operationKey,
  operationOpenAPIOrigin,
  originKey,
  originLabel,
  parameterLabel,
  parseChange,
  parseObservation,
  parseOperation,
  parseOrigin,
  parsePage,
  parseParameter,
  parseRevision,
  parseService,
  provenance,
  revisionCoverage,
  scheduleIdParam,
  parseSource,
  sourceKindLabel,
  serviceKey,
  treeFocusKey,
  treeKeyAction,
  treeParents,
  visibleTreeRows,
} from "./asm-api-inventory.ts";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const OP1 = "a".repeat(64);
const OP2 = "b".repeat(64);
const OP3 = "c".repeat(64);
const ORIGIN = "d".repeat(64);

const partialCoverage = {
  status: "partial",
  sources_by_latest_coverage: { complete: 1, partial: 1 },
  operations: 3,
  parameters: 4,
};

function envelope(items, extra = {}) {
  return { items, limit: 100, truncated: false, partial: true, coverage: partialCoverage, ...extra };
}

const originsPage = envelope([
  {
    id: ORIGIN,
    scheme: "https",
    host: "api.asm-api.example",
    port: 8443,
    base_path: "/v1",
    first_seen_at: "2026-12-01T10:00:00Z",
    last_seen_at: "2026-12-02T10:00:00Z",
  },
]);

const servicesPage = envelope([
  { id: "svc-a", operations: 2 },
  { id: "svc-b", operations: 1 },
]);

const operationsPage = envelope(
  [
    {
      id: OP1,
      service_id: "svc-a",
      origin_id: ORIGIN,
      method: "GET",
      kind: "declared_template",
      safe_path: "/v1/items/{id}",
      documented_first_at: "2026-12-01T10:00:00Z",
      documented_last_at: "2026-12-01T10:00:00Z",
    },
    {
      id: OP2,
      service_id: "svc-a",
      origin_id: ORIGIN,
      method: "POST",
      kind: "observed_safe_path",
      safe_path: "/v1/items",
      documented_first_at: "2026-12-01T10:00:00Z",
      documented_last_at: "2026-12-01T10:00:00Z",
      observed_first_at: "2026-12-02T10:00:00Z",
      observed_last_at: "2026-12-02T10:00:00Z",
    },
  ],
  { truncated: true, next_cursor: "djEfb3BlcmF0aW9ucx8xHx9i" },
);

const parametersPage = envelope([
  {
    id: "1".repeat(64),
    operation_id: OP1,
    direction: "request",
    location: "query",
    name: "id",
    body_path: [],
    observed_first_at: "2026-12-02T10:00:00Z",
    observed_last_at: "2026-12-02T10:00:00Z",
  },
  {
    id: "2".repeat(64),
    operation_id: OP1,
    direction: "response",
    response_selector: "200",
    location: "body",
    media_type: "application/json",
    body_path: [
      { Kind: "property", Name: "items" },
      { Kind: "array_item", Name: "" },
      { Kind: "property", Name: "id" },
    ],
    documented_first_at: "2026-12-01T10:00:00Z",
    documented_last_at: "2026-12-01T10:00:00Z",
  },
  {
    id: "3".repeat(64),
    operation_id: OP1,
    direction: "response",
    response_selector: "200",
    location: "body",
    media_type: "application/json",
    body_path: [],
    documented_first_at: "2026-12-01T10:00:00Z",
    documented_last_at: "2026-12-01T10:00:00Z",
  },
  {
    id: "4".repeat(64),
    operation_id: OP1,
    direction: "request",
    location: "header",
    name: "x-trace",
    body_path: [],
  },
]);

test("parsePage reads the server envelope and its rows", () => {
  const ops = parsePage(operationsPage, parseOperation);
  assert.ok(ops);
  assert.equal(ops.items.length, 2);
  assert.equal(ops.truncated, true);
  assert.equal(ops.next_cursor, "djEfb3BlcmF0aW9ucx8xHx9i");
  assert.equal(ops.coverage.operations, 3);
  assert.equal(ops.items[0].origin_id, ORIGIN);
  assert.equal(ops.items[0].observed_first_at, undefined);

  const detail = parsePage(
    envelope(
      [
        {
          source_id: "spec-1",
          revision_id: "rev-1",
          fact_kind: "documented",
          evidence_ref: "ev-op-1",
          observed_at: "2026-12-01T10:00:00Z",
        },
      ],
      {
        operation: operationsPage.items[0],
      },
    ),
    parseObservation,
  );
  assert.equal(detail.operation.safe_path, "/v1/items/{id}");
  assert.equal(detail.items[0].evidence_ref, "ev-op-1");
});

test("a body that is not an inventory page is unavailable, not an empty inventory", () => {
  assert.equal(parsePage({}, parseOperation), null); // the demo mode's answer for an unknown route
  assert.equal(parsePage(null, parseOperation), null);
  assert.equal(parsePage([], parseOperation), null);
  assert.equal(parsePage({ items: [], truncated: false, partial: true }, parseOperation), null); // no coverage
});

test("the service tree groups loaded operations by service and origin with the server counts", () => {
  const origins = parsePage(originsPage, parseOrigin).items;
  const services = parsePage(servicesPage, parseService).items;
  const ops = parsePage(operationsPage, parseOperation).items;
  ops.push(
    parseOperation({ id: OP3, service_id: "svc-c", method: "GET", kind: "observed_safe_path", safe_path: "/x" }),
  );
  const tree = buildServiceTree(services, ops, origins);
  assert.deepEqual(
    tree.map((s) => [s.id, s.total, s.loaded]),
    [
      ["svc-a", 2, 2],
      ["svc-b", 1, 0],
      ["svc-c", null, 1],
    ],
  );
  assert.equal(tree[0].origins[0].label, "https://api.asm-api.example:8443/v1");
  assert.deepEqual(
    tree[0].origins[0].operations.map((o) => `${o.method} ${o.safe_path}`),
    ["POST /v1/items", "GET /v1/items/{id}"],
  );
  assert.equal(tree[2].origins[0].label, "origin unknown");
  assert.equal(loadedOf(0, 1, true), "0 of 1 loaded");
  assert.equal(loadedOf(2, 2, false), "all 2 loaded");
  assert.equal(loadedOf(2, 2, true), "2 of 2 loaded"); // more pages: never "all"
  assert.equal(loadedOf(1, null, false), "1 loaded, total unknown");
});

test("parameters are grouped by direction, response status, location and media type", () => {
  const groups = groupParameters(parsePage(parametersPage, parseParameter).items);
  assert.deepEqual(
    groups.map((g) => g.title),
    ["request / query", "request / header", "response / status 200 / body / application/json"],
  );
  assert.deepEqual(groups[2].params.map(parameterLabel), ["(body root)", "items[].id"]);
  const unknownSel = groupParameters([
    parseParameter({
      id: "5".repeat(64),
      operation_id: OP1,
      direction: "response",
      location: "header",
      name: "x",
      body_path: [],
    }),
  ]);
  assert.equal(unknownSel[0].title, "response / status unknown / header");
});

test("provenance: declared, observed, both or unknown, never guessed", () => {
  const items = parsePage(parametersPage, parseParameter).items;
  assert.equal(provenance(items[0]), "observed");
  assert.equal(provenance(items[1]), "declared");
  assert.equal(provenance(items[3]), "unknown");
  assert.equal(provenance(parseOperation(operationsPage.items[1])), "declared_and_observed");
});

test("partial and unknown coverage are shown as such, and complete only as reported by the sources", () => {
  const partial = coverageView(partialCoverage, true);
  assert.equal(partial.label, "Partial");
  assert.equal(partial.tone, "warn");
  const unknown = coverageView(
    { status: "unknown", sources_by_latest_coverage: {}, operations: 0, parameters: 0 },
    true,
  );
  assert.equal(unknown.label, "Coverage unknown");
  const reported = coverageView(
    { status: "latest_revisions_complete", sources_by_latest_coverage: { complete: 2 }, operations: 1, parameters: 1 },
    false,
  );
  assert.notEqual(reported.label, "Complete");
  assert.match(reported.label, /report/i);
  assert.match(reported.detail, /not a guarantee/);
  assert.notEqual(reported.tone, "ok");
  assert.equal(coverageView(null, undefined).label, "Coverage unavailable");
  assert.equal(revisionCoverage("failed").tone, "bad");
  assert.notEqual(revisionCoverage("not_tested").tone, "ok");
  assert.equal(revisionCoverage("complete").label, "complete (reported)");
  assert.equal(revisionCoverage(undefined).label, "unknown");
});

test("empty inventory: no tree and unknown coverage, not a clean result", () => {
  const empty = {
    items: [],
    limit: 100,
    truncated: false,
    partial: true,
    coverage: { status: "unknown", sources_by_latest_coverage: {}, operations: 0, parameters: 0 },
  };
  const page = parsePage(empty, parseOperation);
  assert.ok(page);
  assert.deepEqual(buildServiceTree([], page.items, []), []);
  assert.equal(coverageView(page.coverage, page.partial).label, "Coverage unknown");
  const list = firstList(page);
  assert.equal(list.cursor, null);
  assert.equal(list.capped, false);
});

test("revision changes: pruned, replayed or incomparable revisions are not 'no change'", () => {
  const rev = parseRevision({
    source_id: "spec-1",
    revision_id: "rev-2",
    seq: 2,
    source_kind: "specification",
    fact_kind: "documented",
    scope_revision: "scope1",
    parser_revision: "parser1",
    policy_revision: "policy1",
    coverage: "complete",
    operations: 2,
    parameters: 4,
    comparison: "compared",
    baseline_revision_id: "rev-1",
    observed_at: "2026-12-02T10:00:00Z",
    details_pruned: false,
  });
  assert.equal(changesView("recorded", rev, 0, false).known, true);
  assert.equal(changesView("recorded", rev, 2, true).label, "2+ changes recorded");
  assert.equal(changesView("unknown_details_pruned", { ...rev, details_pruned: true }, 0, false).known, false);
  assert.equal(changesView("recorded", { ...rev, comparison: "replay" }, 0, false).known, false);
  assert.equal(changesView("recorded", { ...rev, comparison: "incomparable" }, 0, false).known, false);
  assert.equal(changesView(undefined, null, 0, false).known, false);
  // changes_status of #423: no_baseline, incomparable, and any status the view does not know.
  const first = changesView(
    "no_baseline",
    { ...rev, comparison: "initial", baseline_revision_id: undefined },
    0,
    false,
  );
  assert.deepEqual(first, {
    label: "First observation \u2014 no earlier run to compare with",
    tone: "info",
    known: false,
  });
  assert.doesNotMatch(first.label, /no change|unavailable|error/i);
  assert.deepEqual(changesView("incomparable", { ...rev, comparison: "incomparable" }, 0, false), {
    label: "Not comparable with the earlier revision",
    tone: "muted",
    known: false,
  });
  assert.deepEqual(changesView("recorded", rev, 0, false), {
    label: "No change recorded against the previous revision",
    tone: "info",
    known: true,
  });
  assert.deepEqual(changesView("something_new", rev, 0, false), {
    label: "Changes unavailable",
    tone: "muted",
    known: false,
  });
  assert.deepEqual(parseChange({ kind: "added_to_source", entity: "parameter", id: OP2, parent_id: OP1 }), {
    kind: "added_to_source",
    entity: "parameter",
    id: OP2,
    parent_id: OP1,
  });
});

test("403, 404 and a refused cursor are told apart; 404 does not say which schedule owns the id", () => {
  const err = (status, message) => Object.assign(new Error(message), { status });
  assert.equal(inventoryError(err(403, "admin only")).kind, "forbidden");
  const nf = inventoryError(err(404, "not found"));
  assert.equal(nf.kind, "not_found");
  assert.match(nf.message, /does not belong to this schedule/);
  assert.equal(inventoryError(err(400, "invalid cursor")).kind, "invalid_cursor");
  assert.equal(inventoryError(err(400, "limit must be an integer")).kind, "other");
  assert.equal(inventoryError(err(500, "the API inventory cannot be read")).kind, "other");
});

test("pagination follows the opaque cursor, drops duplicates and stays bounded", () => {
  const first = parsePage(operationsPage, parseOperation);
  let list = firstList(first);
  assert.equal(list.cursor, "djEfb3BlcmF0aW9ucx8xHx9i");
  const second = parsePage(
    envelope([
      operationsPage.items[1],
      { id: OP3, service_id: "svc-b", method: "GET", kind: "declared_template", safe_path: "/z" },
    ]),
    parseOperation,
  );
  list = appendList(list, second);
  assert.deepEqual(
    list.items.map((o) => o.id),
    [OP1, OP2, OP3],
  );
  assert.equal(list.cursor, null);

  const big = (n, off) =>
    envelope(
      Array.from({ length: n }, (_, i) => ({
        id: String(off + i).padStart(64, "0"),
        service_id: "s",
        method: "GET",
        kind: "k",
        safe_path: "/",
      })),
      { truncated: true, next_cursor: "next" },
    );
  let capped = firstList(parsePage(big(200, 0), parseOperation));
  for (let i = 1; i < 12; i++) capped = appendList(capped, parsePage(big(200, i * 200), parseOperation));
  assert.equal(capped.items.length, API_INV_MAX_LOADED);
  assert.equal(capped.capped, true);
  assert.equal(capped.cursor, null);

  assert.equal(apiInvPaths.list(7, "operations"), "/asm/schedules/7/api-inventory/operations");
  assert.equal(
    apiInvPaths.list(7, "operations", "a+b/c="),
    "/asm/schedules/7/api-inventory/operations?cursor=a%2Bb%2Fc%3D",
  );
  assert.equal(
    apiInvPaths.parameters(7, OP1, "x"),
    `/asm/schedules/7/api-inventory/operations/${OP1}/parameters?cursor=x`,
  );
  assert.equal(
    apiInvPaths.changes(7, "src/../x", "rev?1"),
    "/asm/schedules/7/api-inventory/sources/src%2F..%2Fx/revisions/rev%3F1/changes",
  );
  assert.equal(apiInvPaths.graph(7, { operation: OP1 }), `/asm/schedules/7/api-inventory/graph.json?operation=${OP1}`);
  assert.equal(scheduleIdParam("12"), 12);
  assert.equal(scheduleIdParam("12abc"), 0);
  assert.equal(scheduleIdParam("0"), 0);
  assert.equal(scheduleIdParam(null), 0);
});

test("hostile strings in paths and names stay plain text", () => {
  const evil = "<img src=x onerror=alert(1)>\"'&";
  const op = parseOperation({
    id: OP1,
    service_id: evil,
    method: "GET",
    kind: "observed_safe_path",
    safe_path: `/a/${evil}`,
  });
  const origin = parseOrigin({
    id: ORIGIN,
    scheme: "javascript",
    host: evil,
    port: 0,
    base_path: "/<script>",
    first_seen_at: "",
    last_seen_at: "",
  });
  const tree = buildServiceTree([], [{ ...op, origin_id: ORIGIN }], [origin]);
  assert.equal(tree[0].id, evil);
  assert.equal(tree[0].origins[0].label, `javascript://${evil}/<script>`);
  assert.equal(tree[0].origins[0].operations[0].safe_path, `/a/${evil}`);
  assert.equal(originLabel(origin), `javascript://${evil}/<script>`);
  const p = parseParameter({
    id: "9".repeat(64),
    operation_id: OP1,
    direction: "request",
    location: "query",
    name: evil,
    body_path: [],
  });
  assert.equal(parameterLabel(p), evil);
  assert.equal(bodyPathText([{ Kind: "property", Name: "<b>x</b>" }]), "<b>x</b>");
  assert.equal(bodyPathText("not json"), "(body path unreadable)");
  assert.equal(bodyPathText([{ Kind: "other" }]), "(body path unreadable)");
  assert.equal(bodyPathText(undefined), "(body path unavailable)");

  // The page renders these values as React text: no raw HTML sink and no link built from a stored value.
  const here = dirname(fileURLToPath(import.meta.url));
  const page = readFileSync(join(here, "..", "app", "(main)", "system", "asm", "apis", "page.tsx"), "utf8");
  assert.doesNotMatch(page, /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML/);
  const hrefs = [...page.matchAll(/href=\{?([^\s>]+)/g)].map((m) => m[1]);
  assert.deepEqual(hrefs, ['"/system/asm"']);
  // Read-only: the page calls no target and offers no request builder.
  assert.doesNotMatch(page, /\bfetch\(|XMLHttpRequest|WebSocket|EventSource/);
});

// ---- exports (server/asm_api_inventory_export.go, issue #282 follow-up) ----

const BASE7 = "/asm/schedules/7/api-inventory";

test("export paths: every format for the schedule, a service and an operation, ids validated", () => {
  const sels = [
    [{ kind: "schedule" }, "", "api_inventory_schedule_7"],
    [{ kind: "service", id: "svc_1-a" }, "service=svc_1-a", "api_inventory_schedule_7_service_svc_1-a"],
    [{ kind: "operation", id: OP1 }, `operation=${OP1}`, `api_inventory_schedule_7_operation_${OP1.slice(0, 16)}`],
  ];
  const files = {
    "api_inventory.json": "canonical.json",
    "graph.json": "graph.json",
    "graph.svg": "graph.svg",
    "api_operations.csv": "operations.csv",
    "api_parameters.csv": "parameters.csv",
  };
  for (const [sel, q, name] of sels) {
    for (const f of Object.keys(files)) {
      assert.deepEqual(apiInvExportTarget(7, f, sel), {
        path: `${BASE7}/${f}${q ? `?${q}` : ""}`,
        filename: `${name}_${files[f]}`,
      });
      // Only OpenAPI takes an origin.
      assert.equal(apiInvExportTarget(7, f, sel, ORIGIN), null);
    }
    // OpenAPI always names its origin explicitly; without a valid one there is no URL, whatever the selection.
    assert.equal(apiInvExportTarget(7, "openapi.json", sel), null);
    assert.equal(apiInvExportTarget(7, "openapi.json", sel, ""), null);
    assert.equal(apiInvExportTarget(7, "openapi.json", sel, "D".repeat(64)), null);
    assert.deepEqual(apiInvExportTarget(7, "openapi.json", sel, ORIGIN), {
      path: `${BASE7}/openapi.json?${q ? `${q}&` : ""}origin=${ORIGIN}`,
      filename: `${name}_origin_${ORIGIN.slice(0, 16)}_openapi.json`,
    });
  }
  assert.deepEqual(
    [...API_INV_EXPORT_FORMATS],
    ["api_inventory.json", "openapi.json", "graph.json", "graph.svg", "api_operations.csv", "api_parameters.csv"],
  );
  assert.equal(apiInvExportTarget(7, "graph.csv", { kind: "schedule" }), null);
  assert.equal(apiInvExportTarget(7, "api_operations.CSV", { kind: "schedule" }), null);
  assert.equal(apiInvExportTarget(7, "graph.html", { kind: "schedule" }), null);
  assert.equal(apiInvExportTarget(7, "graph.json", { kind: "both", id: OP1 }), null);
  assert.equal(apiInvExportTarget(7, "graph.json", null), null);
  // The graph path of the read contract goes through the same validation.
  assert.equal(apiInvPaths.graph(7, { service: "s1" }), `${BASE7}/graph.json?service=s1`);
  assert.equal(apiInvPaths.graph(7, {}), `${BASE7}/graph.json`);
  assert.throws(() => apiInvPaths.graph(7, { operation: "../x" }));
});

test("export paths: hostile schedule, operation, service and origin ids are rejected, never encoded into a URL", () => {
  for (const schedule of [0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2 ** 53, "7", null, undefined]) {
    assert.equal(apiInvExportTarget(schedule, "graph.svg", { kind: "schedule" }), null, String(schedule));
  }
  const badDigests = [
    "../x",
    `${"a".repeat(63)}/`,
    "a?b=c",
    "%2F",
    "A".repeat(64),
    "a".repeat(63),
    "a".repeat(65),
    `${"a".repeat(63)}g`,
    `${"a".repeat(64)}\n`,
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
    "",
    42,
    null,
  ];
  for (const id of badDigests) {
    assert.equal(apiInvExportTarget(7, "api_inventory.json", { kind: "operation", id }), null, String(id));
    assert.equal(apiInvExportTarget(7, "api_operations.csv", { kind: "operation", id }), null, String(id));
    assert.equal(apiInvExportTarget(7, "api_parameters.csv", { kind: "operation", id }), null, String(id));
    assert.equal(apiInvExportTarget(7, "openapi.json", { kind: "schedule" }, id), null, String(id));
    assert.equal(operationOpenAPIOrigin({ origin_id: id }).origin, null, String(id));
    assert.equal(branchOpenAPIOrigin(id).origin, null, String(id));
  }
  const badServices = ["a b", "a/b", "../x", "a?b", "a&operation=x", "s\u00e9", "\u0000", "", "x".repeat(129), 3, null];
  for (const id of badServices) {
    assert.equal(apiInvExportTarget(7, "graph.json", { kind: "service", id }), null, String(id));
    assert.equal(apiInvExportTarget(7, "api_parameters.csv", { kind: "service", id }), null, String(id));
  }
  assert.notEqual(apiInvExportTarget(7, "graph.json", { kind: "service", id: "x".repeat(128) }), null);
});

test("OpenAPI origin: the operation's stored origin or an explicit origin branch, never a guess", () => {
  assert.deepEqual(operationOpenAPIOrigin({ id: OP1, origin_id: ORIGIN }), { origin: ORIGIN, reason: null });
  const none = operationOpenAPIOrigin({ id: OP1 });
  assert.equal(none.origin, null);
  assert.match(none.reason, /no stored origin/);
  assert.equal(operationOpenAPIOrigin(null).origin, null);
  assert.deepEqual(branchOpenAPIOrigin(ORIGIN), { origin: ORIGIN, reason: null });
  assert.equal(branchOpenAPIOrigin(null).origin, null);
  assert.match(branchOpenAPIOrigin(null).reason, /no stored origin/);
});

test("export errors: 403, 404, 413 and 503 are explicit; 413 says too large and that nothing was saved", () => {
  const err = (status, message = "server text") => Object.assign(new Error(message), { status });
  assert.equal(exportError(err(403)).title, "Administrator only");
  assert.equal(exportError(err(404)).title, "Not found");
  const big = exportError(err(413, "the selection exceeds the bounds of this export"));
  assert.equal(big.title, "Too large for one export");
  assert.match(big.message, /nothing was downloaded/);
  assert.match(big.message, /never cut/);
  const slow = exportError(err(503));
  assert.equal(slow.title, "Export timed out");
  assert.match(slow.message, /nothing was downloaded/);
  const multi = exportError(err(400, "the selection spans several origins: select one with ?origin=<id>"));
  assert.equal(multi.title, "Export refused");
  assert.match(multi.message, /several origins/);
  assert.equal(exportError(err(500, "boom")).message, "boom");
  assert.equal(exportError(new Error("network")).title, "Export failed");
});

test("graph JSON truncation is read from the export, and every export is saved as opaque bytes", async () => {
  assert.equal(graphJSONTruncated(JSON.stringify({ truncated: true, graph: {} })), true);
  assert.equal(graphJSONTruncated(JSON.stringify({ truncated: false })), false);
  assert.equal(graphJSONTruncated("{"), null);
  assert.equal(graphJSONTruncated("[]"), null);
  const svg = new Blob(['<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'], {
    type: "image/svg+xml",
  });
  const saved = downloadBlob(svg);
  assert.equal(saved.type, "application/octet-stream");
  assert.equal(await saved.text(), await svg.text());
});

test("the page saves exports as files: no inline SVG, no frame or image of an export, no fetch of its own", () => {
  const here = dirname(fileURLToPath(import.meta.url));
  const page = readFileSync(join(here, "..", "app", "(main)", "system", "asm", "apis", "page.tsx"), "utf8");
  assert.doesNotMatch(page, /<(svg|img|object|embed|iframe)\b|window\.open|srcDoc|\bsrc=|image\/svg/i);
  assert.doesNotMatch(page, /dangerouslySetInnerHTML|innerHTML|outerHTML|insertAdjacentHTML|createContextualFragment/);
  assert.doesNotMatch(page, /\bfetch\(/);
  assert.match(page, /save\(downloadBlob\(blob\), filename\)/);
});

test("source kinds: a discovered document is documented (discovered), never imported", () => {
  const src = parseSource({
    id: "disc-o-p",
    kind: "specification",
    provenance_kind: "documented-discovered",
    revisions: 1,
  });
  assert.equal(src.provenance_kind, "documented-discovered");
  assert.equal(sourceKindLabel(src.provenance_kind), "documented (discovered)");
  assert.equal(
    sourceKindLabel(
      parseSource({ id: "import-o", kind: "specification", provenance_kind: "documented-imported" }).provenance_kind,
    ),
    "documented (imported)",
  );
  const obs = parseObservation({
    source_id: "scan-o",
    revision_id: "r",
    fact_kind: "observed",
    provenance_kind: "observed",
    observed_at: "2026-12-01T10:00:00Z",
  });
  assert.equal(sourceKindLabel(obs.provenance_kind), "observed");
  const rev = parseRevision({ source_id: "disc-o-p", revision_id: "r", provenance_kind: "documented-discovered" });
  assert.equal(rev.provenance_kind, "documented-discovered");
  // A missing or unrecognised kind is unknown: never documented and never imported by default.
  assert.equal(sourceKindLabel(parseSource({ id: "spec-1", kind: "specification" }).provenance_kind), "kind unknown");
  assert.equal(sourceKindLabel("documented"), "kind unknown");
  assert.equal(sourceKindLabel("toString"), "kind unknown");
});

// The keyboard tree (#282: a keyboard-accessible alternative to the graph): the WAI-ARIA tree view pattern over the
// service -> origin -> operation tree, with one tab stop and the arrow keys.
function keyboardTree() {
  const origins = parsePage(originsPage, parseOrigin).items;
  const services = parsePage(servicesPage, parseService).items;
  const ops = parsePage(operationsPage, parseOperation).items;
  ops.push(
    parseOperation({ id: OP3, service_id: "svc-c", method: "GET", kind: "observed_safe_path", safe_path: "/x" }),
  );
  return buildServiceTree(services, ops, origins);
}

test("visibleTreeRows lists only the reachable nodes, with level, set size and position", () => {
  const tree = keyboardTree();
  const closed = visibleTreeRows(tree, new Set());
  assert.deepEqual(
    closed.map((r) => [r.key, r.level, r.posinset, r.setsize, r.expanded]),
    [
      ["s:svc-a", 1, 1, 3, false],
      ["s:svc-b", 1, 2, 3, false],
      ["s:svc-c", 1, 3, 3, false],
    ],
  );
  const sa = serviceKey("svc-a");
  const oa = originKey("svc-a", ORIGIN);
  const open = visibleTreeRows(tree, new Set([sa, oa]));
  assert.deepEqual(
    open.map((r) => [r.key, r.level, r.parent, r.posinset, r.setsize, r.expandable]),
    [
      [sa, 1, null, 1, 3, true],
      [oa, 2, sa, 1, 1, true],
      [operationKey(OP2), 3, oa, 1, 2, false],
      [operationKey(OP1), 3, oa, 2, 2, false],
      ["s:svc-b", 1, null, 2, 3, true],
      ["s:svc-c", 1, null, 3, 3, true],
    ],
  );
  // An origin's operations are hidden while the origin is closed, even when the service is open.
  assert.equal(visibleTreeRows(tree, new Set([sa])).length, 4);
  // An operation without a stored origin sits under the "origin unknown" branch, keyed with an empty origin.
  const sc = visibleTreeRows(tree, new Set(["s:svc-c", originKey("svc-c", null)]));
  assert.deepEqual(
    sc.slice(-2).map((r) => [r.key, r.originId]),
    [
      ["o:svc-c:", null],
      [operationKey(OP3), null],
    ],
  );
  assert.deepEqual(visibleTreeRows([], new Set()), []);
});

test("treeKeyAction follows the tree view pattern", () => {
  const tree = keyboardTree();
  const sa = serviceKey("svc-a");
  const oa = originKey("svc-a", ORIGIN);
  const rows = visibleTreeRows(tree, new Set([sa, oa]));
  const act = (focus, key) => treeKeyAction(rows, focus, key);
  assert.deepEqual(act(sa, "ArrowDown"), { kind: "focus", key: oa });
  assert.deepEqual(act(oa, "ArrowUp"), { kind: "focus", key: sa });
  assert.equal(act(sa, "ArrowUp"), null); // no wrap
  assert.equal(act("s:svc-c", "ArrowDown"), null);
  assert.deepEqual(act(operationKey(OP1), "Home"), { kind: "focus", key: sa });
  assert.deepEqual(act(sa, "End"), { kind: "focus", key: "s:svc-c" });
  // Right: open branch -> its first child; closed branch -> expand; leaf -> nothing.
  assert.deepEqual(act(sa, "ArrowRight"), { kind: "focus", key: oa });
  assert.deepEqual(act("s:svc-b", "ArrowRight"), { kind: "expand", key: "s:svc-b" });
  assert.equal(act(operationKey(OP1), "ArrowRight"), null);
  // A branch that is open but has no loaded child does not move.
  const emptyOpen = visibleTreeRows(tree, new Set(["s:svc-b"]));
  assert.equal(treeKeyAction(emptyOpen, "s:svc-b", "ArrowRight"), null);
  // Left: open branch -> collapse; child -> its parent; root closed -> nothing.
  assert.deepEqual(act(oa, "ArrowLeft"), { kind: "collapse", key: oa });
  assert.deepEqual(act(operationKey(OP2), "ArrowLeft"), { kind: "focus", key: oa });
  assert.equal(act("s:svc-b", "ArrowLeft"), null);
  // Enter and Space toggle a branch and select an operation.
  for (const k of ["Enter", " "]) {
    assert.deepEqual(act(sa, k), { kind: "collapse", key: sa });
    assert.deepEqual(act("s:svc-b", k), { kind: "expand", key: "s:svc-b" });
    assert.deepEqual(act(operationKey(OP1), k), { kind: "select", key: operationKey(OP1), opId: OP1 });
  }
  // Other keys (Tab leaves the tree) and an unknown focus are left to the browser.
  assert.equal(act(sa, "Tab"), null);
  assert.equal(act(sa, "a"), null);
  assert.equal(treeKeyAction(rows, "s:nope", "ArrowDown"), null);
});

test("treeFocusKey keeps one tab stop on a visible node", () => {
  const tree = keyboardTree();
  const parents = treeParents(tree);
  const sa = serviceKey("svc-a");
  const oa = originKey("svc-a", ORIGIN);
  const open = visibleTreeRows(tree, new Set([sa, oa]));
  assert.equal(treeFocusKey(open, parents, operationKey(OP1)), operationKey(OP1));
  // The origin was collapsed by the mouse: the focus goes to it, not to the top.
  assert.equal(treeFocusKey(visibleTreeRows(tree, new Set([sa])), parents, operationKey(OP1)), oa);
  // The service too: to the service.
  assert.equal(treeFocusKey(visibleTreeRows(tree, new Set()), parents, operationKey(OP1)), sa);
  // Nothing requested, or a node no longer loaded: the first node.
  assert.equal(treeFocusKey(open, parents, null), sa);
  assert.equal(treeFocusKey(open, parents, operationKey("f".repeat(64))), sa);
  assert.equal(treeFocusKey([], parents, sa), null);
});
