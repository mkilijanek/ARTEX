// Tests of the ASM API inventory view model (issue #282 slice "Inventory -> APIs"). The fixtures are shaped like the JSON
// of server/asm_api_inventory.go (apiInvPage) and the db row structs of db/asm_api_inventory.go, field by field.
import {
  API_INV_MAX_LOADED,
  apiInvPaths,
  appendList,
  bodyPathText,
  buildServiceTree,
  changesView,
  coverageView,
  firstList,
  groupParameters,
  inventoryError,
  loadedOf,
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
