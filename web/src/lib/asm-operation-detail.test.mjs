// Tests of the operation detail view model of ASM Inventory -> APIs (#282 on the #486 read routes): the nesting of body
// fields by the contains edges across pages, the bounded expansion, the claim and status labels, and the paging of the
// claim changes. The last tests walk the synthetic mock answers (lib/mock/asm.ts) through the real parsers.
import {
  appendList,
  authenticationLabel,
  claimChangeKey,
  claimChangeKindLabel,
  claimChangesView,
  claimSetView,
  evidenceKey,
  fetchOperationClaimChanges,
  fetchOperationSchema,
  fetchParameterEvidence,
  firstList,
  groupParameters,
  mergeRelationships,
  nestFields,
  parameterLabel,
  requirednessLabel,
  SCHEMA_NEST_MAX_DEPTH,
  schemaRows,
  truncationNotice,
} from "./asm-api-inventory.ts";
import { MOCK_ASM_SCHEDULE_ID, mockASM } from "./mock/asm.ts";
import assert from "node:assert/strict";
import test from "node:test";

const contains = (from, to) => ({ from, to, kind: "contains" });

test("mergeRelationships keeps the contains edges of every page once, in arrival order", () => {
  const p1 = [contains("a", "b"), { from: "o", to: "a", kind: "has_parameter" }];
  const p2 = [contains("b", "c"), contains("a", "b")];
  const acc = mergeRelationships(mergeRelationships([], p1), p2);
  assert.deepEqual(acc, [contains("a", "b"), contains("b", "c")]);
  assert.deepEqual(mergeRelationships(acc, undefined), acc);
});

test("nestFields: children under a loaded parent, a field whose parent is on another page is a marked root", () => {
  // c's enclosing field x is not loaded (a later or earlier page not read): c is shown at the top, marked, never dropped.
  const n = nestFields(["a", "b", "c", "d"], [contains("a", "b"), contains("x", "c"), contains("b", "d")]);
  assert.deepEqual(n.roots, ["a", "c"]);
  assert.deepEqual(n.children.get("a"), ["b"]);
  assert.deepEqual(n.children.get("b"), ["d"]);
  assert.deepEqual([...n.orphans], ["c"]);
  // Once the parent arrives with the next page, the same field nests.
  const m = nestFields(["a", "b", "c", "d", "x"], [contains("a", "b"), contains("x", "c"), contains("b", "d")]);
  assert.deepEqual(m.roots, ["a", "x"]);
  assert.equal(m.orphans.size, 0);
  // A second edge to the same field does not give it two parents; a self edge is ignored.
  const k = nestFields(["a", "b", "c"], [contains("a", "c"), contains("b", "c"), contains("a", "a")]);
  assert.deepEqual(k.children.get("a"), ["c"]);
  assert.equal(k.children.get("b"), undefined);
});

test("nestFields: a cycle cannot hide its fields", () => {
  const n = nestFields(["a", "b"], [contains("a", "b"), contains("b", "a")]);
  const rows = schemaRows(n, new Set(["a", "b"]));
  assert.deepEqual(rows.map((r) => r.id).sort(), ["a", "b"]);
  assert.ok(n.orphans.has(rows[0].id));
});

test("schemaRows: collapsed by default, expansion is depth first and bounded in depth and children", () => {
  const ids = ["r", "c1", "c2", "g1"];
  const n = nestFields(ids, [contains("r", "c1"), contains("r", "c2"), contains("c1", "g1")]);
  assert.deepEqual(
    schemaRows(n, new Set()).map((r) => [r.id, r.level, r.childCount, r.expanded]),
    [["r", 1, 2, false]],
  );
  assert.deepEqual(
    schemaRows(n, new Set(["r", "c1"])).map((r) => [r.id, r.level]),
    [
      ["r", 1],
      ["c1", 2],
      ["g1", 3],
      ["c2", 2],
    ],
  );
  // Depth bound 2: c1 has a child but is at the bound, so it says so instead of expanding.
  const capped = schemaRows(n, new Set(["r", "c1"]), 2);
  assert.deepEqual(
    capped.map((r) => r.id),
    ["r", "c1", "c2"],
  );
  assert.equal(capped[1].depthCapped, true);
  assert.equal(capped[1].expanded, false);
  // Children bound 1: one child shown, one counted as hidden.
  const few = schemaRows(n, new Set(["r"]), SCHEMA_NEST_MAX_DEPTH, 1);
  assert.deepEqual(
    few.map((r) => r.id),
    ["r", "c1"],
  );
  assert.equal(few[0].hiddenChildren, 1);
  // A deep chain stops at the default depth bound.
  const chain = Array.from({ length: 20 }, (_, i) => `f${i}`);
  const deep = nestFields(
    chain,
    chain.slice(1).map((id, i) => contains(chain[i], id)),
  );
  const all = schemaRows(deep, new Set(chain));
  assert.equal(all.length, SCHEMA_NEST_MAX_DEPTH);
  assert.equal(all.at(-1).depthCapped, true);
});

const claim = (value, provenance, extra = {}) => ({
  value,
  provenance,
  confidence: "medium",
  source_id: "s",
  ...extra,
});

test("claimSetView keeps declared and observed apart; not_exported is unknown, never none", () => {
  assert.deepEqual(claimSetView({ status: "not_exported", conflict: false, claims: [] }), {
    known: false,
    conflict: false,
    declared: [],
    observed: [],
    text: "unknown",
  });
  // A set the server did not mark claimed stays unknown even with claims in it.
  assert.equal(
    claimSetView({ status: "not_exported", conflict: false, claims: [claim("string", "documented")] }).known,
    false,
  );
  const v = claimSetView({
    status: "claimed",
    conflict: true,
    claims: [claim("integer", "documented"), claim("boolean", "observed"), claim("integer", "documented")],
  });
  assert.deepEqual(v.declared, ["integer"]);
  assert.deepEqual(v.observed, ["boolean"]);
  assert.equal(v.conflict, true);
  assert.equal(v.text, "declared integer; observed boolean");
  assert.equal(
    claimSetView({ status: "claimed", conflict: false, claims: [claim("x", "")] }).text,
    "provenance unknown x",
  );
});

test("requiredness and authentication labels never assume", () => {
  assert.equal(requirednessLabel("required"), "required");
  assert.equal(requirednessLabel("optional"), "optional");
  assert.equal(requirednessLabel("unknown"), "unknown (documenting sources disagree)");
  assert.equal(requirednessLabel("not_exported"), "unknown");
  assert.equal(requirednessLabel(""), "unknown");
  const bearer = { status: "claimed", conflict: false, claims: [claim("http-bearer", "documented")] };
  assert.equal(authenticationLabel("documented", bearer), "documented: http-bearer");
  // "none" is a documented anonymous alternative, distinct from unknown.
  assert.equal(
    authenticationLabel("documented", { status: "claimed", conflict: false, claims: [claim("none", "documented")] }),
    "documented: none",
  );
  assert.equal(
    authenticationLabel("unknown", { status: "not_exported", conflict: false, claims: [] }),
    "unknown (no source documents it)",
  );
  // documented without a claim is not trusted as documented.
  assert.equal(
    authenticationLabel("documented", { status: "not_exported", conflict: false, claims: [] }),
    "unknown (no source documents it)",
  );
  assert.match(authenticationLabel("conflict", bearer), /^conflict between documenting sources: http-bearer$/);
});

test("truncationNotice names every bound, and nothing when no bound ended the page", () => {
  assert.equal(truncationNotice(undefined), null);
  assert.equal(truncationNotice(""), null);
  assert.match(truncationNotice("limit"), /^truncated_by limit: /);
  assert.match(truncationNotice("max_bytes", { maxBytes: 4194304 }), /^truncated_by max_bytes: .*\(4194304 bytes\)/);
  assert.match(truncationNotice("max_claims", { maxClaims: 20000 }), /^truncated_by max_claims: .*\(20000 claims\)/);
  assert.match(truncationNotice("something_new"), /^truncated_by something_new: /);
});

test("claimChangesView: the status is always named; details_pruned is never 'no change'", () => {
  const pruned = claimChangesView("details_pruned", 0, false);
  assert.equal(pruned.known, false);
  assert.match(pruned.label, /^claim_changes_status details_pruned: .*empty list does not mean no change/);
  assert.equal(claimChangesView("recorded", 0, false).label, "claim_changes_status recorded: no claim change recorded");
  assert.equal(claimChangesView("recorded", 2, true).label, "claim_changes_status recorded: 2+ claim changes loaded");
  assert.equal(claimChangesView("recorded", 1, false).label, "claim_changes_status recorded: 1 claim change loaded");
  assert.equal(claimChangesView(undefined, 0, false).known, false);
  assert.match(claimChangesView("bogus", 0, false).label, /^claim_changes_status bogus: changes unknown$/);
});

test("claim-change keys follow the server's keyset fields; kinds have labels", () => {
  const base = {
    source_id: "s",
    revision_id: "r1",
    revision_seq: 1,
    fact_kind: "documented",
    entity: "parameter",
    parameter_id: "p",
    claim_kind: "type",
    kind: "documented_changed",
    added: [],
    removed: [],
  };
  assert.notEqual(claimChangeKey(base), claimChangeKey({ ...base, slot: "x" }));
  assert.notEqual(claimChangeKey(base), claimChangeKey({ ...base, claim_kind: "format" }));
  assert.notEqual(
    claimChangeKey({ ...base, entity: "operation", parameter_id: undefined, operation_id: "p" }),
    claimChangeKey(base),
  );
  assert.equal(claimChangeKindLabel("type_union_changed"), "observed types changed");
  assert.equal(claimChangeKindLabel(""), "unknown");
  assert.equal(evidenceKey({ source_id: "s", revision_id: "r" }), "s\u001er");
});

// ---- the synthetic mock answers, through the real parsers ----

const OP_ITEMS = "a".repeat(64);
const OP_ORDER = "b".repeat(64);
const mockGet = async (path) => {
  const [p, qs] = path.split("?");
  return mockASM("GET", p.split("/").filter(Boolean), new URLSearchParams(qs ?? ""));
};

test("mock: the schema of GET /v1/items pages at max_claims and nests across the page boundary", async () => {
  const p1 = await fetchOperationSchema(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ITEMS);
  assert.ok(p1);
  assert.equal(p1.truncated_by, "max_claims");
  assert.equal(p1.schema.operation.authentication, "unknown");
  let list = firstList(p1);
  let edges = mergeRelationships([], p1.relationships);
  assert.ok(list.cursor);
  const p2 = await fetchOperationSchema(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ITEMS, list.cursor);
  assert.ok(p2);
  assert.equal(p2.truncated_by, undefined);
  list = appendList(list, p2);
  edges = mergeRelationships(edges, p2.relationships);
  assert.equal(list.cursor, null);
  const groups = groupParameters(list.items);
  assert.deepEqual(
    groups.map((g) => g.title),
    ["request / query", "response / status 200 / body / application/json"],
  );
  const body = groups[1].params;
  const nest = nestFields(
    body.map((p) => p.id),
    edges,
  );
  const label = new Map(body.map((p) => [p.id, parameterLabel(p)]));
  const open = schemaRows(nest, new Set(body.map((p) => p.id)));
  assert.deepEqual(
    open.map((r) => [label.get(r.id), r.level]),
    [
      ["items", 1],
      ["items[]", 2],
      ["items[].id", 3],
      ["items[].name", 3],
    ],
  );
  // The query parameter states no type: unknown.
  assert.equal(claimSetView(groups[0].params[0].schema.type).text, "unknown");
});

test("mock: claim changes page two at a time with their status; evidence carries its provenance", async () => {
  const c1 = await fetchOperationClaimChanges(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ORDER);
  assert.equal(c1.claim_changes_status, "recorded");
  assert.equal(c1.items.length, 2);
  assert.equal(c1.truncated_by, "limit");
  const c2 = await fetchOperationClaimChanges(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ORDER, undefined, c1.next_cursor);
  const all = appendList(firstList(c1), c2, claimChangeKey);
  assert.equal(all.items.length, 3);
  assert.equal(all.cursor, null);
  const pruned = await fetchOperationClaimChanges(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ITEMS);
  assert.equal(pruned.claim_changes_status, "details_pruned");

  const ev = await fetchParameterEvidence(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ITEMS, "4".repeat(64));
  assert.equal(ev.items.length, 2);
  assert.deepEqual(
    ev.items.map((e) => [e.provenance_kind, e.run_id]),
    [
      ["observed", 12],
      ["observed", 13],
    ],
  );
  // A parameter of another operation is a 404, as on the server.
  await assert.rejects(fetchParameterEvidence(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ITEMS, "2".repeat(64)));
});
