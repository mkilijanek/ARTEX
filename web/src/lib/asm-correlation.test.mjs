// Tests of the observed/declared operation correlation of ASM Inventory -> APIs (#282 on #431 requirement 2): the strict
// parser of the operation detail's correlation field (unknown tokens stay unknown, malformed ids stay text), the labels,
// the link guard, and the synthetic mock answers (lib/mock/asm.ts, schedule 9001) through the real envelope parser.
import {
  correlationBasisLabel,
  correlationReasonLabel,
  operationHref,
  parseCorrelation,
  parseObservation,
  parsePage,
} from "./asm-api-inventory.ts";
import { MOCK_ASM_SCHEDULE_ID, mockASM } from "./mock/asm.ts";
import assert from "node:assert/strict";
import test from "node:test";

const D = "d".repeat(64);
const O1 = "1".repeat(64);
const O2 = "2".repeat(64);
const ref = (id) => ({ text: id, linkable: true });
const coverage = { status: "complete", operations: 1, parameters: 0 };
const envelope = (extra) => ({ items: [], limit: 200, truncated: false, partial: false, coverage, ...extra });

test("parseCorrelation: an observed operation linked to its declared operation, with a known basis", () => {
  const c = parseCorrelation({ declared_by: D, basis: "base_path_literal" });
  assert.deepEqual(c, {
    declaredBy: ref(D),
    basis: { known: true, value: "base_path_literal" },
    observedAs: [],
    candidates: [],
    unreadable: false,
  });
  assert.equal(correlationBasisLabel(c.basis), "base path, literal path");
  assert.equal(
    correlationBasisLabel(parseCorrelation({ declared_by: D, basis: "base_path_template" }).basis),
    "base path, path template",
  );
});

test("parseCorrelation: a declared operation observed as several, and both directions at once", () => {
  assert.deepEqual(parseCorrelation({ observed_as: [O1, O2] }).observedAs, [ref(O1), ref(O2)]);
  // The shapes are not assumed exclusive: every part present is read.
  const both = parseCorrelation({ declared_by: D, basis: "base_path_template", observed_as: [O1] });
  assert.deepEqual(both.declaredBy, ref(D));
  assert.deepEqual(both.observedAs, [ref(O1)]);
  assert.equal(both.unreadable, false);
});

test("parseCorrelation: an unlinked operation keeps its reason and candidates; truncated has none", () => {
  for (const reason of ["ambiguous_template", "conflicting_base_path"]) {
    const c = parseCorrelation({ reason, candidates: [O1, O2] });
    assert.deepEqual(c.reason, { known: true, value: reason });
    assert.deepEqual(c.candidates, [ref(O1), ref(O2)]);
  }
  const t = parseCorrelation({ reason: "candidates_truncated" });
  assert.deepEqual(t.reason, { known: true, value: "candidates_truncated" });
  assert.deepEqual(t.candidates, []);
  assert.match(correlationReasonLabel(t.reason), /^candidates truncated \(.*over the correlation bound/);
  assert.match(correlationReasonLabel({ known: true, value: "ambiguous_template" }), /^ambiguous template/);
  assert.match(correlationReasonLabel({ known: true, value: "conflicting_base_path" }), /^conflicting base paths/);
});

test("parseCorrelation: an unknown basis or reason is shown as unknown with its raw text, never guessed", () => {
  const b = parseCorrelation({ declared_by: D, basis: "base_path_prefix" });
  assert.deepEqual(b.basis, { known: false, raw: "base_path_prefix" });
  assert.equal(correlationBasisLabel(b.basis), 'basis unknown (sent as "base_path_prefix")');
  // A near miss of a known token is not mapped to it.
  assert.deepEqual(parseCorrelation({ declared_by: D, basis: "BASE_PATH_LITERAL" }).basis, {
    known: false,
    raw: "BASE_PATH_LITERAL",
  });
  // A missing or non-string basis on a link is unknown too.
  assert.equal(correlationBasisLabel(parseCorrelation({ declared_by: D }).basis), "basis unknown");
  assert.equal(correlationBasisLabel(parseCorrelation({ declared_by: D, basis: 7 }).basis), "basis unknown");

  const r = parseCorrelation({ reason: "most_specific", candidates: [O1] });
  assert.deepEqual(r.reason, { known: false, raw: "most_specific" });
  assert.equal(correlationReasonLabel(r.reason), 'reason unknown (sent as "most_specific")');
  assert.deepEqual(r.candidates, [ref(O1)]);
  assert.equal(correlationReasonLabel(parseCorrelation({ reason: {} }).reason), "reason unknown");
});

test("parseCorrelation: malformed ids are kept as text and are not linkable", () => {
  const bad = [
    "d".repeat(63),
    "D".repeat(64),
    `${"d".repeat(63)}g`,
    `${"d".repeat(64)} `,
    "javascript:alert(1)",
    `../${"d".repeat(61)}`,
  ];
  for (const id of bad) {
    assert.deepEqual(parseCorrelation({ declared_by: id, basis: "base_path_literal" }).declaredBy, {
      text: id,
      linkable: false,
    });
  }
  const c = parseCorrelation({ observed_as: [O1, "x", 5, null, ""], reason: "ambiguous_template", candidates: "nope" });
  assert.deepEqual(c.observedAs, [
    ref(O1),
    { text: "x", linkable: false },
    { text: "(unreadable id)", linkable: false },
    { text: "(unreadable id)", linkable: false },
    { text: "(unreadable id)", linkable: false },
  ]);
  assert.deepEqual(c.candidates, [{ text: "(unreadable id list)", linkable: false }]);
  assert.deepEqual(parseCorrelation({ declared_by: 42 }).declaredBy, { text: "(unreadable id)", linkable: false });
});

test("parsePage: an absent correlation is undefined; a present but unreadable one says so", () => {
  const op = { id: D, service_id: "s", method: "GET", kind: "observed_safe_path", safe_path: "/x" };
  assert.equal(parsePage(envelope({ operation: op }), parseObservation).correlation, undefined);
  assert.equal(parsePage(envelope({ operation: op, correlation: null }), parseObservation).correlation, undefined);
  for (const junk of ["linked", [D], {}, { basis: "base_path_literal" }, { candidates: [O1] }]) {
    const c = parsePage(envelope({ operation: op, correlation: junk }), parseObservation).correlation;
    assert.equal(c?.unreadable, true, JSON.stringify(junk));
  }
  const ok = parsePage(envelope({ operation: op, correlation: { observed_as: [O1] } }), parseObservation).correlation;
  assert.deepEqual(ok.observedAs, [ref(O1)]);
});

test("operationHref links only a valid schedule and a 64 hex operation id, as a URL object", () => {
  assert.deepEqual(operationHref(9001, D), {
    pathname: "/system/asm/apis",
    query: { schedule: "9001", operation: D },
  });
  for (const id of ["d".repeat(63), "D".repeat(64), "javascript:alert(1)", `${D}&schedule=1`, 5, null, undefined]) {
    assert.equal(operationHref(9001, id), null, String(id));
  }
  for (const s of [0, -1, 1.5, "9001", Number.MAX_SAFE_INTEGER + 1, Number.NaN]) {
    assert.equal(operationHref(s, D), null, String(s));
  }
});

// ---- the synthetic mock answers, through the real parsers ----

const detail = (op) =>
  parsePage(
    mockASM("GET", ["asm", "schedules", String(MOCK_ASM_SCHEDULE_ID), "api-inventory", "operations", op]),
    parseObservation,
  );

test("mock: one linked pair in both directions, one ambiguous operation, and no field elsewhere", () => {
  const observed = "a".repeat(64);
  const declared = "ad".repeat(32);
  const o = detail(observed).correlation;
  assert.deepEqual(o.declaredBy, ref(declared));
  assert.deepEqual(o.basis, { known: true, value: "base_path_literal" });
  assert.deepEqual(detail(declared).correlation.observedAs, [ref(observed)]);

  const amb = detail("ce".repeat(32)).correlation;
  assert.deepEqual(amb.reason, { known: true, value: "ambiguous_template" });
  assert.deepEqual(amb.candidates, [ref("be".repeat(32)), ref("bf".repeat(32))]);
  // Every named counterpart is an operation of the mock inventory.
  const ops = mockASM("GET", ["asm", "schedules", String(MOCK_ASM_SCHEDULE_ID), "api-inventory", "operations"]);
  const ids = new Set(ops.items.map((x) => x.id));
  for (const r of [o.declaredBy, ...detail(declared).correlation.observedAs, ...amb.candidates]) {
    assert.ok(ids.has(r.text), r.text);
  }
  assert.equal(ops.coverage.operations, ops.items.length);

  for (const id of ["b".repeat(64), "c".repeat(64), "f".repeat(64), "be".repeat(32)]) {
    assert.equal(detail(id).correlation, undefined, id);
  }
});
