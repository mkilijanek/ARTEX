// Tests of the declared responses view of the operation detail (#324 option 3 on the #486 read routes, issue #282): what
// the schema header's declared_responses is read as, with every unknown, withheld and unreadable value named and none
// echoed, and the text of a description shown inert. The fixtures are shaped like server apiCanonDeclaredResponses. The
// last tests walk the synthetic mock answers (lib/mock/asm.ts) through the real parsers.
import {
  DECLARED_DESCRIPTION_MAX_BYTES,
  DECLARED_RESPONSES_SHOWN,
  declaredResponsesView,
  fetchOperationSchema,
  inertText,
  OMISSION_UNREADABLE,
} from "./asm-api-inventory.ts";
import {
  MOCK_ASM_HOSTILE,
  MOCK_ASM_HOSTILE_DESCRIPTIONS,
  MOCK_ASM_HOSTILE_SCHEDULE_ID,
  MOCK_ASM_SCHEDULE_ID,
  mockASM,
} from "./mock/asm.ts";
import assert from "node:assert/strict";
import test from "node:test";

// The invisible characters are built here so the source holds no invisible character.
const RLO = String.fromCodePoint(0x202e);
const ZWSP = String.fromCodePoint(0x200b);
const BOM = String.fromCodePoint(0xfeff);
const LRI = String.fromCodePoint(0x2066);
const PDI = String.fromCodePoint(0x2069);

const UNREADABLE = { kind: "withheld", token: "", label: "Description unreadable" };
const resp = (status, description_status, description, declares_content = false) => ({
  status,
  declares_content,
  description_status,
  ...(description === undefined ? {} : { description }),
});
const declared = (...responses) => ({ status: "declared", responses, sources: [] });

test("retained responses show their status and text; bodyless ones declare no content", () => {
  const v = declaredResponsesView(
    declared(
      resp("204", "retained", "Deleted."),
      resp("404", "retained", "No such widget."),
      resp("5XX", "retained", "Server error.", true),
    ),
  );
  assert.equal(v.state, "known");
  assert.equal(v.status, "declared");
  assert.equal(v.total, 3);
  assert.deepEqual(
    v.rows.map((r) => [r.selector, r.content, r.description]),
    [
      ["204", "none", { kind: "text", text: "Deleted." }],
      ["404", "none", { kind: "text", text: "No such widget." }],
      ["5XX", "declared", { kind: "text", text: "Server error." }],
    ],
  );
});

test("withheld descriptions are named by reason, never shown, even if the answer carries a text", () => {
  const v = declaredResponsesView(
    declared(
      resp("418", "markup", "<img src=x onerror=alert(1)>"),
      resp("429", "redacted", "See https://internal.example/limits"),
      resp("500", "too_long"),
      resp("501", "unsafe"),
      resp("502", "source_policy"),
      resp("503", "unresolved"),
      resp("504", "conflict"),
      resp("default", "absent"),
    ),
  );
  const shown = JSON.stringify(v);
  assert.equal(shown.includes("onerror"), false);
  assert.equal(shown.includes("internal.example"), false);
  assert.deepEqual(
    v.rows.map((r) => [r.selector, r.description.kind, r.description.token]),
    [
      ["418", "withheld", "markup"],
      ["429", "withheld", "redacted"],
      ["500", "withheld", "too_long"],
      ["501", "withheld", "unsafe"],
      ["502", "withheld", "source_policy"],
      ["503", "withheld", "unresolved"],
      ["504", "withheld", "conflict"],
      ["default", "withheld", "absent"],
    ],
  );
  for (const r of v.rows) assert.match(r.description.label, /^(Withheld|Not kept|Not shown|Unknown|No description)/);
  assert.match(v.rows[0].description.label, /markup/);
  assert.match(v.rows[1].description.label, /value/);
});

test("unknown is not none is not absent", () => {
  const unknown = declaredResponsesView({ status: "unknown", responses: [], sources: [] });
  const none = declaredResponsesView({ status: "none", responses: [] });
  const absent = declaredResponsesView(undefined);
  assert.equal(unknown.state, "known");
  assert.equal(unknown.status, "unknown");
  assert.match(unknown.detail, /Nothing is reconstructed/);
  assert.match(unknown.detail, /unknown, not that none/);
  assert.equal(none.status, "none");
  assert.match(none.label, /^No responses declared/);
  assert.equal(absent.state, "absent");
  assert.equal(declaredResponsesView(null).state, "absent");
  assert.equal(new Set([unknown.label, none.label, absent.label]).size, 3);
  for (const s of ["invalid", "capped"]) {
    const v = declaredResponsesView({ status: s, responses: [] });
    assert.equal(v.state, "known");
    assert.equal(v.tone, "warn");
    assert.equal(v.rows.length, 0);
  }
});

test("a malformed answer is unreadable and echoes nothing", () => {
  const bad = [
    "declared",
    42,
    [],
    {},
    { status: "declared", responses: [], sources: [] }, // declared without a response
    { status: "none", responses: [resp("200", "retained", "x")], sources: [] }, // responses under another status
    { status: "constructor", responses: [], sources: [] },
    { status: "__proto__", responses: [], sources: [] },
    { status: "<b>declared</b>", responses: [], sources: [] },
    { status: "declared", responses: "x", sources: [] },
  ];
  for (const raw of bad) {
    const v = declaredResponsesView(raw);
    assert.equal(v.state, "unreadable", JSON.stringify(raw));
    assert.equal(v.status, OMISSION_UNREADABLE);
    assert.deepEqual(v.rows, []);
    assert.equal(JSON.stringify(v).includes("<b>"), false);
  }
});

test("a row outside its grammar reads unreadable; the value is never echoed", () => {
  const v = declaredResponsesView(
    declared(
      resp("600", "retained", "ok"),
      resp("5xx", "retained", "ok"),
      resp("<img>", "retained", "ok"),
      { status: "200", declares_content: "yes", description_status: "retained", description: "ok" },
      { status: "201", declares_content: false, description_status: "constructor" },
      { status: "202", declares_content: false, description_status: "<svg onload=1>" },
      { status: "203", declares_content: false },
      "not an object",
      null,
    ),
  );
  assert.equal(v.rows.length, 9);
  assert.deepEqual(
    v.rows.slice(0, 3).map((r) => r.selector),
    [OMISSION_UNREADABLE, OMISSION_UNREADABLE, OMISSION_UNREADABLE],
  );
  assert.equal(v.rows[3].content, "unreadable");
  // A closed-shape code this view does not know is shown as its code; anything else is unreadable.
  assert.deepEqual(v.rows[4].description, {
    kind: "withheld",
    token: "constructor",
    label: "Withheld: description status constructor",
  });
  for (const i of [5, 6, 7, 8]) assert.deepEqual(v.rows[i].description, UNREADABLE, String(i));
  assert.deepEqual(v.rows[7].selector, OMISSION_UNREADABLE);
  assert.equal(JSON.stringify(v).includes("onload"), false);
});

test("a retained description is a non-empty string of at most 1024 bytes; markup is not a reason to refuse it", () => {
  const edge = (t) => declaredResponsesView(declared(resp("200", "retained", t))).rows[0].description;
  assert.equal(DECLARED_DESCRIPTION_MAX_BYTES, 1024);
  assert.deepEqual(edge("a".repeat(1024)), { kind: "text", text: "a".repeat(1024) });
  assert.equal(edge("a".repeat(1025)).kind, "withheld");
  // Bytes, not characters: 512 two-byte characters fit, 513 do not.
  assert.equal(edge("é".repeat(512)).kind, "text");
  assert.equal(edge("é".repeat(513)).kind, "withheld");
  for (const t of ["", 7, null, undefined, { a: 1 }]) assert.equal(edge(t).kind, "withheld", JSON.stringify(t));
  assert.equal(edge("").token, "invalid");
  // Markup is only text to this view: it is shown literally, not refused and not interpreted.
  assert.deepEqual(edge("<b>"), { kind: "text", text: "<b>" });
});

test("HTML, Markdown and entity forms are plain text: kept as sent, never decoded, never a link", () => {
  const forms = [
    "[x](javascript&colon;alert(1))",
    "![t](//evil.example/p.png)",
    "<b>x</b>",
    "www.evil.example",
    "&lt;b&gt;x&amp;#x3c;",
    "`code` **bold** [a][ref] https://evil.example/x",
    MOCK_ASM_HOSTILE.img,
  ];
  const v = declaredResponsesView(declared(...forms.map((t, i) => resp(String(300 + i), "retained", t))));
  assert.deepEqual(
    v.rows.map((r) => r.description),
    forms.map((text) => ({ kind: "text", text })),
  );
});

test("inertText spells out controls, format and bidirectional characters and leaves the rest as it is", () => {
  assert.equal(inertText("plain text, Zażółć gęślą"), "plain text, Zażółć gęślą");
  assert.equal(inertText("a" + RLO + "b"), "a[U+202E]b");
  assert.equal(inertText(LRI + "x" + PDI), "[U+2066]x[U+2069]");
  assert.equal(inertText("one\ntwo\r\tthree"), "one[U+000A]two[U+000D][U+0009]three");
  assert.equal(inertText("z" + ZWSP + "w" + BOM), "z[U+200B]w[U+FEFF]");
  assert.equal(
    inertText(String.fromCodePoint(0x2028, 0x2029, 0x85, 0, 0x7f)),
    "[U+2028][U+2029][U+0085][U+0000][U+007F]",
  );
  assert.equal(inertText("lone\uD800surrogate"), "lone[U+D800]surrogate");
  assert.equal(inertText("astral \u{1F600} \u{E0041}"), "astral \u{1F600} [U+E0041]");
  // Markup stays text: it is shown, never interpreted.
  // biome-ignore lint/suspicious/noTemplateCurlyInString: the literal text "${y}" is the value.
  assert.equal(inertText("{{x}} ${y} javascript:z"), "{{x}} ${y} javascript:z");
  // A retained text carries it into the view.
  const d = declaredResponsesView(declared(resp("200", "retained", "Invoice " + RLO + "txt.exe done."))).rows[0]
    .description;
  assert.deepEqual(d, { kind: "text", text: "Invoice [U+202E]txt.exe done." });
});

test("the view is bounded in responses", () => {
  const many = [];
  for (let i = 0; i < 300; i += 1) many.push(resp(String(200 + (i % 300)), "retained", `t${i}`));
  const v = declaredResponsesView({
    status: "declared",
    responses: many,
  });
  assert.equal(v.rows.length, DECLARED_RESPONSES_SHOWN);
  assert.equal(v.total, 300);
});

// ---- the synthetic mock answers, through the real parsers ----

const mockGet = async (path) => {
  const [p, qs] = path.split("?");
  return mockASM("GET", p.split("/").filter(Boolean), new URLSearchParams(qs ?? ""));
};
const OP_ORDER = "b".repeat(64);
const OP_ITEMS = "a".repeat(64);
const OP_V1_ITEMS = "ad".repeat(32);
const H_OP_A = "8".repeat(64);
const H_OP_B = "9".repeat(64);

test("mock: the schema header carries the declared responses of a documented operation", async () => {
  const p = await fetchOperationSchema(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ORDER);
  const v = p.schema.operation.declared_responses;
  assert.equal(v.state, "known");
  assert.deepEqual(
    v.rows.map((r) => [r.selector, r.description.kind === "text" ? r.description.text : r.description.token]),
    [
      ["204", "Deleted."],
      ["404", "No such order."],
      ["418", "markup"],
      ["5XX", "Server error."],
    ],
  );
  assert.equal(
    (await fetchOperationSchema(mockGet, MOCK_ASM_SCHEDULE_ID, OP_V1_ITEMS)).schema.operation.declared_responses.status,
    "unknown",
  );
  assert.equal(
    (await fetchOperationSchema(mockGet, MOCK_ASM_SCHEDULE_ID, OP_ITEMS)).schema.operation.declared_responses.state,
    "absent",
  );
});

test("mock: hostile declared responses are inert text, refused or unreadable, never echoed as markup", async () => {
  const H = MOCK_ASM_HOSTILE;
  assert.equal(
    (await fetchOperationSchema(mockGet, MOCK_ASM_HOSTILE_SCHEDULE_ID, H_OP_A)).schema.operation.declared_responses
      .state,
    "absent",
  );
  const p = await fetchOperationSchema(mockGet, MOCK_ASM_HOSTILE_SCHEDULE_ID, H_OP_B);
  const v = p.schema.operation.declared_responses;
  assert.equal(v.state, "known");
  const byStatus = new Map(v.rows.map((r) => [r.selector, r.description]));
  assert.deepEqual(byStatus.get("200"), { kind: "text", text: "invoice[U+202E]txt.exe[U+000A][U+200B]end" });
  // Markup, Markdown and entity forms are shown as the literal text they are.
  MOCK_ASM_HOSTILE_DESCRIPTIONS.forEach((d, i) => {
    assert.deepEqual(byStatus.get(String(300 + i)), { kind: "text", text: d });
  });
  assert.equal(byStatus.get("418").token, "markup");
  const last = v.rows[v.rows.length - 1];
  assert.equal(last.selector, OMISSION_UNREADABLE);
  assert.equal(last.content, "unreadable");
  assert.deepEqual(last.description, UNREADABLE);
  const out = JSON.stringify(v.rows);
  // The text of a withheld response and every unreadable value are not echoed.
  for (const hostile of [H.svg, H.script]) assert.equal(out.includes(hostile), false, hostile);
});
