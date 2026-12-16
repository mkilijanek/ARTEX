import {
  buildReportModel,
  isDrawable,
  LIMITS,
  marker,
  ReportLimitError,
  textWidth,
  toRuns,
} from "./finding-report-model.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";

const meta = { id: "f-1", title: "Title", severity: "high", stale: false };
const stats = () => ({ escaped: 0, byCodePoint: new Map() });
const U = (...cps) => String.fromCodePoint(...cps);
const text = (runs) => runs.map((r) => r.text).join("");

test("drawable text is never changed: NFC, accents, punctuation and ordinary spaces pass through", () => {
  const s = stats();
  const t = `Zażółć gęślą jaźń ${U(0xe9)} -> => [U+0041] \`x\``;
  const runs = toRuns(t, "regular", s);
  assert.equal(text(runs), t);
  assert.equal(s.escaped, 0);
});

test("NFD: combining marks are written out, so NFC and NFD stay distinguishable", () => {
  const s = stats();
  const nfc = text(toRuns(U(0xe9), "regular", s));
  const nfd = text(toRuns(`e${U(0x301)}`, "regular", s));
  assert.equal(nfc, U(0xe9));
  assert.equal(nfd, `e${marker(0x301)}`);
  assert.notEqual(nfc, nfd);
  assert.equal(s.escaped, 1);
  assert.equal(text(toRuns(`z${U(0x301, 0x323)}`, "regular", stats())), `z[U+0301][U+0323]`);
});

test("repeated unsupported characters are counted per occurrence, not per kind", () => {
  const s = stats();
  const runs = toRuns(`${U(0x4e2d).repeat(5)}${U(0x5d0).repeat(3)}${U(0x4e2d)}`, "regular", s);
  assert.equal(s.escaped, 9);
  assert.equal(s.byCodePoint.get(0x4e2d), 6);
  assert.equal(s.byCodePoint.get(0x5d0), 3);
  assert.equal(runs.filter((r) => r.esc).length, 9);
  assert.equal(text(runs).match(/\[U\+4E2D\]/g).length, 6);
  // each marker is its own highlighted mono run
  assert.ok(runs.filter((r) => r.esc).every((r) => r.font === "mono" && /^\[U\+[0-9A-F]{4,}\]$/.test(r.text)));
});

test("invisible, bidi, format, space separator, soft hyphen, BOM, lone surrogate and tab are all written out", () => {
  for (const cp of [
    0x0, 0x9, 0x1b, 0x7f, 0x85, 0xa0, 0xad, 0x200b, 0x200d, 0x200e, 0x202e, 0x2066, 0x2028, 0x2029, 0x3000, 0xfeff,
    0xe000, 0xd800, 0x10ffff,
  ]) {
    assert.equal(isDrawable("regular", cp), false, `U+${cp.toString(16)} must not be drawn`);
    assert.equal(text(toRuns(`a${String.fromCodePoint(cp)}b`, "mono", stats())), `a${marker(cp)}b`);
  }
  assert.equal(isDrawable("regular", 0x20), true);
  // Glyphs shared with a lower code point (micro sign / Greek mu) would collapse in the text layer.
  assert.equal(isDrawable("regular", 0xb5) !== isDrawable("regular", 0x3bc), true);
  assert.equal(isDrawable("regular", 0x4e2d), false);
  assert.equal(isDrawable("mono", 0x5d0), false);
});

test("code keeps tabs, runs of spaces, leading spaces and empty lines (nothing collapsed)", () => {
  const code = "a  b   c\n    lead\n\ntab\there\n";
  const m = buildReportModel(`\`\`\`text\n${code}\`\`\`\n`, meta);
  const block = m.blocks[0];
  assert.equal(block.t, "code");
  const lines = block.lines.map((l) => text(l));
  assert.deepEqual(lines, ["a  b   c", "    lead", "", `tab${marker(9)}here`]);
  assert.equal(m.stats.escaped, 1);
});

test("inline code keeps its spaces and carries the code flag; text around it is untouched", () => {
  const m = buildReportModel("x `a  b   c` y\n", meta);
  const code = m.blocks[0].runs.find((r) => r.code);
  assert.equal(code.text, "a  b   c");
  assert.equal(code.font, "mono");
});

test("the mapped model is data only: no URL, HTML or action survives as anything but text", () => {
  const md =
    "[click](javascript:alert(1)) ![img](https://evil.test/x.png) <img src=x onerror=alert(1)>\n\n<div>raw</div>\n";
  const m = buildReportModel(md, meta);
  const json = JSON.stringify(m);
  assert.equal(/"(url|href|src|link|image|action|attachment)"/i.test(json), false);
  const flat = m.blocks.map((b) => (b.runs ? text(b.runs) : b.lines.map(text).join("\n"))).join("\n");
  assert.ok(flat.includes("click (javascript:alert(1))"));
  assert.ok(flat.includes("[image: img] (https://evil.test/x.png)"));
  assert.ok(flat.includes("<div>raw</div>"));
});

test("notices count occurrences, name the top code points and say how markers look", () => {
  const m = buildReportModel(`a${U(0x200b).repeat(3)}${U(0x4e2d)}\n`, meta);
  assert.equal(m.stats.escaped, 4);
  assert.equal(m.notices.length, 1);
  assert.match(m.notices[0], /4 character\(s\)/);
  assert.match(m.notices[0], /\[U\+200B\] x3/);
  assert.match(m.notices[0], /Markdown export keeps the original/);
  assert.equal(buildReportModel("plain\n", meta).notices.length, 0);
});

test("NUL in the report is disclosed (the parser turns it into U+FFFD)", () => {
  const m = buildReportModel(`a${U(0)}b\n`, meta);
  assert.ok(m.notices.some((n) => /NUL/.test(n)));
});

test("limits: input size, Markdown nodes, table cells and estimated length fail explicitly", () => {
  assert.throws(() => buildReportModel("a".repeat(LIMITS.maxInputBytes + 1), meta), ReportLimitError);
  assert.doesNotThrow(() => buildReportModel("a".repeat(LIMITS.maxInputBytes), meta));
  // The production limits are far above what a test can parse quickly (the Markdown parser is super-linear on
  // adversarial input, which is exactly why the PDF runs in a worker with a hard deadline); the same code paths are
  // exercised with small limits.
  assert.throws(() => buildReportModel("*a* ".repeat(40), meta, { ...LIMITS, maxAstNodes: 30 }), /too complex/);
  const rows = Array.from({ length: 6 }, () => "| a | b | c |").join("\n");
  assert.throws(
    () => buildReportModel(`| h | h | h |\n|---|---|---|\n${rows}\n`, meta, { ...LIMITS, maxTableCells: 10 }),
    /too many table cells/,
  );
  assert.throws(
    () => buildReportModel(`\`\`\`\n${"x\n".repeat(25)}\`\`\`\n`, meta, { ...LIMITS, maxEstimatedLines: 20 }),
    /too long/,
  );
  assert.throws(
    () => buildReportModel(`\`\`\`\n${"x\n".repeat(LIMITS.maxEstimatedLines + 10)}\`\`\`\n`, meta),
    /too long/,
  );
});

test("deeply nested lists and quotes are flattened to text, never dropped", () => {
  let md = "";
  for (let i = 0; i < 40; i++) md += `${"  ".repeat(i)}- level ${i}${i === 39 ? " DEEPEST" : ""}\n`;
  const m = buildReportModel(md, meta);
  assert.ok(JSON.stringify(m).includes("DEEPEST"));
  const quote = `${"> ".repeat(30)}QUOTED-DEEP\n`;
  assert.ok(JSON.stringify(buildReportModel(quote, meta)).includes("QUOTED-DEEP"));
});

test("textWidth: monospace is fixed pitch, bold is wider than regular, unknown characters count as an em", () => {
  assert.ok(Math.abs(textWidth("iiii", "mono", 10) - textWidth("WWWW", "mono", 10)) < 1e-9);
  assert.ok(textWidth("Hello", "bold", 10) > textWidth("Hello", "regular", 10));
  assert.equal(textWidth(U(0x4e2d), "regular", 10), 10);
});
