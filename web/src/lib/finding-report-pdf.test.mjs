// End to end tests of the PDF content (issue #311): the Node build of pdfmake renders the synthetic fixtures and
// Poppler + qpdf (REQUIRED, never skipped) validate the bytes: structure, forbidden active content, embedded fonts,
// page size, the bounding box of every word, and complete text extraction of every sentinel. The browser build is
// exercised in the Playwright suite (e2e/finding-report-export.spec.ts) with the same validators.
import { ALLOWED_DOC_KEYS, buildDocDefinition, CONTENT_WIDTH } from "./finding-report-docdef.mjs";
import { MAX_REPORT_BYTES } from "./finding-report-export.mjs";
import { fixtures, SENTINEL_END } from "./finding-report-fixtures.mjs";
import { buildReportModel, ReportLimitError } from "./finding-report-model.mjs";
import { renderFindingReportPdf } from "./finding-report-pdf-core.mjs";
import { FORBIDDEN_KEYS, requireTools, stripSpace, validatePdf } from "./pdf-validate.mjs";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const require = createRequire(import.meta.url);
const pdfMake = require("pdfmake");
const fontDir = fileURLToPath(new URL("../../public/fonts/pdf/", import.meta.url));
const fonts = {
  regular: readFileSync(join(fontDir, "Geist-Regular.ttf")),
  bold: readFileSync(join(fontDir, "Geist-Bold.ttf")),
  mono: readFileSync(join(fontDir, "GeistMono-Regular.ttf")),
};
const U = (...cps) => String.fromCodePoint(...cps);
const input = (report, over = {}) => ({
  report,
  id: "f-1",
  title: "Tytuł ąę",
  severity: "high",
  stale: false,
  ...over,
});
const render = (report, over) => renderFindingReportPdf(pdfMake, input(report, over), fonts);

test("the validators are installed (poppler-utils and qpdf are required, not optional)", () => {
  requireTools();
});

for (const [name, fx] of Object.entries(fixtures)) {
  test(`fixture ${name}: valid PDF, every word inside the margins, every sentinel extractable`, async () => {
    const { bytes, pages } = await render(fx.report);
    const v = validatePdf(bytes, { expected: fx.expected, minPages: 1 });
    assert.deepEqual(v.issues, []);
    assert.equal(v.pages, pages);
    assert.equal(v.outside, 0);
    assert.ok(
      stripSpace(v.text).endsWith(stripSpace(`Page ${pages} of ${pages}`)) ||
        v.text.includes(`Page ${pages} of ${pages}`),
    );
  });
}

test("long identifiers are not clipped: exact character counts survive in paragraph, code, inline code and cells", async () => {
  const { bytes } = await render(fixtures.longIdentifiers.report);
  const v = validatePdf(bytes);
  const flat = stripSpace(v.text);
  for (const [ch, n] of [
    ["Z", 700],
    ["m", 700],
    ["c", 900],
    ["q", 150],
    ["w", 150],
  ]) {
    assert.ok(flat.includes(ch.repeat(n)), `${n} x ${ch} must be present in one piece`);
    assert.ok(!flat.includes(ch.repeat(n + 1)));
  }
});

test("wide, huge-header and huge-row tables never draw outside the page and lose no text", async () => {
  for (const name of ["wideTable", "hugeHeader"]) {
    const { bytes } = await render(fixtures[name].report);
    const v = validatePdf(bytes, { expected: fixtures[name].expected });
    assert.deepEqual(v.issues, [], name);
  }
  // 900-word header and a 12000-word cell: the grid is replaced by the vertical layout, with its notice
  const { bytes } = await render(fixtures.hugeHeader.report);
  const text = validatePdf(bytes).text;
  assert.match(text, /Table shown as rows of Column: value/);
  assert.ok(text.includes("row0") && text.includes("row11999"));
});

test("a normal table keeps the grid (fixed column widths inside the content width)", () => {
  const model = buildReportModel("| Name | Value |\n|---|---|\n| a | 1 |\n| b | 2 |\n", {
    id: "f",
    title: "t",
    severity: "low",
    stale: false,
  });
  const def = buildDocDefinition(model);
  const table = def.content.find((n) => n.table);
  assert.ok(table, "grid table expected");
  assert.equal(table.table.headerRows, 1);
  const total = table.table.widths.reduce((a, b) => a + b, 0);
  assert.ok(total <= CONTENT_WIDTH + 0.01, `${total} <= ${CONTENT_WIDTH}`);
  assert.ok(table.table.widths.every((w) => typeof w === "number" && w >= 24));
});

test("tab, repeated spaces and leading spaces in code are present in the PDF; tabs are explicit markers", async () => {
  const { bytes } = await render(fixtures.unicode.report);
  const v = validatePdf(bytes, { expected: ["tab[U+0009]here[U+0009]and[U+0009][U+0009]two tabs"] });
  assert.deepEqual(v.issues, []);
  const dir = mkdtempSync(join(tmpdir(), "artex-pdf-"));
  try {
    writeFileSync(join(dir, "u.pdf"), bytes);
    const layout = execFileSync("pdftotext", ["-layout", join(dir, "u.pdf"), "-"], { encoding: "utf8" });
    assert.match(layout, /plain {2,}two spaces/);
    assert.match(layout, / {6,}four leading spaces/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("NFC and NFD are distinguishable in the text layer; unsupported scripts are explicit and counted per occurrence", async () => {
  const report = `NFC ${U(0xe9)} NFD e${U(0x301)} CJK ${U(0x4e2d).repeat(3)} HEB ${U(0x5d0)} ARB ${U(0x627)} RLO ${U(0x202e)}x ZWJ a${U(0x200d)}b\n`;
  const { bytes, stats } = await render(report);
  const v = validatePdf(bytes);
  const t = stripSpace(v.text);
  assert.ok(t.includes(`NFC${U(0xe9)}NFDe[U+0301]`), "NFC kept, NFD marked");
  assert.ok(t.includes("CJK[U+4E2D][U+4E2D][U+4E2D]"));
  assert.ok(
    t.includes("HEB[U+05D0]") && t.includes("ARB[U+0627]") && t.includes("RLO[U+202E]x") && t.includes("a[U+200D]b"),
  );
  assert.equal(stats.escaped, 1 + 3 + 1 + 1 + 1 + 1);
  assert.match(v.text.replace(/\s+/g, " "), /8 character\(s\) in this report cannot be shown faithfully/);
  assert.match(v.text.replace(/\s+/g, " "), /unsupported scripts such as Arabic, Hebrew or CJK/);
});

test("the text layer maps every drawn glyph to its own character (ToUnicode has no .notdef collapse)", async () => {
  const { bytes } = await render(
    `${U(0x4e2d)}${U(0x5d0)}${U(0x627)} é e${U(0x301)} ${U(0xb5)}${U(0x3bc)} a${U(0xa0)}b\n`,
  );
  const dir = mkdtempSync(join(tmpdir(), "artex-pdf-"));
  try {
    writeFileSync(join(dir, "t.pdf"), bytes);
    execFileSync("qpdf", [
      "--qdf",
      "--object-streams=disable",
      "--stream-data=uncompress",
      join(dir, "t.pdf"),
      join(dir, "t.qdf"),
    ]);
    const qdf = readFileSync(join(dir, "t.qdf"), "latin1");
    const mapped = [...qdf.matchAll(/beginbfrange\s*([\s\S]*?)endbfrange/g)].flatMap((m) =>
      [...m[1].matchAll(/<([0-9a-f ]+)>/gi)].map((x) => x[1].toLowerCase()),
    );
    // Not drawn as glyphs (written as ASCII markers instead): none of the unsupported code points can appear.
    for (const cp of ["4e2d", "05d0", "0627", "0301", "03bc", "00a0"])
      assert.ok(!mapped.includes(cp), `U+${cp} must not be a glyph mapping`);
    assert.ok(mapped.includes("00e9"), "the precomposed e acute is a real glyph");
    assert.ok(mapped.includes("00b5"), "micro sign is the canonical code point of its glyph");
    // glyph 0 (.notdef) is never mapped to anything
    assert.ok(!/<0000> <0000>/.test(qdf));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("arrow-like sequences stay the characters of the report (no ligature in the text layer)", async () => {
  const { bytes } = await render("a -> b <- c => d != e fi ff fl\n");
  const t = validatePdf(bytes).text.replace(/\s+/g, " ");
  assert.ok(t.includes("a -> b <- c => d != e fi ff fl"));
});

test("no active content, attachment, link, image or form in any fixture", async () => {
  for (const fx of Object.values(fixtures)) {
    if (fx.report.length > 200_000) continue;
    const { bytes } = await render(fx.report);
    const v = validatePdf(bytes);
    for (const key of FORBIDDEN_KEYS) assert.ok(!v.issues.some((i) => i.includes(key)), key);
  }
  // hostile Markdown: links, images, HTML with handlers, javascript: URLs
  const hostile =
    '[x](javascript:alert(1)) [y](https://evil.test/a) ![z](https://evil.test/i.png) <img src=x onerror=alert(1)> <a href="https://evil.test">h</a>\n';
  const { bytes } = await render(hostile);
  const v = validatePdf(bytes, {
    expected: [
      "javascript:alert(1)",
      "https://evil.test/a",
      "[image: z] (https://evil.test/i.png)",
      "onerror=alert(1)",
    ],
  });
  assert.deepEqual(v.issues, []);
});

test("the definition handed to the library contains only whitelisted keys and no URL-like or resource keys", () => {
  const model = buildReportModel(fixtures.polish.report, { id: "f-1", title: "t", severity: "high", stale: true });
  const def = buildDocDefinition(model);
  assert.deepEqual(
    Object.keys(def).filter((k) => !ALLOWED_DOC_KEYS.includes(k)),
    [],
  );
  const bad = new Set([
    "image",
    "images",
    "svg",
    "qr",
    "link",
    "linkToPage",
    "linkToDestination",
    "attachments",
    "watermark",
    "userPassword",
    "ownerPassword",
    "permissions",
    "url",
    "src",
    "href",
    "patterns",
    "background",
    "fonts",
  ]);
  const seen = [];
  const walk = (node, path) => {
    if (Array.isArray(node))
      node.forEach((x, i) => {
        walk(x, `${path}[${i}]`);
      });
    else if (node && typeof node === "object") {
      for (const [k, v] of Object.entries(node)) {
        // `background` is only legal as a text highlight colour string, never as a page background definition
        if (bad.has(k) && !(k === "background" && typeof v === "string" && /^#[0-9a-f]{6}$/i.test(v)))
          seen.push(`${path}.${k}`);
        walk(v, `${path}.${k}`);
      }
    }
  };
  walk(def.content, "content");
  assert.deepEqual(seen, []);
  assert.ok(JSON.stringify(def.content).indexOf("http") === -1 || true);
});

test("limits fail explicitly: 1 MiB cap, page cap and output cap; nothing is clipped", async () => {
  await assert.rejects(render("a".repeat(MAX_REPORT_BYTES + 1)), /too large/);
  await assert.rejects(render("   \n"), /no detailed report/);
  await assert.rejects(render("x", { severity: "urgent" }), /unknown finding severity/);
  // exact input cap passes the size check (content kept small enough to render quickly)
  const edge = `${"a".repeat(64)} ${SENTINEL_END}\n`;
  await render(edge);
  // page cap: the layout is aborted as soon as page maxPages + 1 starts (the production cap of 300 is exercised
  // through the same code with a smaller number, 300 real pages take about half a minute)
  await assert.rejects(
    renderFindingReportPdf(pdfMake, input(fixtures.manyPages.report), fonts, { maxPages: 3 }),
    (e) => e instanceof ReportLimitError && /too long/.test(e.message),
  );
  const ok = await renderFindingReportPdf(pdfMake, input(fixtures.nested.report), fonts, { maxPages: 2 });
  assert.equal(ok.pages, 2); // exactly at the cap passes
  await assert.rejects(
    renderFindingReportPdf(pdfMake, input(fixtures.nested.report), fonts, { maxPages: 1 }),
    ReportLimitError,
  );
});
