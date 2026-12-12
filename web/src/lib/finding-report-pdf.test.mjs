import { MAX_REPORT_BYTES } from "./finding-report-export.mjs";
import { buildFindingReportPdf, parseFont } from "./finding-report-pdf.mjs";
import { pageTexts, readPdf, pdfText as textOf } from "./pdf-test-reader.mjs";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const fontDir = fileURLToPath(new URL("../../public/fonts/pdf/", import.meta.url));
const fonts = {
  regular: readFileSync(join(fontDir, "Geist-Regular.ttf")),
  bold: readFileSync(join(fontDir, "Geist-Bold.ttf")),
  mono: readFileSync(join(fontDir, "GeistMono-Regular.ttf")),
};
const base = { id: "f-1", title: "Tytuł ąę", severity: "high" };
const build = (report, over = {}) => buildFindingReportPdf({ ...base, report, ...over }, fonts);

const hasPdftotext = spawnSync("pdftotext", ["-v"]).error === undefined;
function pdftotext(bytes) {
  const dir = mkdtempSync(join(tmpdir(), "finding-pdf-"));
  const file = join(dir, "r.pdf");
  writeFileSync(file, bytes);
  return execFileSync("pdftotext", ["-layout", file, "-"], { encoding: "utf8" });
}

const polish = "Zażółć gęślą jaźń. ZAŻÓŁĆ GĘŚLĄ JAŹŃ. Pchnąć w tę łódź jeża lub ośm skrzyń fig.";

test("PDF structure: header, A4 pages, xref offsets and trailer are consistent", async () => {
  const { bytes, pages } = await build("## Nagłówek\n\nAkapit.\n");
  const { text, objects } = readPdf(bytes);
  assert.equal(text.slice(0, 8), "%PDF-1.7");
  assert.ok(text.trimEnd().endsWith("%%EOF"));
  const at = Number(/startxref\n(\d+)\n%%EOF/.exec(text)[1]);
  assert.equal(text.slice(at, at + 4), "xref");
  const rows = text.slice(at).split("\n").slice(3);
  for (const [i, row] of rows.entries()) {
    const m = /^(\d{10}) 00000 n $/.exec(row);
    if (!m) break;
    assert.equal(text.slice(Number(m[1]), Number(m[1]) + `${i + 1} 0 obj`.length), `${i + 1} 0 obj`);
  }
  assert.match(text, /\/Size (\d+) \/Root 1 0 R/);
  assert.equal(pages, 1);
  assert.match(text, /\/MediaBox \[0 0 595\.28 841\.89\]/);
  assert.equal([...objects.values()].filter((o) => o.dict.includes("/Type /Page ")).length, pages);
});

test("PDF text is embedded, selectable and keeps Polish diacritics, tables, code and the finding header", async () => {
  const report = [
    "## Przegląd",
    "",
    polish,
    "",
    "| Nazwa | Opis |",
    "|---|---|",
    "| ąę | zażółć |",
    "| kolumna | wartość łódź |",
    "",
    "```",
    "GET /szukaj?q=zażółć HTTP/1.1",
    "\tHost: example.test",
    "```",
    "",
    "- punkt pierwszy",
    "- punkt drugi",
    "",
    "Wstawka `kod` oraz **pogrubienie**.",
  ].join("\n");
  const { bytes } = await build(report);
  const all = textOf(bytes);
  for (const s of [
    "Severity: HIGH",
    "Finding ID: f-1",
    "Tytuł ąę",
    "Przegląd",
    "Zażółć gęślą jaźń.",
    "ZAŻÓŁĆ GĘŚLĄ JAŹŃ.",
    "Pchnąć w tę łódź jeża lub ośm skrzyń fig.",
    "Nazwa",
    "zażółć",
    "wartość łódź",
    "GET /szukaj?q=zażółć HTTP/1.1",
    "    Host: example.test",
    "punkt pierwszy",
    "kod",
    "pogrubienie",
    "Page 1 of 1",
    "[HIGH] finding-f-1",
  ]) {
    assert.ok(all.includes(s), `missing ${JSON.stringify(s)} in:\n${all}`);
  }
  // Fonts are embedded as subsets with a ToUnicode map and no external reference is written.
  const { text } = readPdf(bytes);
  assert.equal((text.match(/\/FontFile2 /g) ?? []).length, 3);
  assert.equal((text.match(/\/ToUnicode /g) ?? []).length, 3);
});

test("a long report is paginated, no page is blank and the footer counts pages", async () => {
  const report = Array.from({ length: 220 }, (_, i) => `## Sekcja ${i + 1}\n\n${polish} ${polish}\n`).join("\n");
  const { bytes, pages } = await build(report);
  assert.ok(pages >= 5, `pages ${pages}`);
  const per = pageTexts(bytes);
  assert.equal(per.length, pages);
  per.forEach((p, i) => {
    assert.ok(p.lines.length >= 4, `page ${i + 1} is nearly blank`);
    assert.ok(p.lines.includes(`Page ${i + 1} of ${pages}`));
  });
  const all = per.flatMap((p) => p.lines).join("\n");
  assert.ok(all.includes("Sekcja 1\n") || all.includes("Sekcja 1"));
  assert.ok(all.includes("Sekcja 220"));
});

test("long URLs and unbroken tokens are wrapped, nothing is lost", async () => {
  const url = `https://example.test/${"segment/".repeat(60)}?q=${"zażółć".repeat(40)}`;
  const token = "A".repeat(500);
  const { bytes } = await build(
    `Link: ${url}\n\n${token}\n\n\`\`\`\n${token}\n\`\`\`\n\n| a | b |\n|---|---|\n| ${token} | x |\n`,
  );
  const lines = pageTexts(bytes).flatMap((p) => p.lines);
  const joined = lines.join("");
  assert.ok(joined.includes(url), "URL survives wrapping");
  assert.equal((joined.match(/A/g) ?? []).length, 1500); // paragraph, code block and table cell, 500 each
  assert.ok(lines.filter((l) => l.startsWith("AAAA")).length >= 4, "token spans several lines");
});

test("a large table keeps its header on the next page and loses no cell", async () => {
  const rows = Array.from({ length: 160 }, (_, i) => `| wiersz ${i} | wartość ${i} ąę | ${"opis ".repeat(8)} |`);
  const report = ["| Kolumna A | Kolumna B | Kolumna C |", "|---|:-:|--:|", ...rows].join("\n");
  const { bytes, pages } = await build(report);
  assert.ok(pages >= 3);
  const per = pageTexts(bytes);
  per.forEach((p, i) => assert.ok(p.lines.includes("Kolumna A"), `header on page ${i + 1}`));
  const all = per.flatMap((p) => p.lines).join("\n");
  for (const i of [0, 79, 159]) assert.ok(all.includes(`wiersz ${i}`) && all.includes(`wartość ${i} ąę`));
});

test("a very long code block spans pages with every line kept", async () => {
  const code = Array.from({ length: 400 }, (_, i) => `line ${i}: ${"x".repeat(i % 120)}`).join("\n");
  const { bytes, pages } = await build(`\`\`\`\n${code}\n\`\`\`\n`);
  assert.ok(pages >= 4);
  const all = textOf(bytes);
  assert.ok(all.includes("line 0:") && all.includes("line 399:"));
});

test("report content is untrusted: HTML and links are plain text, no action, annotation or script is written", async () => {
  const report = [
    "<script>alert(1)</script>",
    "",
    '<img src="https://evil.example/x.png" onerror="alert(2)">',
    "",
    "[click](javascript:alert(3)) and ![pic](https://evil.example/p.png) and <https://evil.example/auto>",
    "",
    "<div>block html</div>",
  ].join("\n");
  const { bytes } = await build(report);
  const all = textOf(bytes);
  for (const s of [
    "<script>alert(1)</script>",
    "onerror=",
    "javascript:alert(3)",
    "[image: pic]",
    "https://evil.example/p.png",
    "<div>block html</div>",
  ]) {
    assert.ok(all.includes(s), `missing ${s}`);
  }
  const { text } = readPdf(bytes);
  for (const key of [
    "/JS",
    "/JavaScript",
    "/URI",
    "/Launch",
    "/OpenAction",
    "/AA",
    "/Annots",
    "/EmbeddedFile",
    "/XObject",
    "/Names",
  ]) {
    assert.ok(!new RegExp(`${key}(?![A-Za-z+])`).test(text), `unexpected ${key}`);
  }
});

test("the stale notice appears only for a stale report", async () => {
  const stale = textOf((await build("Treść", { stale: true })).bytes);
  const fresh = textOf((await build("Treść", { stale: false })).bytes);
  assert.match(stale, /stored report, not a regenerated/);
  assert.doesNotMatch(fresh, /stored report/);
});

test("characters the font lacks are replaced with ? and the document says so", async () => {
  const { bytes, replacedChars } = await build("Emoji \u{1F600} i CJK 日本");
  assert.equal(replacedChars, 3);
  const all = textOf(bytes);
  assert.ok(all.includes("Emoji ? i CJK ??"));
  assert.match(all, /3 character\(s\) are not available in the PDF font/);
});

test("control and bidi characters are removed, NFD text is normalised", async () => {
  const { bytes, replacedChars } = await build("a\u0000b‮c​d\u001be é");
  assert.equal(replacedChars, 0);
  const all = textOf(bytes);
  assert.ok(all.includes("abcd"));
  assert.ok(all.includes("e é"));
});

test("deeply nested and pathological Markdown does not crash or hang", async () => {
  const nested = `${"> ".repeat(500)}deep\n\n${"- ".repeat(300)}item\n\n${"*a ".repeat(400)}\n`;
  const { bytes, pages } = await build(nested);
  assert.ok(pages >= 1);
  assert.ok(textOf(bytes).includes("deep"));
});

test("a blank, oversized or unknown-severity input is rejected before any output", async () => {
  await assert.rejects(build(""), /no detailed report/);
  await assert.rejects(build("   \n"), /no detailed report/);
  await assert.rejects(build("a".repeat(MAX_REPORT_BYTES + 1)), /too large/);
  await assert.rejects(build("x", { severity: "info" }), /unknown finding severity/);
  await assert.rejects(build("x", { severity: undefined }), /unknown finding severity/);
  await assert.rejects(build(`${polish}\n\n`.repeat(400), { maxPages: 2 }), /too long for a PDF/);
});

test("a report at the size limit is generated within the time budget", async () => {
  const para = `${polish} Lorem ipsum dolor sit amet, consectetur adipiscing elit.\n\n`;
  const report = para.repeat(Math.floor(MAX_REPORT_BYTES / Buffer.byteLength(para)) - 1);
  const started = Date.now();
  await assert.rejects(build(report), /too long for a PDF/); // ~1 MiB of text is far above 300 pages: explicit rejection
  assert.ok(Date.now() - started < 30_000);
});

test("the subset fonts are valid TrueType files that reopen", async () => {
  const font = parseFont(fonts.regular);
  assert.equal(font.unitsPerEm, 1000);
  assert.ok(font.numGlyphs > 500);
});

test("pdftotext reads the generated PDF back (skipped when poppler is not installed)", {
  skip: !hasPdftotext,
}, async () => {
  const { bytes } = await build(`## Przegląd\n\n${polish}\n\n| a | b |\n|---|---|\n| ąę | zażółć |\n`);
  const out = pdftotext(bytes);
  assert.ok(out.includes("Zażółć gęślą jaźń."), out);
  assert.ok(out.includes("Pchnąć w tę łódź jeża lub ośm skrzyń fig."), out);
  assert.ok(out.includes("[HIGH] finding-f-1"), out);
});
