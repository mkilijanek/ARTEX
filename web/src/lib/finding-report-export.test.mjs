import {
  assertExportableReport,
  findingDisplayTitle,
  findingReportFilename,
  MAX_FILENAME_BYTES,
  MAX_REPORT_BYTES,
  utf8Length,
} from "./finding-report-export.mjs";
import assert from "node:assert/strict";
import { test } from "node:test";

const f = (over = {}) => ({
  id: "1042",
  name: "Authentication bypass",
  vulnclass: "Auth",
  severity: "critical",
  ...over,
});

test("file names follow [SEVERITY] finding-<id> - <title>.<ext> for all four severities and both formats", () => {
  assert.equal(findingReportFilename(f(), "pdf"), "[CRITICAL] finding-1042 - Authentication bypass.pdf");
  assert.equal(
    findingReportFilename(f({ id: "1043", name: "Access control issue", severity: "high" }), "md"),
    "[HIGH] finding-1043 - Access control issue.md",
  );
  assert.equal(
    findingReportFilename(f({ id: "1044", name: "TLS configuration", severity: "medium" }), "pdf"),
    "[MEDIUM] finding-1044 - TLS configuration.pdf",
  );
  assert.equal(
    findingReportFilename(f({ id: "1045", name: "Version disclosure", severity: "low" }), "md"),
    "[LOW] finding-1045 - Version disclosure.md",
  );
});

test("both formats share the same base name", () => {
  const pdf = findingReportFilename(f({ name: "Zażółć gęślą jaźń" }), "pdf");
  const md = findingReportFilename(f({ name: "Zażółć gęślą jaźń" }), "md");
  assert.equal(pdf.slice(0, -4), md.slice(0, -3));
});

test("long titles have identical PDF/Markdown base names, including the byte limit", () => {
  for (const unit of ["A", "ą", "日", "😀", "é"]) {
    const record = f({ name: unit.repeat(100_000) });
    const pdf = findingReportFilename(record, "pdf");
    const md = findingReportFilename(record, "md");
    assert.equal(pdf.slice(0, -4), md.slice(0, -3));
    assert.ok(utf8Length(pdf) <= MAX_FILENAME_BYTES);
    assert.ok(utf8Length(md) <= MAX_FILENAME_BYTES);
  }
});

test("identical titles with different ids give different names; a changed severity or title changes the name", () => {
  const a = findingReportFilename(f({ id: "1" }), "pdf");
  const b = findingReportFilename(f({ id: "2" }), "pdf");
  assert.notEqual(a, b);
  assert.match(findingReportFilename(f({ severity: "low" }), "pdf"), /^\[LOW\] /);
  assert.match(findingReportFilename(f({ name: "Other" }), "pdf"), / - Other\.pdf$/);
});

test("title falls back to the vulnerability class, then to Uncategorized", () => {
  assert.equal(findingDisplayTitle({ name: "", vulnclass: "IDOR" }), "IDOR");
  assert.equal(findingDisplayTitle({ name: "  ", vulnclass: "" }), "Uncategorized");
  assert.equal(
    findingReportFilename(f({ name: undefined, vulnclass: "SQL Injection" }), "md"),
    "[CRITICAL] finding-1042 - SQL Injection.md",
  );
  assert.equal(
    findingReportFilename(f({ name: "", vulnclass: "" }), "md"),
    "[CRITICAL] finding-1042 - Uncategorized.md",
  );
});

test("an unknown severity or format is an error, never LOW", () => {
  for (const bad of ["info", "HIGH", "", undefined, null, "Critical", "low "]) {
    assert.throws(() => findingReportFilename(f({ severity: bad }), "pdf"), /unknown finding severity/);
  }
  for (const bad of ["docx", "PDF", "", undefined, "html"]) {
    assert.throws(() => findingReportFilename(f(), bad), /unknown export format/);
  }
  assert.throws(() => findingReportFilename(f({ id: "" }), "pdf"), /invalid finding id/);
  assert.throws(() => findingReportFilename(f({ id: "../.." }), "pdf"), /invalid finding id/);
  assert.throws(() => findingReportFilename(f({ id: undefined }), "pdf"), /invalid finding id/);
});

test("hostile titles cannot add a path, a reserved character or a control character", () => {
  const hostile = [
    "../../etc/passwd",
    "..\\..\\Windows\\System32\\cmd.exe",
    "a/b\\c",
    'x<y>z:w"v|u?t*s',
    "tab\there\nnewline\r\u0000nul\u001b[31m\u007f",
    "bidi \u{202e}exe.pdf\u{202c}",
    "trailing dots...   ",
    "   ...leading",
    "CON",
    "..",
    "...",
    "\u{2028}line sep\u{2029}",
  ];
  for (const name of hostile) {
    for (const ext of ["pdf", "md"]) {
      const out = findingReportFilename(f({ name }), ext);
      assert.ok(out.startsWith("[CRITICAL] finding-1042 - "), out);
      assert.ok(out.endsWith(`.${ext}`), out);
      assert.doesNotMatch(
        out,
        // biome-ignore lint/suspicious/noControlCharactersInRegex: the test asserts that control characters are absent
        /[/\\<>:"|?*\u0000-\u001f\u007f-\u009f\u{202a}-\u{202e}\u{2028}\u{2029}]/u,
        JSON.stringify(out),
      );
      assert.doesNotMatch(out, /\.\./, out);
      assert.doesNotMatch(out.slice(0, -(ext.length + 1)), /[ .]$/, out);
    }
  }
  assert.equal(
    findingReportFilename(f({ name: "../../etc/passwd" }), "md"),
    "[CRITICAL] finding-1042 - -.-etc-passwd.md",
  );
  assert.equal(findingReportFilename(f({ name: "..." }), "md"), "[CRITICAL] finding-1042 - Uncategorized.md");
  assert.equal(
    findingReportFilename(f({ name: "   \u0000\u0001  " }), "md"),
    "[CRITICAL] finding-1042 - Uncategorized.md",
  );
});

test("a hostile id is reduced to a safe token", () => {
  assert.equal(
    findingReportFilename(f({ id: "f/../1 2" }), "pdf"),
    "[CRITICAL] finding-f-.-1-2 - Authentication bypass.pdf",
  );
  assert.equal(findingReportFilename(f({ id: 77 }), "pdf"), "[CRITICAL] finding-77 - Authentication bypass.pdf");
  assert.ok(utf8Length(findingReportFilename(f({ id: "x".repeat(500) }), "pdf")) <= MAX_FILENAME_BYTES);
});

test("Polish and other Unicode letters are preserved", () => {
  assert.equal(
    findingReportFilename(f({ name: "Zażółć gęślą jaźń - ŁÓDŹ" }), "pdf"),
    "[CRITICAL] finding-1042 - Zażółć gęślą jaźń - ŁÓDŹ.pdf",
  );
  assert.match(findingReportFilename(f({ name: "日本語のタイトル 🔒" }), "md"), / - 日本語のタイトル 🔒\.md$/);
});

test("a very long Unicode title is bounded in UTF-8 bytes without splitting a character", () => {
  for (const unit of ["ą", "日", "😀", "é"]) {
    for (const ext of ["pdf", "md"]) {
      const out = findingReportFilename(f({ name: unit.repeat(2000) }), ext);
      assert.ok(utf8Length(out) <= MAX_FILENAME_BYTES, `${unit}: ${utf8Length(out)}`);
      assert.ok(out.endsWith(`.${ext}`));
      assert.doesNotMatch(out, /�/);
      // round trip through UTF-8 is lossless, so no lone surrogate was produced
      assert.equal(new TextDecoder().decode(new TextEncoder().encode(out)), out);
      assert.ok(out.startsWith("[CRITICAL] finding-1042 - "));
    }
  }
});

test("lone surrogates are dropped", () => {
  const out = findingReportFilename(f({ name: "a\ud800b\udc00c" }), "md");
  assert.equal(out, "[CRITICAL] finding-1042 - abc.md");
});

test("assertExportableReport rejects blank and oversized reports explicitly", () => {
  assert.throws(() => assertExportableReport(""), /no detailed report/);
  assert.throws(() => assertExportableReport("  \n\t "), /no detailed report/);
  assert.throws(() => assertExportableReport(undefined), /no detailed report/);
  assert.throws(() => assertExportableReport("a".repeat(MAX_REPORT_BYTES + 1)), /too large/);
  assert.throws(() => assertExportableReport("ą".repeat(MAX_REPORT_BYTES / 2 + 1)), /too large/);
  assert.equal(assertExportableReport("a".repeat(MAX_REPORT_BYTES)), MAX_REPORT_BYTES);
});

test("Markdown export keeps the original text byte for byte as UTF-8", async () => {
  const report =
    '# Raport\r\n\n| a | b |\n|---|---|\n| ą | ``` |\n\n```js\nconst x = "zażółć";\n```\n\n[link](https://example.com/?a=1&b=2) 😀   trailing  \n';
  // The same construction as downloadText(report, name, "text/markdown").
  const blob = new Blob([report], { type: "text/markdown;charset=utf-8" });
  assert.equal(blob.type, "text/markdown;charset=utf-8");
  const bytes = new Uint8Array(await blob.arrayBuffer());
  assert.deepEqual(bytes, new TextEncoder().encode(report));
  assert.equal(new TextDecoder("utf-8", { fatal: true }).decode(bytes), report);
  assert.notEqual(bytes[0], 0xef); // no BOM
});
