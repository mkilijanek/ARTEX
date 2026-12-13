// PDF generation of one finding report (issue #311): model -> whitelisted pdfmake definition -> bytes. The library
// instance is passed in (the browser build inside the export worker, the Node build in tests), so this module imports
// no PDF code and the Markdown export never loads any of it.
//
// Resource policy: the library is told that no URL and no local file may be read (access policies deny everything, the
// http and https protocol handlers are removed), fonts come from the caller as bytes, and the definition contains no
// image, attachment, link or script key at all (see finding-report-docdef.mjs).
import { ALLOWED_DOC_KEYS, buildDocDefinition, FONT_NAMES } from "./finding-report-docdef.mjs";
import { assertExportableReport, normalizeSeverity } from "./finding-report-export.mjs";
import { buildReportModel, LIMITS, ReportLimitError } from "./finding-report-model.mjs";

const FILES = { regular: "Geist-Regular.ttf", bold: "Geist-Bold.ttf", mono: "GeistMono-Regular.ttf" };

function configure(pdfMake, fonts) {
  pdfMake.setUrlAccessPolicy(() => false);
  if (typeof pdfMake.setLocalAccessPolicy === "function") pdfMake.setLocalAccessPolicy(() => false);
  for (const p of ["http", "https"]) pdfMake.unregisterUrlProtocol?.(p);
  if (typeof pdfMake.addVirtualFileSystem === "function") {
    // browser build: font bytes live in the library's in-memory file system under fixed names
    pdfMake.addVirtualFileSystem(
      Object.fromEntries(
        Object.entries(FILES).map(([slot, name]) => [name, { data: fonts[slot], encoding: "base64" }]),
      ),
    );
    const name = (slot) => FILES[slot];
    pdfMake.setFonts({
      [FONT_NAMES.sans]: {
        normal: name("regular"),
        bold: name("bold"),
        italics: name("regular"),
        bolditalics: name("bold"),
      },
      [FONT_NAMES.mono]: { normal: name("mono"), bold: name("mono"), italics: name("mono"), bolditalics: name("mono") },
    });
  } else {
    // Node build: the descriptors may hold the bytes themselves
    const b = (slot) => Buffer.from(fonts[slot]);
    pdfMake.setFonts({
      [FONT_NAMES.sans]: { normal: b("regular"), bold: b("bold"), italics: b("regular"), bolditalics: b("bold") },
      [FONT_NAMES.mono]: { normal: b("mono"), bold: b("mono"), italics: b("mono"), bolditalics: b("mono") },
    });
  }
}

function assertWhitelisted(docDefinition) {
  for (const key of Object.keys(docDefinition)) {
    if (!ALLOWED_DOC_KEYS.includes(key)) throw new Error(`internal error: document key ${key} is not allowed`);
  }
}

/**
 * input = {report, id, title, severity, stale}; fonts = {regular, bold, mono} bytes. Resolves to {bytes, pages, stats}.
 * Throws ReportLimitError for an input or output beyond the limits; nothing is clipped.
 */
export async function renderFindingReportPdf(pdfMake, input, fonts, { maxPages = LIMITS.maxPages } = {}) {
  assertExportableReport(input.report);
  const severity = normalizeSeverity(input.severity);
  const model = buildReportModel(input.report, { id: input.id, title: input.title, severity, stale: input.stale });
  const docDefinition = buildDocDefinition(model, maxPages);
  assertWhitelisted(docDefinition);
  let pages = 0;
  const footer = docDefinition.footer;
  docDefinition.footer = (current, count) => {
    pages = count;
    return footer(current, count);
  };
  configure(pdfMake, fonts);
  const out = await pdfMake.createPdf(docDefinition).getBuffer();
  const bytes = out instanceof Uint8Array ? out : new Uint8Array(out);
  if (bytes.byteLength > LIMITS.maxOutputBytes)
    throw new ReportLimitError(`The PDF would be larger than allowed (${bytes.byteLength} bytes).`);
  if (pages < 1 || pages > maxPages) throw new ReportLimitError(`The PDF has an invalid page count (${pages}).`);
  const head = String.fromCharCode(...bytes.subarray(0, 5));
  const tail = String.fromCharCode(...bytes.subarray(Math.max(0, bytes.length - 16)));
  if (head !== "%PDF-" || !tail.includes("%%EOF")) throw new Error("The generated PDF is not well formed.");
  return { bytes, pages, stats: { escaped: model.stats.escaped, nodes: model.stats.nodes } };
}
