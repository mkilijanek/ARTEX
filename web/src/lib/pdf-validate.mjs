// Independent PDF validation for tests and CI (issue #311): Poppler (pdfinfo, pdffonts, pdftotext) and qpdf are
// REQUIRED. They are separate implementations from the writer, so they do not share its assumptions. A missing tool is
// a failure, never a skip. `npm test` and the e2e job install them (poppler-utils, qpdf).

import { PAGE } from "./finding-report-docdef.mjs";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const run = (cmd, args, opts = {}) =>
  execFileSync(cmd, args, { encoding: "utf8", maxBuffer: 256 * 1024 * 1024, ...opts });

export function requireTools() {
  for (const [cmd, arg] of [
    ["pdftotext", "-v"],
    ["pdfinfo", "-v"],
    ["pdffonts", "-v"],
    ["qpdf", "--version"],
  ]) {
    try {
      execFileSync(cmd, [arg], { stdio: "pipe" });
    } catch (e) {
      throw new Error(`required PDF validator ${cmd} is not installed or does not run: ${e.message}`);
    }
  }
}

// Names that make a PDF active or that smuggle content in. None may appear in the export. (pdfkit writes an empty /Names << /Dests >> catalog entry; it is harmless and only /EmbeddedFiles or /JavaScript inside it would matter.)
export const FORBIDDEN_KEYS = [
  "/OpenAction",
  "/AA",
  "/JavaScript",
  "/JS",
  "/EmbeddedFile",
  "/EmbeddedFiles",
  "/Filespec",
  "/Launch",
  "/URI",
  "/GoToR",
  "/GoToE",
  "/SubmitForm",
  "/ImportData",
  "/RichMedia",
  "/AcroForm",
  "/XFA",
  "/Annots",
  "/Encrypt",
  "/Movie",
  "/Sound",
];

export const stripSpace = (s) => s.replace(/\s+/gu, "");

/**
 * Validates `bytes` with the external tools; returns facts and a list of `issues` (empty when the PDF is good).
 * @param {Uint8Array} bytes
 * @param {{expected?: string[], minPages?: number, maxPages?: number, forbidden?: string[]}} [options]
 * @returns {{pages: number, words: number, text: string, fonts: string[], issues: string[], outside: number}}
 */
export function validatePdf(bytes, { expected = [], minPages = 1, maxPages = 300, forbidden = FORBIDDEN_KEYS } = {}) {
  requireTools();
  const dir = mkdtempSync(join(tmpdir(), "artex-pdf-"));
  try {
    const file = join(dir, "report.pdf");
    writeFileSync(file, bytes);
    const issues = [];

    // qpdf: structure and stream integrity, then the plain-text (QDF) form to look for active content.
    try {
      const out = run("qpdf", ["--check", file]);
      if (!/No syntax or stream encoding errors found/.test(out))
        issues.push(`qpdf --check: ${out.trim().slice(0, 300)}`);
    } catch (e) {
      issues.push(`qpdf --check failed: ${String(e.stdout ?? e.message).slice(0, 300)}`);
    }
    const qdfPath = join(dir, "report.qdf");
    run("qpdf", ["--qdf", "--object-streams=disable", "--stream-data=uncompress", file, qdfPath]);
    const qdf = readFileSync(qdfPath, "latin1");
    for (const key of forbidden)
      if (new RegExp(`${key}(?![A-Za-z])`).test(qdf)) issues.push(`forbidden PDF key ${key}`);

    // pdfinfo: pages and page size
    const info = run("pdfinfo", [file]);
    const pages = Number(/^Pages:\s+(\d+)/m.exec(info)?.[1] ?? 0);
    if (pages < minPages || pages > maxPages) issues.push(`pages ${pages} outside ${minPages}..${maxPages}`);
    const size = /^Page size:\s+([\d.]+) x ([\d.]+) pts/m.exec(info);
    if (!size || Math.abs(Number(size[1]) - PAGE.width) > 1 || Math.abs(Number(size[2]) - PAGE.height) > 1)
      issues.push(`page size ${size?.[0]}`);

    // pdffonts: every font is embedded
    const fonts = run("pdffonts", [file]).split("\n").slice(2).filter(Boolean);
    for (const line of fonts)
      if (!/\byes\s+(yes|no)\s+(yes|no)\s+\d+/.test(line)) issues.push(`font not embedded: ${line.trim()}`);

    // pdftotext: geometry of every word and the text itself
    const bbox = run("pdftotext", ["-bbox", file, "-"]);
    const words = [];
    let pageNo = 0;
    for (const m of bbox.matchAll(
      /<page |<word xMin="([\d.-]+)" yMin="([\d.-]+)" xMax="([\d.-]+)" yMax="([\d.-]+)">([^<]*)<\/word>/g,
    )) {
      if (m[0] === "<page ") pageNo++;
      else
        words.push({
          page: pageNo,
          x0: Number(m[1]),
          y0: Number(m[2]),
          x1: Number(m[3]),
          y1: Number(m[4]),
          text: m[5],
        });
    }
    const left = PAGE.left - 0.6;
    const right = PAGE.width - PAGE.right + 0.6;
    const bodyBottom = PAGE.height - PAGE.bottom + 0.6;
    const footerTop = PAGE.height - PAGE.bottom + 6;
    let outside = 0;
    for (const w of words) {
      const inBody = w.y1 <= bodyBottom && w.y0 >= PAGE.top - 0.6;
      const inFooter = w.y0 >= footerTop && w.y1 <= PAGE.height - 8;
      if (w.x0 < left || w.x1 > right || !(inBody || inFooter)) {
        outside++;
        if (outside <= 3)
          issues.push(
            `word outside the content area on page ${w.page}: "${w.text.slice(0, 30)}" at ${w.x0},${w.y0},${w.x1},${w.y1}`,
          );
      }
    }
    const text = run("pdftotext", ["-raw", file, "-"]);
    const flat = stripSpace(text);
    for (const e of expected) if (!flat.includes(stripSpace(e))) issues.push(`missing text: ${e.slice(0, 60)}`);
    return { pages, words: words.length, text, fonts, issues, outside };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
