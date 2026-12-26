// Helpers for exporting the detailed report of ONE finding (issue #311): the download file name, the format and
// severity validation and the size limit. Pure functions with no imports, so they run under node --test.
//
// File name: "[SEVERITY] finding-<id> - <title>.<ext>". The title and the id come from scanned targets and may be
// hostile, so the name is only ever used as the `download` attribute of an anchor, never as a path.

export const FINDING_SEVERITIES = ["critical", "high", "medium", "low"];
export const FINDING_REPORT_FORMATS = ["pdf", "md"];

// A report larger than this is rejected, never clipped. The same limit applies to both formats.
export const MAX_REPORT_BYTES = 1024 * 1024;

// Upper bound of the whole name in UTF-8 bytes. File systems allow 255 bytes per name; the margin keeps room for
// the "(1)" suffix that browsers add on a collision.
export const MAX_FILENAME_BYTES = 200;
const MAX_ID_CHARS = 64;
const FALLBACK_TITLE = "Uncategorized";

// C0/C1 controls, DEL, line/paragraph separators, zero-width and bidi override/isolate characters, BOM, specials.
export const charClass = (ranges) =>
  new RegExp(`[${ranges.map(([a, b]) => `\\u{${a.toString(16)}}-\\u{${(b ?? a).toString(16)}}`).join("")}]`, "gu");
// Ranges, written as numbers so no invisible character appears literally in this source file.
export const INVISIBLE_RANGES = [
  [0x0, 0x1f],
  [0x7f, 0x9f],
  [0xad],
  [0x61c],
  [0x180e],
  [0x200b, 0x200f],
  [0x2028, 0x202e],
  [0x2060, 0x206f],
  [0xfeff],
  [0xfff9, 0xfffb],
];
const INVISIBLE = charClass(INVISIBLE_RANGES);
export const LONE_SURROGATE = /[\u{d800}-\u{dfff}]/gu; // with the u flag only unpaired surrogates match
const PATH_SEPARATORS = /[/\\]/g;
const RESERVED = /[<>:"|?*]/g;

const encoder = new TextEncoder();
export const utf8Length = (s) => encoder.encode(s).length;

function wellFormed(s) {
  // Lone surrogates cannot be encoded to UTF-8; drop them.
  return s.replace(LONE_SURROGATE, "");
}

function trimEnds(s) {
  return s.replace(/^[\s.]+|[\s.]+$/gu, "");
}

function sanitizeTitle(raw) {
  const s = wellFormed(String(raw).normalize("NFC"))
    .replace(INVISIBLE, " ")
    .replace(PATH_SEPARATORS, "-")
    .replace(RESERVED, "_")
    .replace(/\.{2,}/g, ".")
    .replace(/\s+/gu, " ");
  return trimEnds(s);
}

function sanitizeId(raw) {
  if (typeof raw !== "string" && typeof raw !== "number") throw new Error("invalid finding id");
  const id = String(raw)
    .normalize("NFC")
    .replace(/[^A-Za-z0-9._-]+/g, "-")
    .replace(/\.{2,}/g, ".")
    .replace(/^[-.]+|[-.]+$/g, "")
    .slice(0, MAX_ID_CHARS)
    .replace(/[-.]+$/g, "");
  if (id === "") throw new Error("invalid finding id");
  return id;
}

// The title the page shows: name, else vulnerability class, else "Uncategorized".
export function findingDisplayTitle({ name, vulnclass } = {}) {
  const pick = (v) => (typeof v === "string" && v.trim() !== "" ? v : "");
  return pick(name) || pick(vulnclass) || FALLBACK_TITLE;
}

export function normalizeSeverity(severity) {
  if (!FINDING_SEVERITIES.includes(severity)) {
    throw new Error(`unknown finding severity: ${JSON.stringify(String(severity)).slice(0, 40)}`);
  }
  return severity;
}

export function normalizeFormat(format) {
  if (!FINDING_REPORT_FORMATS.includes(format)) {
    throw new Error(`unknown export format: ${JSON.stringify(String(format)).slice(0, 40)}`);
  }
  return format;
}

function truncateToBytes(text, maxBytes) {
  let bytes = 0;
  let end = 0;
  for (const ch of text) {
    const n = utf8Length(ch);
    if (bytes + n > maxBytes) break;
    bytes += n;
    end += ch.length;
  }
  if (end === text.length) return text;
  // Do not leave a dangling combining mark / joiner at the cut.
  return text.slice(0, end).replace(/[\p{M}\u{200d}]+$/u, "");
}

// findingReportFilename({id, name, vulnclass, severity}, "pdf" | "md") -> "[HIGH] finding-1043 - Access control issue.md".
// Throws on an unknown severity or format and on an unusable id; it never falls back to LOW.
export function findingReportFilename(finding, format) {
  const ext = normalizeFormat(format);
  const severity = normalizeSeverity(finding?.severity);
  const id = sanitizeId(finding?.id);
  const prefix = `[${severity.toUpperCase()}] finding-${id} - `;
  const suffix = `.${ext}`;
  // Reserve the longest supported extension for both formats: their base names must agree even at the limit.
  const budget =
    MAX_FILENAME_BYTES - utf8Length(prefix) - Math.max(...FINDING_REPORT_FORMATS.map((ext) => utf8Length("." + ext)));
  let title = truncateToBytes(sanitizeTitle(findingDisplayTitle(finding ?? {})), budget);
  title = trimEnds(title);
  if (title === "") title = FALLBACK_TITLE;
  return `${prefix}${title}${suffix}`;
}

// Throws an Error with a user-facing message when the report cannot be exported.
export function assertExportableReport(report) {
  if (typeof report !== "string" || report.trim() === "") throw new Error("There is no detailed report to export.");
  const bytes = utf8Length(report);
  if (bytes > MAX_REPORT_BYTES) {
    throw new Error(`The detailed report is too large to export (${bytes} bytes, limit ${MAX_REPORT_BYTES}).`);
  }
  return bytes;
}
